#!/usr/bin/env python3
"""Attacker-side detector test harness for the IDPS project.

Run this script from a second machine on the same network as the IDPS host.
The IDPS host should be sniffing its real network interface while this script
generates protocol-specific traffic toward it.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import random
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Callable, Optional

from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    Ether,
    IP,
    Raw,
    TCP,
    UDP,
    conf,
    get_if_addr,
    getmacbyip,
    send,
    sendp,
)


MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
DEFAULT_WAIT_BETWEEN_PHASES = 65
TRAFFIC_SPIKE_BASELINE_COUNT = 50
TRAFFIC_SPIKE_BURST_COUNT = 2300
SYN_FLOOD_PACKET_COUNT = 120


@dataclass
class HarnessConfig:
    target_ip: str
    interface: str
    target_mac: Optional[str]
    attacker_ip: str
    tcp_port: int
    udp_port: int


class DetectorHarness:
    def __init__(self, config: HarnessConfig) -> None:
        self.config = config
        self.evil_twin_connection: Optional[str] = None
        self.is_windows = platform.system() == "Windows"

    def run(self) -> None:
        while True:
            self.print_menu()
            choice = input("Select a test: ").strip().lower()

            actions: dict[str, Callable[[], None]] = {
                "1": self.test_syn_flood,
                "2": self.test_arp_spoofing,
                "3": self.test_ip_spoofing,
                "4": self.test_dns_spoofing,
                "5": self.test_dhcp_spoofing,
                "6": self.test_traffic_spike,
                "7": self.start_evil_twin,
                "8": self.stop_evil_twin,
                "9": self.run_all_automated,
                "10": self.show_port_guide,
                "i": self.show_evil_twin_instructions,
                "r": self.reconfigure_target,
            }

            if choice in {"0", "q", "quit", "exit"}:
                print("Exiting.")
                return

            action = actions.get(choice)
            if action is None:
                print("Unknown option.\n")
                continue

            try:
                action()
            except KeyboardInterrupt:
                print("\nTest interrupted by user.\n")
            except Exception as exc:  # pragma: no cover - defensive CLI handling
                print(f"\n[!] Test failed: {exc}\n")

    def print_menu(self) -> None:
        print("\n=== IDPS Detector Test Harness ===")
        print(f"Target IP     : {self.config.target_ip}")
        print(f"Target MAC    : {self.config.target_mac or 'auto/unknown'}")
        print(f"Interface     : {self.config.interface}")
        print(f"Attacker IP   : {self.config.attacker_ip}")
        print(f"TCP test port : {self.config.tcp_port}")
        print(f"UDP test port : {self.config.udp_port}")
        print()
        print("1. SYN flood DoS")
        print("2. ARP spoofing")
        print("3. IP spoofing")
        print("4. DNS spoofing")
        print("5. DHCP spoofing")
        print("6. Traffic spike")
        print("7. Start Evil Twin hotspot")
        print("8. Stop Evil Twin hotspot")
        print("9. Run all automated packet tests")
        print("10. Show port guide")
        print("i. Evil twin instructions")
        print("r. Reconfigure target")
        print("0. Exit")

    def reconfigure_target(self) -> None:
        self.config = build_config()

    def require_target_mac(self) -> str:
        if self.config.target_mac and MAC_RE.fullmatch(self.config.target_mac):
            return self.config.target_mac.lower()

        resolved = resolve_target_mac(self.config.target_ip)
        if resolved:
            self.config.target_mac = resolved.lower()
            print(f"[i] Resolved target MAC: {self.config.target_mac}")
            return self.config.target_mac

        while True:
            manual = input("Target MAC could not be resolved automatically. Enter target MAC: ").strip()
            if MAC_RE.fullmatch(manual):
                self.config.target_mac = manual.lower()
                return self.config.target_mac
            print("Invalid MAC format. Example: aa:bb:cc:dd:ee:ff")

    def send_ip_packet(
        self,
        layer3_packet,
        count: int = 1,
        inter: float = 0.0,
        spoofed: bool = False,
    ) -> None:
        if spoofed:
            dst_mac = self.require_target_mac()
            packet = Ether(dst=dst_mac) / layer3_packet
            sendp(packet, iface=self.config.interface, count=count, inter=inter, verbose=False)
            return

        send(layer3_packet, iface=self.config.interface, count=count, inter=inter, verbose=False)

    def test_syn_flood(self) -> None:
        print(
            f"\n[i] Sending {SYN_FLOOD_PACKET_COUNT} TCP SYN packets to "
            f"{self.config.target_ip}:{self.config.tcp_port}."
        )
        packet = IP(src=self.config.attacker_ip, dst=self.config.target_ip) / TCP(
            sport=random.randint(1024, 65535),
            dport=self.config.tcp_port,
            flags="S",
            seq=random.randint(1, 2**32 - 1),
        )
        self.send_ip_packet(packet, count=SYN_FLOOD_PACKET_COUNT, inter=0.01)
        print("[+] SYN flood traffic sent.\n")

    def test_arp_spoofing(self) -> None:
        print("\n[i] Preparing ARP spoofing test.")
        gateway_ip = prompt_optional_ip(
            "Gateway IP to impersonate",
            default=guess_gateway_ip(self.config.target_ip),
        )
        if not gateway_ip:
            print("[!] ARP spoofing test skipped: gateway IP is required.\n")
            return

        real_gateway_mac = resolve_target_mac(gateway_ip)
        if not real_gateway_mac:
            real_gateway_mac = prompt_mac("Real gateway MAC")

        fake_mac = random_mac()
        print(f"[i] First sending legitimate-looking ARP replies for {gateway_ip} from {real_gateway_mac}.")
        legitimate = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            psrc=gateway_ip,
            hwsrc=real_gateway_mac,
            pdst=self.config.target_ip,
            hwdst="00:00:00:00:00:00",
        )
        sendp(legitimate, iface=self.config.interface, count=3, inter=0.2, verbose=False)

        time.sleep(1)
        print(f"[i] Now sending spoofed ARP replies for {gateway_ip} from fake MAC {fake_mac}.")
        spoofed = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2,
            psrc=gateway_ip,
            hwsrc=fake_mac,
            pdst=self.config.target_ip,
            hwdst="00:00:00:00:00:00",
        )
        sendp(spoofed, iface=self.config.interface, count=4, inter=0.2, verbose=False)
        print("[+] ARP spoofing traffic sent.\n")

    def test_ip_spoofing(self) -> None:
        print(
            "\n[i] Sending IP packets that claim to come from the IDPS host itself. "
            "This should hit the detector path where source IP matches the monitored host."
        )
        packet = IP(src=self.config.target_ip, dst=self.config.target_ip, ttl=37) / UDP(
            sport=random.randint(1024, 65535),
            dport=self.config.udp_port,
        ) / Raw(b"IP_SPOOF_SELF_TEST")
        self.send_ip_packet(packet, count=3, inter=0.2, spoofed=True)
        print("[+] IP spoofing traffic sent.\n")

    def test_dns_spoofing(self) -> None:
        print(
            "\n[i] Sending a forged DNS response packet with no matching observed query. "
            "Your DNS detector treats that as spoofing."
        )
        forged_resolver_ip = prompt_optional_ip("Forged DNS responder IP", default="6.6.6.6") or "6.6.6.6"
        target_port = random.randint(40000, 55000)
        packet = IP(src=forged_resolver_ip, dst=self.config.target_ip) / UDP(
            sport=53,
            dport=target_port,
        ) / DNS(
            id=random.randint(0, 65535),
            qr=1,
            aa=1,
            qd=DNSQR(qname="evil-twin-test.local.", qtype="A"),
        )
        self.send_ip_packet(packet, count=3, inter=0.2, spoofed=True)
        print("[+] DNS spoofing traffic sent.\n")

    def test_dhcp_spoofing(self) -> None:
        print(
            "\n[i] Sending a synthetic DHCP transaction followed by two different DHCP "
            "servers answering the same transaction ID."
        )
        xid = random.randint(1, 0xFFFFFFFF)
        client_mac = random_mac()
        server_one = "10.0.0.10"
        server_two = "10.0.0.11"

        discover = IP(src="0.0.0.0", dst=self.config.target_ip) / UDP(sport=68, dport=67) / BOOTP(
            op=1,
            xid=xid,
            chaddr=mac_to_bootp_bytes(client_mac),
        ) / DHCP(options=[("message-type", "discover"), "end"])

        offer_one = IP(src=server_one, dst=self.config.target_ip) / UDP(sport=67, dport=68) / BOOTP(
            op=2,
            xid=xid,
            yiaddr="10.0.0.101",
            siaddr=server_one,
            chaddr=mac_to_bootp_bytes(client_mac),
        ) / DHCP(options=[("message-type", "offer"), ("server_id", server_one), "end"])

        offer_two = IP(src=server_two, dst=self.config.target_ip) / UDP(sport=67, dport=68) / BOOTP(
            op=2,
            xid=xid,
            yiaddr="10.0.0.102",
            siaddr=server_two,
            chaddr=mac_to_bootp_bytes(client_mac),
        ) / DHCP(options=[("message-type", "offer"), ("server_id", server_two), "end"])

        self.send_ip_packet(discover, spoofed=True)
        time.sleep(0.5)
        self.send_ip_packet(offer_one, spoofed=True)
        time.sleep(0.5)
        self.send_ip_packet(offer_two, spoofed=True)
        print("[+] DHCP spoofing traffic sent.\n")

    def test_traffic_spike(self) -> None:
        wait_seconds = prompt_int(
            "Seconds to wait between the low baseline phase and the spike phase",
            default=DEFAULT_WAIT_BETWEEN_PHASES,
            minimum=1,
            maximum=600,
        )
        print(
            f"\n[i] Sending {TRAFFIC_SPIKE_BASELINE_COUNT} low-rate packets first so the "
            "dynamic threshold has a quiet baseline."
        )
        baseline = IP(src=self.config.attacker_ip, dst=self.config.target_ip) / UDP(
            sport=random.randint(1024, 65535),
            dport=self.config.udp_port,
        ) / Raw(b"TRAFFIC_SPIKE_BASELINE")
        self.send_ip_packet(baseline, count=TRAFFIC_SPIKE_BASELINE_COUNT, inter=0.05)

        print(f"[i] Waiting {wait_seconds} seconds before the spike burst.")
        time.sleep(wait_seconds)

        print(f"[i] Sending {TRAFFIC_SPIKE_BURST_COUNT} high-rate packets.")
        burst = IP(src=self.config.attacker_ip, dst=self.config.target_ip) / UDP(
            sport=random.randint(1024, 65535),
            dport=self.config.udp_port,
        ) / Raw(b"TRAFFIC_SPIKE_BURST")
        self.send_ip_packet(burst, count=TRAFFIC_SPIKE_BURST_COUNT, inter=0.0)
        print("[+] Traffic spike burst sent.\n")

    def show_evil_twin_instructions(self) -> None:
        print("\nEvil Twin notes:")
        print("1. Keep the laptop connected to the legitimate Wi-Fi network.")
        print("2. Start a rogue AP from the attacking PC with the same SSID and WPA mode.")
        print("3. Make sure the rogue AP uses a different BSSID. That happens naturally with a different adapter.")
        print("4. If possible, place the rogue AP closer so its signal is stronger.")
        print("5. Wait at least 15 seconds for the IDPS Wi-Fi refresh cycle.")
        print("6. Watch the GUI for an EVIL_TWIN alert.")
        print("7. Use menu option 8 when you want to stop the rogue hotspot.\n")

    def start_evil_twin(self) -> None:
        if self.is_windows:
            if not command_exists("netsh"):
                print("\n[!] netsh is not available, so assisted Evil Twin mode is unavailable.\n")
                return
        else:
            if not command_exists("nmcli"):
                print("\n[!] nmcli is not installed, so assisted Evil Twin mode is unavailable.\n")
                return

        if self.evil_twin_connection:
            print(
                f"\n[i] Rogue hotspot '{self.evil_twin_connection}' already appears active from this script. "
                "Stop it first if you want to recreate it.\n"
            )
            return

        print(
            "\n[i] Starting a rogue AP can disconnect this PC from its current Wi-Fi network. "
            "Use a dedicated Wi-Fi adapter or a PC that can afford that interruption."
        )
        confirmation = input("Type 'yes' to continue: ").strip().lower()
        if confirmation != "yes":
            print("Evil Twin start canceled.\n")
            return

        wifi_interface = prompt_text("Wi-Fi interface for the rogue AP", default=find_wifi_interface() or self.config.interface)
        ssid = prompt_text("SSID to clone")
        password = prompt_text("WPA/WPA2 password (8+ chars)")
        while len(password) < 8:
            print("Password must be at least 8 characters for WPA-PSK.")
            password = prompt_text("WPA/WPA2 password (8+ chars)")

        if not self.is_windows:
            channel = prompt_int("Rogue AP channel", default=6, minimum=1, maximum=165)
        connection_name = prompt_text("Connection name", default="IDPS-EvilTwin")

        if self.is_windows:
            # On Windows, use netsh to set up hosted network
            try:
                run_command(["netsh", "wlan", "set", "hostednetwork", "mode=allow", f"ssid={ssid}", f"key={password}"])
                run_command(["netsh", "wlan", "start", "hostednetwork"])
                self.evil_twin_connection = ssid  # Use SSID as connection name
                print(f"[+] Rogue hotspot '{ssid}' is up.")
                print("[i] Leave the laptop connected to the legitimate AP, wait 15-30 seconds, and watch the GUI.\n")
            except RuntimeError as exc:
                print(f"\n[!] Failed to start hosted network: {exc}\n")
        else:
            # Linux with nmcli
            existing_names = list_nmcli_connections()
            if connection_name in existing_names:
                print(f"[i] Deleting existing nmcli connection '{connection_name}' so it can be recreated cleanly.")
                run_command(["nmcli", "connection", "delete", connection_name])

            run_command(
                [
                    "nmcli",
                    "connection",
                    "add",
                    "type",
                    "wifi",
                    "ifname",
                    wifi_interface,
                    "con-name",
                    connection_name,
                    "autoconnect",
                    "no",
                    "ssid",
                    ssid,
                ]
            )
            run_command(
                [
                    "nmcli",
                    "connection",
                    "modify",
                    connection_name,
                    "802-11-wireless.mode",
                    "ap",
                    "802-11-wireless.band",
                    "bg",
                    "802-11-wireless.channel",
                    str(channel),
                    "ipv4.method",
                    "shared",
                    "ipv6.method",
                    "ignore",
                    "wifi-sec.key-mgmt",
                    "wpa-psk",
                    "wifi-sec.psk",
                    password,
                ]
            )
            run_command(["nmcli", "connection", "up", connection_name])

            self.evil_twin_connection = connection_name
            print(f"[+] Rogue hotspot '{connection_name}' is up on {wifi_interface} with SSID '{ssid}'.")
            print("[i] Leave the laptop connected to the legitimate AP, wait 15-30 seconds, and watch the GUI.\n")

    def stop_evil_twin(self) -> None:
        if self.is_windows:
            if not command_exists("netsh"):
                print("\n[!] netsh is not available, so there is no assisted Evil Twin hotspot to stop.\n")
                return
        else:
            if not command_exists("nmcli"):
                print("\n[!] nmcli is not installed, so there is no assisted Evil Twin hotspot to stop.\n")
                return

        default_name = self.evil_twin_connection or "IDPS-EvilTwin"
        connection_name = prompt_text("Connection name to stop", default=default_name)
        try:
            if self.is_windows:
                run_command(["netsh", "wlan", "stop", "hostednetwork"])
                self.evil_twin_connection = None
                print(f"[+] Rogue hotspot '{connection_name}' stopped.\n")
            else:
                run_command(["nmcli", "connection", "down", connection_name])
                if self.evil_twin_connection == connection_name:
                    self.evil_twin_connection = None
                print(f"[+] Rogue hotspot '{connection_name}' stopped.\n")
        except RuntimeError as exc:
            print(f"\n[!] Could not stop hotspot: {exc}\n")
            return

    def show_port_guide(self) -> None:
        print("\nPort guide for these tests:")
        print(f"- TCP {self.config.tcp_port}: recommended for SYN flood realism.")
        print(f"- UDP {self.config.udp_port}: optional for generic UDP traffic and traffic spike tests.")
        print("- DNS spoofing: no listener required, but packets use UDP source port 53.")
        print("- DHCP spoofing: no listener required, packets use UDP ports 67 and 68.")
        print("- ARP spoofing: no port required.")
        print("- Evil Twin: no port required.\n")

    def run_all_automated(self) -> None:
        print("\n[i] Running all automated packet tests.")
        self.test_syn_flood()
        self.test_arp_spoofing()
        self.test_ip_spoofing()
        self.test_dns_spoofing()
        self.test_dhcp_spoofing()
        self.test_traffic_spike()
        print("[i] Evil Twin is not included in run-all because it requires Wi-Fi AP setup. Use menu option 7 separately.\n")


def ensure_root() -> None:
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid) and geteuid() != 0:
        print("Run this script as root or with sudo so Scapy can send raw packets.")
        sys.exit(1)


def validate_ip(value: str) -> str:
    ipaddress.ip_address(value)
    return value


def prompt_text(prompt: str, default: Optional[str] = None) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"{prompt}{suffix}: ").strip()
        if value:
            return value
        if default is not None:
            return default
        print("This field is required.")


def prompt_ip(prompt: str, default: Optional[str] = None) -> str:
    while True:
        value = prompt_text(prompt, default)
        try:
            return validate_ip(value)
        except ValueError:
            print("Invalid IP address.")


def prompt_optional_ip(prompt: str, default: Optional[str] = None) -> Optional[str]:
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"{prompt}{suffix} (leave empty to skip): ").strip()
        if not value:
            if default:
                return default
            return None
        try:
            return validate_ip(value)
        except ValueError:
            print("Invalid IP address.")


def prompt_int(prompt: str, default: int, minimum: int, maximum: int) -> int:
    while True:
        raw = input(f"{prompt} [{default}]: ").strip()
        if not raw:
            return default
        try:
            value = int(raw)
        except ValueError:
            print("Enter a whole number.")
            continue
        if minimum <= value <= maximum:
            return value
        print(f"Enter a value between {minimum} and {maximum}.")


def prompt_mac(prompt: str, default: Optional[str] = None) -> str:
    while True:
        value = prompt_text(prompt, default)
        if MAC_RE.fullmatch(value):
            return value.lower()
        print("Invalid MAC format. Example: aa:bb:cc:dd:ee:ff")


def guess_gateway_ip(target_ip: str) -> Optional[str]:
    try:
        route = conf.route.route(target_ip)
    except Exception:
        return None
    gateway = route[2]
    if not gateway or gateway == "0.0.0.0":
        return None
    return gateway


def resolve_target_mac(ip: str) -> Optional[str]:
    try:
        mac = getmacbyip(ip)
    except Exception:
        return None
    return mac


def command_exists(name: str) -> bool:
    try:
        subprocess.run([name, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return True
    except FileNotFoundError:
        return False


def run_command(args: list[str]) -> str:
    completed = subprocess.run(args, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        message = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
        raise RuntimeError(message)
    return completed.stdout.strip()


def find_wifi_interface() -> Optional[str]:
    if platform.system() == "Windows":
        try:
            output = run_command(["netsh", "wlan", "show", "interfaces"])
            for line in output.splitlines():
                if "Name" in line and "Wi-Fi" in line:
                    # Extract the interface name
                    parts = line.split(":")
                    if len(parts) > 1:
                        return parts[1].strip()
        except RuntimeError:
            return None
    else:
        if not command_exists("nmcli"):
            return None
        try:
            output = run_command(["nmcli", "-t", "-f", "DEVICE,TYPE", "device", "status"])
        except RuntimeError:
            return None

        for line in output.splitlines():
            device, _, device_type = line.partition(":")
            if device and device_type == "wifi":
                return device
    return None


def list_nmcli_connections() -> set[str]:
    if not command_exists("nmcli"):
        return set()
    try:
        output = run_command(["nmcli", "-t", "-f", "NAME", "connection", "show"])
    except RuntimeError:
        return set()
    return {line for line in output.splitlines() if line}


def random_mac() -> str:
    octets = [0x02, random.randint(0x00, 0x7F)]
    octets.extend(random.randint(0x00, 0xFF) for _ in range(4))
    return ":".join(f"{octet:02x}" for octet in octets)


def mac_to_bootp_bytes(mac: str) -> bytes:
    raw = bytes.fromhex(mac.replace(":", ""))
    return raw + (b"\x00" * (16 - len(raw)))


def build_config() -> HarnessConfig:
    print("\nEnter the IDPS target details.")
    interface = prompt_text("Sending interface", default=str(conf.iface))
    target_ip = prompt_ip("IDPS host IP")
    tcp_port = prompt_int("TCP port to target for TCP-based tests", default=9999, minimum=1, maximum=65535)
    udp_port = prompt_int("UDP port to target for UDP-based tests", default=9999, minimum=1, maximum=65535)

    attacker_ip = get_if_addr(interface)
    target_mac = resolve_target_mac(target_ip)
    if target_mac:
        print(f"[i] Auto-resolved target MAC: {target_mac}")
    else:
        manual_mac = input("Could not auto-resolve target MAC. Enter it now or press Enter to skip: ").strip()
        target_mac = manual_mac.lower() if manual_mac else None

    return HarnessConfig(
        target_ip=target_ip,
        interface=interface,
        target_mac=target_mac,
        attacker_ip=attacker_ip,
        tcp_port=tcp_port,
        udp_port=udp_port,
    )


def main() -> None:
    conf.verb = 0
    ensure_root()
    config = build_config()
    harness = DetectorHarness(config)
    harness.show_port_guide()
    harness.run()


if __name__ == "__main__":
    main()
