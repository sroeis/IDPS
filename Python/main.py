from scapy.layers.inet import IP, UDP
from scapy.sendrecv import send

def send_udp():
    target_ip = input("Enter target IP: ").strip()
    target_port = 9999

    print(f"\n--- Ready to send UDP packet to {target_ip}:{target_port} ---")
    print("Type 'send' to send packet, 'exit' to quit.\n")

    while True:
        command = input(">> ").strip()

        if command == "send":
            pkt = IP(dst=target_ip) / UDP(dport=target_port, sport=12345) / b"IDPS_TEST "
            send(pkt, verbose=False)
            print(f"[✓] Sent UDP packet to {target_ip}:{target_port}")

        elif command == "exit":
            break
        else:
            print("Unknown command.")

if __name__ == "__main__":
    send_udp()
