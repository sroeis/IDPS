from scapy.layers.inet import IP, TCP
from scapy.sendrecv import send
import sys

def send_empty_tcp():
    try:
        target_ip = input("Enter target IP: ")
        target_port = 80

        print(f"\n--- Ready to send Empty TCP (SYN) to {target_ip} ---")
        print("Type 'send packet' to execute, 'exit' to quit.\n")

        while True:
            command = input(">> ")

            if command == "send packet":
                packet = IP(dst=target_ip) / TCP(dport=target_port, flags="S")

                send(packet, verbose=0)
                print(f"[V] Sent empty TCP packet to {target_ip}:{target_port}")

            elif command == "exit":
                print("Bye.")
                break
            else:
                print("Unknown command.")

    except PermissionError:
        print("Error: You need to run this script as Administrator/Root!")
    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    send_empty_tcp()