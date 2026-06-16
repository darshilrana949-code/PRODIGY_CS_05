from scapy.all import sniff, IP, TCP, UDP, ICMP

def analyze_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        print("\n--- Packet Captured ---")
        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")

        if packet.haslayer(TCP):
            print("Protocol       : TCP")
        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")
        else:
            print(f"Protocol Number: {protocol}")

        print(f"Packet Length  : {len(packet)} bytes")

        if packet.payload:
            print("Payload:")
            print(packet.payload)

print("Starting Packet Analyzer...")
print("Press Ctrl+C to stop.\n")

sniff(prn=analyze_packet, store=False)