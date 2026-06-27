# CodeAlpha Internship Project
# Simple Network Packet Monitor

from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

packet_counter = 0

def packet_monitor(packet):
    global packet_counter

    if packet.haslayer(IP):
        packet_counter += 1

        ip_layer = packet[IP]

        print("\n" + "=" * 50)
        print(f"Packet #{packet_counter}")
        print(f"Time        : {datetime.now().strftime('%H:%M:%S')}")
        print(f"Source IP   : {ip_layer.src}")
        print(f"Destination : {ip_layer.dst}")

        if packet.haslayer(TCP):
            print("Protocol    : TCP")
            print(f"Ports       : {packet[TCP].sport} -> {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            print("Protocol    : UDP")
            print(f"Ports       : {packet[UDP].sport} -> {packet[UDP].dport}")

        elif packet.haslayer(ICMP):
            print("Protocol    : ICMP")

        else:
            print(f"Protocol ID : {ip_layer.proto}")

        print(f"Packet Size : {len(packet)} bytes")
        print("=" * 50)

print("===================================")
print(" Network Packet Monitoring Started ")
print(" Capturing 20 Packets...")
print("===================================\n")

sniff(prn=packet_monitor, store=False, count=20)

print("\n===================================")
print(" Capture Finished")
print(f" Total Packets Captured: {packet_counter}")
print("===================================")