from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


def packet_callback(packet):
    if packet.haslayer(IP):
        print("=" * 60)
        print("Source IP :", packet[IP].src)
        print("Destination IP :", packet[IP].dst)

        if packet.haslayer(TCP):
            print("Protocol : TCP")
            print("Source Port :", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)
        elif packet.haslayer(UDP):
            print("Protocol : UDP")
            print("Source Port :", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)
        elif packet.haslayer(ICMP):
            print("Protocol : ICMP")
        else:
            print("Protocol : Other")

        if packet.haslayer(Raw):
            print("Payload:")
            print(packet[Raw].load)


print("Starting Packet Sniffer...")
sniff(prn=packet_callback, store=False)
