from scapy.all import *

pkts = rdpcap("checksums.pcap")

for i, pkt in enumerate(pkts):
    print("\nPacket", i + 1)

    if IP in pkt:
        ip = pkt[IP]
        old_ip = ip.chksum
        del ip.chksum
        new_ip = IP(bytes(ip)).chksum
        print("IP  Checksum -> Original:", old_ip, "Calculated:", new_ip)

    if TCP in pkt:
        tcp = pkt[TCP]
        old_tcp = tcp.chksum
        del tcp.chksum
        new_tcp = TCP(bytes(tcp)).chksum
        print("TCP Checksum -> Original:", old_tcp, "Calculated:", new_tcp)

    if UDP in pkt:
        udp = pkt[UDP]
        old_udp = udp.chksum
        del udp.chksum
        new_udp = UDP(bytes(udp)).chksum
        print("UDP Checksum -> Original:", old_udp, "Calculated:", new_udp)

    if ICMP in pkt:
        icmp = pkt[ICMP]
        old_icmp = icmp.chksum
        del icmp.chksum
        new_icmp = ICMP(bytes(icmp)).chksum
        print("ICMP Checksum -> Original:", old_icmp, "Calculated:", new_icmp)
