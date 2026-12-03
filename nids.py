
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR
from collections import defaultdict
from datetime import datetime
import csv
import os

# ---------------- CONFIGURATION ----------------

INTERFACE = "Wi-Fi"
PORT_SCAN_THRESHOLD = 10

TRAFFIC_FILE = "network_traffic.csv"
ALERT_FILE = "security_alerts.csv"
DNS_FILE = "dns_logs.csv"

port_activity = defaultdict(set)
alerted_ips = set()

packet_count = 0
tcp_count = 0
udp_count = 0
icmp_count = 0
alert_count = 0
dns_count = 0

# ---------------- CSV FILE SETUP ----------------

def create_csv_file(filename, headers):
    if not os.path.exists(filename) or os.path.getsize(filename) == 0:
        with open(filename, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(headers)

create_csv_file(TRAFFIC_FILE, [
    "Timestamp", "Source IP", "Destination IP",
    "Protocol", "Source Port", "Destination Port"
])

create_csv_file(ALERT_FILE, [
    "Timestamp", "Source IP", "Alert Type",
    "Different Destination Ports"
])

create_csv_file(DNS_FILE, [
    "Timestamp", "Source IP", "Destination IP",
    "Domain", "Query Type"
])

traffic_file = open(TRAFFIC_FILE, "a", newline="", encoding="utf-8")
traffic_writer = csv.writer(traffic_file)

# ---------------- DNS MONITORING ----------------

def monitor_dns(packet):

    global dns_count

    if DNS in packet and DNSQR in packet:

        # Only record DNS requests, not DNS responses
        if packet[DNS].qr == 0:

            domain = packet[DNSQR].qname.decode(
                "utf-8", errors="replace"
            ).rstrip(".")

            query_type = packet[DNSQR].qtype

            try:
                query_type = DNSQR(qtype=query_type).qtype
            except Exception:
                query_type = str(query_type)

            source_ip = packet[IP].src if IP in packet else "Unknown"
            destination_ip = packet[IP].dst if IP in packet else "Unknown"

            dns_count += 1

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            with open(DNS_FILE, "a", newline="", encoding="utf-8") as file:
                writer = csv.writer(file)

                writer.writerow([
                    timestamp,
                    source_ip,
                    destination_ip,
                    domain,
                    query_type
                ])

            print("\n========== DNS REQUEST ==========")
            print("Website/Domain:", domain)
            print("Source IP:", source_ip)
            print("DNS Server:", destination_ip)
            print("Query Type:", query_type)
            print("=================================")

# ---------------- SECURITY ALERT ----------------

def generate_alert(source_ip):

    global alert_count

    if source_ip in alerted_ips:
        return

    alerted_ips.add(source_ip)
    alert_count += 1

    timestamp = datetime.now()

    different_ports = len(port_activity[source_ip])

    print("\n!!! POSSIBLE PORT SCAN DETECTED !!!")
    print("Source IP:", source_ip)
    print("Different Destination Ports:", different_ports)
    print("Time:", timestamp)

    with open(ALERT_FILE, "a", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow([
            timestamp,
            source_ip,
            "Possible Port Scan",
            different_ports
        ])

# ---------------- PACKET ANALYSIS ----------------

def analyze_packet(packet):

    global packet_count
    global tcp_count, udp_count, icmp_count

    if IP not in packet:
        return

    packet_count += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    packet_size = len(packet)

    source_port = "-"
    destination_port = "-"

    if TCP in packet:

        tcp_count += 1
        protocol = "TCP"

        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        # Detect TCP SYN scan activity
        if (packet[TCP].flags & 0x12) == 0x02:

            port_activity[source_ip].add(destination_port)

            if len(port_activity[source_ip]) >= PORT_SCAN_THRESHOLD:
                generate_alert(source_ip)

    elif UDP in packet:

        udp_count += 1
        protocol = "UDP"

        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:

        icmp_count += 1
        protocol = "ICMP"

    else:

        protocol = "Other"

    timestamp = datetime.now()

    traffic_writer.writerow([
        timestamp,
        source_ip,
        destination_ip,
        protocol,
        source_port,
        destination_port
    ])

    traffic_file.flush()

    # DNS monitoring
    monitor_dns(packet)

    print("\n---------- PACKET DETAILS ----------")
    print("Source IP:", source_ip)
    print("Destination IP:", destination_ip)
    print("Protocol:", protocol)
    print("Source Port:", source_port)
    print("Destination Port:", destination_port)
    print("Packet Size:", packet_size, "bytes")
    print("------------------------------------")

# ---------------- START MONITORING ----------------

print("\n======================================")
print(" NETWORK INTRUSION DETECTION SYSTEM")
print("======================================")
print("Monitoring Interface:", INTERFACE)
print("DNS Monitoring: Enabled")
print("Port Scan Detection: Enabled")
print("Press CTRL + C to stop monitoring.")
print("======================================")

try:

    sniff(
        iface=INTERFACE,
        prn=analyze_packet,
        store=False
    )

except KeyboardInterrupt:

    print("\nLive monitoring stopped.")

except Exception as error:

    print("\nMonitoring Error:", error)

finally:

    print("\n========== NIDS SUMMARY ==========")
    print("Total Packets:", packet_count)
    print("TCP Packets:", tcp_count)
    print("UDP Packets:", udp_count)
    print("ICMP Packets:", icmp_count)
    print("DNS Requests:", dns_count)
    print("Security Alerts:", alert_count)
    print("=================================")

    traffic_file.close()

    print("Traffic CSV saved.")
    print("DNS CSV saved.")
    print("Security alerts CSV saved.")
