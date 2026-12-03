
# Network Intrusion Detection System (NIDS)

## 1. Project Overview
This project is a beginner-level Network Intrusion Detection System developed using Python and Scapy. It analyzes network packets and identifies possible port scanning activity.

## 2. Objective
To monitor network traffic, analyze packet information, and detect suspicious activities such as TCP port scanning.

## 3. Technologies Used
- Python
- Scapy
- CSV
- Npcap
- Visual Studio Code
- Windows

## 4. Key Features
- Captures and analyzes network packets.
- Identifies TCP, UDP and ICMP protocols.
- Extracts source IP, destination IP and port numbers.
- Detects possible TCP port scanning.
- Saves network traffic in a CSV file.
- Records security alerts in a separate CSV file.
- Displays packet statistics and detection summaries.

## 5. How It Works
1. Scapy reads network packets.
2. The system analyzes IP addresses and protocols.
3. TCP SYN packets are checked for different destination ports.
4. If one source IP contacts 10 different destination ports, a possible port scan alert is generated.
5. Network traffic and security alerts are saved in CSV reports.

## 6. Project Files
- `nids.py` - Main Python program.
- `network_traffic.csv` - Captured packet information.
- `security_alerts.csv` - Detected security alerts.
- `test_scan.pcap` - Offline test packet file.
- `README.md` - Project documentation.

## 7. Testing Results
- Test packets generated: 15
- TCP packets processed: 15
- Port scan alerts generated: 1
- Detection status: Successful

## 8. Learning Outcomes
- Understanding network packet analysis.
- Learning TCP, UDP and ICMP protocols.
- Working with Scapy and Python.
- Understanding basic intrusion detection concepts.
- Generating CSV-based security reports.

## 9. Future Improvements
- Add time-based port scan detection.
- Improve detection accuracy and reduce false positives.
- Add a graphical dashboard.
- Support additional suspicious traffic patterns.

# NIDS Shield – Network Intrusion Detection & Monitoring System

## About the Project
NIDS Shield is a Python-based Network Intrusion Detection and Monitoring System designed to monitor network traffic, analyze DNS activity and identify potentially suspicious network behavior through a web-based dashboard.

## Features
- Real-time network traffic monitoring
- TCP, UDP and ICMP packet analysis
- DNS website/domain activity monitoring
- Possible port scan detection
- Security alerts and attack analysis
- Network traffic visualization
- System resource monitoring

## Technologies Used
- Python
- Flask
- Scapy
- HTML, CSS and JavaScript
- Chart.js
- CSV

## Project Structure
Network_Intrusion_Detection_System/
│
├── app.py
├── nids.py
├── requirements.txt
├── README.md
├── .gitignore
│
└── templates/
    └── index.html

## Installation and Setup

1. Clone this repository.
2. Open the project folder.
3. Create and activate a virtual environment.
4. Install dependencies:

pip install -r requirements.txt

5. Run the network monitoring script with the required permissions:

python nids.py

6. Open another terminal and start the dashboard:

python app.py

7. Open this address in your browser:

http://127.0.0.1:5000

## Disclaimer
This project is developed for educational purposes and authorized network monitoring. Test only on networks and devices you own or have permission to monitor.

## Project Status
Developed as a cybersecurity learning project. Further detection features and improvements are planned.