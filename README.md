# Network Sniffer - CodeAlpha Task 1

This project presents a Network Sniffer developed in Python for Task 1 of the CodeAlpha program. This tool enables real-time capture and analysis of network traffic packets.

## Project Overview

This program captures network packets traversing the network interface and displays relevant information including:
- Source and destination IP addresses
- Network protocols (TCP, UDP, ICMP)
- Communication ports
- Packet payload content
- Timestamp and packet size

## Installation and Usage

First, install the required dependency:
```bash
pip install scapy
```

Then, execute the program with administrator privileges (this is essential):

To list available network interfaces:
```bash
python network_sniffer.py --list-interfaces
```

To capture 20 packets:
```bash
python network_sniffer.py -c 20
```

To capture HTTP traffic exclusively:
```bash
python network_sniffer.py -f "tcp port 80" -c 10
```

To capture ICMP packets (ping):
```bash
python network_sniffer.py -f "icmp" -c 5
```

## Screenshots

Several tests were conducted to demonstrate the program's functionality:

- **list_of_interfaces.png**: Display of available network interfaces on the system
- **-c 20.png**: Capture of 20 packets showing mixed TCP/UDP traffic
- **tcp port 80.png**: HTTP traffic capture with visible GET requests and responses
- **icmp.png**: ICMP packet capture during a ping operation to google.com

All screenshots are available in the `pictures/` directory.

## Learning Outcomes

Through this project, the following concepts were explored:
- Network packet structure (IP, TCP/UDP, payload)
- Distinctions between TCP (reliable connections such as web traffic), UDP (fast connections such as streaming), and ICMP (diagnostics such as ping)
- Utilization of Scapy for packet capture and analysis
- Understanding why modern web traffic is encrypted (HTTPS) and appears unreadable
- The necessity of administrator privileges for network traffic capture

## Important Notes

- Most web traffic utilizes HTTPS encryption, resulting in encrypted data display (this is expected behavior)
- PowerShell must be launched with administrator privileges for proper functionality
- Use Ctrl+C to terminate an unlimited capture session

This project provided valuable insights into network operations and packet analysis fundamentals.

