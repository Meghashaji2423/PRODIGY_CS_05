# 🔍 Network Packet Analyzer

## Prodigy Infotech Internship - Task 5

A powerful, educational network packet sniffer that captures, analyzes, and displays network traffic in real-time. Built with Python for Linux systems (Kali Linux compatible).

---

## ⚠️ LEGAL & ETHICAL NOTICE

**IMPORTANT - READ BEFORE USING**

This tool is created for **EDUCATIONAL PURPOSES ONLY**. By using this software, you agree to:

✅ **ONLY** use it on networks you own or have explicit written permission to monitor  
✅ **ONLY** use it for learning about network security and packet analysis  
✅ **NOT** use it for any illegal, malicious, or unauthorized activities  

❌ **DO NOT** use on public WiFi, corporate networks, or any network without permission  
❌ **DO NOT** capture sensitive information (passwords, personal data, financial info)  

**Unauthorized packet sniffing is ILLEGAL** in most countries and can result in:
- Criminal charges
- Heavy fines
- Imprisonment
- Permanent ban from network security careers

---

## 📋 Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage Guide](#usage-guide)
- [Understanding the Output](#understanding-the-output)
- [Examples](#examples)
- [Troubleshooting](#troubleshooting)
- [Technical Details](#technical-details)
- [Defense Against Sniffing](#defense-against-sniffing)
- [Project Structure](#project-structure)
- [License](#license)

---

## ✨ Features

### Core Features
- **Real-time packet capture** - Watch packets as they travel through your network
- **Multiple protocol support** - TCP, UDP, ICMP, ARP detection
- **Layer-by-layer analysis** - Ethernet, IP, TCP/UDP/ICMP headers
- **Payload extraction** - View actual data inside packets (first 200 bytes)
- **Colored terminal output** - Easy-to-read, color-coded information
- **BPF filter support** - Capture only specific traffic (e.g., 'tcp', 'port 80')

### Technical Features
- **Raw socket implementation** - Works with Python 3.13 (no Scapy issues)
- **Zero external dependencies** - Uses only Python standard library
- **Automatic interface detection** - Finds your active network interface
- **Interactive menu system** - Easy to use with guided prompts
- **Packet statistics** - Counts and categorizes captured packets

---

## 💻 Requirements

### System Requirements
- **OS:** Kali Linux, Ubuntu, or any Debian-based Linux
- **Python:** 3.6 or higher (tested on Python 3.13)
- **Permissions:** Root/sudo access (required for packet capture)
- **RAM:** 512MB minimum (1GB recommended)
- **Disk Space:** 50MB for code + log files

### Network Requirements
- Active network connection (Ethernet, WiFi, or Loopback)
- Network interface that supports promiscuous mode (optional)

---

## 🔧 Installation

### Step 1: Clone or Create Project Directory

```bash
# Create project folder
mkdir -p ~/prodigy_tasks/task5
cd ~/prodigy_tasks/task5

## 📁 Project Structure

PRODIGY_CS_05/
│
├── packet_sniffer.py      # Main packet sniffer
└── README.md              # Project documentation

## 📦 Requirements File
Create `requirements.txt`:
scapy>=2.4.5

## 📚 What I Learned
- How network packets are structured
- TCP/IP and protocol fundamentals
- Using Scapy for packet capture and analysis
- BPF filtering techniques
- Layer-by-layer packet analysis (Ethernet, IP, TCP/UDP/ICMP)
- Ethical use of network monitoring tools

## 🏢 Internship Details
**Company:** Prodigy InfoTech  
**Track:** Cyber Security  
**Task:** PRODIGY_CS_05  
**Duration:** March 2026 – April 2026

## 👤 Author
**Megha Shaji**  
🔗 [LinkedIn](https://www.linkedin.com/in/megha-shaji/)  
🐙 [GitHub](https://github.com/Meghashaji2423)

---
<div align="center">
⚠️ Use responsibly and ethically! ⚠️
</div>
