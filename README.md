# 🛡️ PCAP File Analysis and Threat Detection Tool

## 📌 Overview
This project is a **cybersecurity analysis tool** designed to examine PCAP (Packet Capture) files for potential threats.  
It integrates multiple analysis modules into a single, menu-driven Python application.  

This project was developed as part of my **2nd year Cyber Security Year-End Project**.

## 🧰 Key Features
- **Global Header Analysis** – Validates PCAP structure and capture settings.  
- **DHCP Frame Analysis** – Extracts MAC/IP addresses and timestamps from DHCP traffic.  
- **Suspicious Domain Detection** – Identifies `.top` domains and checks their reputation using AbuseIPDB.  
- **Search Engine Activity Tracking** – Detects HTTP traffic linked to known search engines.

## 🧠 Technical Stack
- **Language:** Python  
- **Libraries:** `pyshark`, `tkinter`, `socket`, `requests`, `struct`, `re`  
- **Threat Intelligence:** AbuseIPDB API integration  
- **Interface:** CLI with color-coded outputs and file selection dialog

## 🪜 How It Works
1. Select a `.pcap` file through a GUI dialog.  
2. Choose analysis options from the menu.  
3. The tool performs packet analysis and displays results with clear threat indicators.  
4. Domains are cross-checked with AbuseIPDB to identify malicious activity.

## ⚡ Installation
```bash
# Clone the repository
git clone https://github.com/im-Lavan/PCAP-File-Threat-Analyzer.git
cd PCAP-File-Threat-Analyzer

# Install dependencies
pip install pyshark requests
```

## ▶️ Usage
```bash
python Final\ Security\ Tool.py
```
1. Select the PCAP file.  
2. Pick the desired analysis option(s):  
   - `1` Global Header  
   - `2` DHCP Frames  
   - `3` Suspicious Domains  
   - `4` Search Engine Activity  
   - or `all` to run everything.  

## 🧭 Project Modules
- `Global Header Analyzer` – Extracts and interprets PCAP file metadata.  
- `DHCP Frame Analyzer` – Maps device network configuration.  
- `Top Domain Analyzer` – Scans for suspicious domains and checks IP reputation.  
- `Search Engine Inspector` – Tracks search engine activity and visited links.  
- `Final Security Tool` – Integrated menu-driven application combining all modules.

## ⚠️ Limitations
- Only focuses on `.top` domains.  
- Cannot analyse encrypted HTTPS traffic.  
- Requires active internet connection for AbuseIPDB lookups.  
- API key should be stored securely (currently hardcoded for demonstration).

## 📚 References
- [AbuseIPDB](https://www.abuseipdb.com/)  
- [Comparitech – PCAP Guide](https://www.comparitech.com/net-admin/pcap-guide/)  
- [Netresec – What is a PCAP file](https://www.netresec.com/?page=Blog&month=2022-10&post=What-is-a-PCAP-file)  
- [Sysdig – Understanding PCAP format](https://sysdig.com/learn-cloud-native/what-is-a-pcap-file/)

## 👤 Author
Developed by **Lavan S** as part of Cyber Security Year-End Project (Year 2).
