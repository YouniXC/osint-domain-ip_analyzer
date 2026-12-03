# OSINT Task 1: Multi-API Domain & IP Intelligence Analyzer

A Python script for **OSINT Lab Task 1** that queries five threat intelligence and network reconnaissance APIs, compares the results in a table, and exports the output to an Excel (`.xlsx`) workbook.

## Integrated OSINT APIs
1. **VirusTotal** – Domain reputation and multi-engine malware detection
2. **Shodan** – Internet-facing infrastructure, open ports, and service banners
3. **AlienVault OTX** – Community threat intelligence pulses
4. **AbuseIPDB** – IP abuse confidence score and historical blacklist reports
5. **IPinfo.io** – Autonomous System Number (ASN) and geolocation intelligence

## Requirements & Usage
```bash
pip install requests openpyxl
