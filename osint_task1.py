import socket
import requests
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill

# ==========================================
# ALL 5 API KEYS POPULATED
# ==========================================
API_KEYS = {
    "virustotal": "fc480434359f3928044b830d01dd9d30fc2e139e794cf4ab729521f20cca4eec",
    "shodan": "UFdofjVyL8AcovCjQAHVr5idOfs8IJ6e",
    "alienvault_otx": "e6d6520c50178420da340accb6453f2644151da3a765a443b65e18a74b72651c",
    "abuseipdb": "619f351631e65b48c104c1826b43ea5000dc7ccd1d699b4a5417bd75678d97c556852841664e0cc2",
    "ipinfo": "48218bf17d362b",
}


def resolve_ip(domain: str) -> str | None:
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def query_virustotal(domain: str) -> dict:
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": API_KEYS["virustotal"]}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "OSINT Tool": "VirusTotal",
                "Intelligence Category": "Malware & Domain Reputation",
                "Status": "Success",
                "Key Findings": (
                    f"Malicious: {stats.get('malicious', 0)}, "
                    f"Suspicious: {stats.get('suspicious', 0)}, "
                    f"Harmless: {stats.get('harmless', 0)} | "
                    f"Registrar: {attrs.get('registrar', 'N/A')}"
                ),
            }
        return {"OSINT Tool": "VirusTotal", "Intelligence Category": "Malware & Domain Reputation", "Status": f"HTTP {r.status_code}", "Key Findings": r.text[:120]}
    except Exception as e:
        return {"OSINT Tool": "VirusTotal", "Intelligence Category": "Malware & Domain Reputation", "Status": "Error", "Key Findings": str(e)}


def query_shodan(ip: str | None) -> dict:
    if not ip:
        return {"OSINT Tool": "Shodan", "Intelligence Category": "Open Ports & Infrastructure", "Status": "Failed", "Key Findings": "Could not resolve domain IP"}
    url = f"https://api.shodan.io/shodan/host/{ip}?key={API_KEYS['shodan']}"
    try:
        r = requests.get(url, timeout=15)
        if r.status_code == 200:
            data = r.json()
            return {
                "OSINT Tool": "Shodan",
                "Intelligence Category": "Open Ports & Infrastructure",
                "Status": "Success",
                "Key Findings": (
                    f"IP: {ip} | Org: {data.get('org', 'N/A')} | "
                    f"ISP: {data.get('isp', 'N/A')} | Open Ports: {data.get('ports', [])}"
                ),
            }
        return {"OSINT Tool": "Shodan", "Intelligence Category": "Open Ports & Infrastructure", "Status": f"HTTP {r.status_code}", "Key Findings": r.text[:120]}
    except Exception as e:
        return {"OSINT Tool": "Shodan", "Intelligence Category": "Open Ports & Infrastructure", "Status": "Error", "Key Findings": str(e)}


def query_alienvault_otx(domain: str) -> dict:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
    headers = {"X-OTX-API-KEY": API_KEYS["alienvault_otx"]}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)
            return {
                "OSINT Tool": "AlienVault OTX",
                "Intelligence Category": "Threat Intelligence Pulses",
                "Status": "Success",
                "Key Findings": f"Threat Pulses: {pulse_count} | Alexa Rank: {data.get('alexa', 'N/A')}",
            }
        return {"OSINT Tool": "AlienVault OTX", "Intelligence Category": "Threat Intelligence Pulses", "Status": f"HTTP {r.status_code}", "Key Findings": r.text[:120]}
    except Exception as e:
        return {"OSINT Tool": "AlienVault OTX", "Intelligence Category": "Threat Intelligence Pulses", "Status": "Error", "Key Findings": str(e)}


def query_abuseipdb(ip: str | None) -> dict:
    if not ip:
        return {"OSINT Tool": "AbuseIPDB", "Intelligence Category": "IP Abuse & Blacklist History", "Status": "Failed", "Key Findings": "Could not resolve domain IP"}
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": API_KEYS["abuseipdb"]}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        r = requests.get(url, headers=headers, params=params, timeout=15)
        if r.status_code == 200:
            data = r.json().get("data", {})
            return {
                "OSINT Tool": "AbuseIPDB",
                "Intelligence Category": "IP Abuse & Blacklist History",
                "Status": "Success",
                "Key Findings": (
                    f"Abuse Score: {data.get('abuseConfidenceScore', 0)}% | "
                    f"Total Reports: {data.get('totalReports', 0)} | "
                    f"Usage Type: {data.get('usageType', 'N/A')} | "
                    f"ISP: {data.get('isp', 'N/A')}"
                ),
            }
        return {"OSINT Tool": "AbuseIPDB", "Intelligence Category": "IP Abuse & Blacklist History", "Status": f"HTTP {r.status_code}", "Key Findings": r.text[:120]}
    except Exception as e:
        return {"OSINT Tool": "AbuseIPDB", "Intelligence Category": "IP Abuse & Blacklist History", "Status": "Error", "Key Findings": str(e)}


def query_ipinfo(ip: str | None) -> dict:
    if not ip:
        return {"OSINT Tool": "IPinfo.io", "Intelligence Category": "ASN & Geolocation Intelligence", "Status": "Failed", "Key Findings": "Could not resolve domain IP"}
    url = f"https://api.ipinfo.io/lite/{ip}"
    headers = {"Authorization": f"Bearer {API_KEYS['ipinfo']}"}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json()
            return {
                "OSINT Tool": "IPinfo.io",
                "Intelligence Category": "ASN & Geolocation Intelligence",
                "Status": "Success",
                "Key Findings": (
                    f"ASN: {data.get('asn', 'N/A')} ({data.get('as_name', 'N/A')}) | "
                    f"AS Domain: {data.get('as_domain', 'N/A')} | "
                    f"Country: {data.get('country', 'N/A')}, {data.get('continent', 'N/A')}"
                ),
            }
        return {"OSINT Tool": "IPinfo.io", "Intelligence Category": "ASN & Geolocation Intelligence", "Status": f"HTTP {r.status_code}", "Key Findings": r.text[:120]}
    except Exception as e:
        return {"OSINT Tool": "IPinfo.io", "Intelligence Category": "ASN & Geolocation Intelligence", "Status": "Error", "Key Findings": str(e)}


def export_to_excel(rows: list[dict], target_domain: str):
    filename = f"{target_domain.replace('.', '_')}_osint_comparison.xlsx"
    wb = Workbook()
    ws = wb.active
    ws.title = "OSINT Comparison"

    headers = ["Target Website", "OSINT Tool", "Intelligence Category", "Status", "Key Findings"]
    ws.append(headers)

    header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="left", vertical="center")

    for row in rows:
        ws.append([
            target_domain,
            row["OSINT Tool"],
            row["Intelligence Category"],
            row["Status"],
            row["Key Findings"],
        ])

    for col in ws.columns:
        max_len = max(len(str(cell.value or "")) for cell in col)
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 85)
        for cell in col:
            if cell.row > 1:
                cell.alignment = Alignment(vertical="top", wrap_text=True)

    wb.save(filename)

    print("\n=== OSINT COMPARISON TABLE ===")
    header_fmt = f"{'OSINT Tool':<16} | {'Intelligence Category':<30} | {'Status':<10} | Key Findings"
    print(header_fmt)
    print("-" * len(header_fmt))
    for r in rows:
        print(f"{r['OSINT Tool']:<16} | {r['Intelligence Category']:<30} | {r['Status']:<10} | {r['Key Findings']}")
    print(f"\n[+] Excel report saved to: {filename}")


def main():
    target = input("Enter target domain (e.g., scanme.nmap.org): ").strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0]

    ip = resolve_ip(target)
    print(f"[*] Analyzing {target} (Resolved IP: {ip})...\n")

    results = [
        query_virustotal(target),
        query_shodan(ip),
        query_alienvault_otx(target),
        query_abuseipdb(ip),
        query_ipinfo(ip),
    ]

    export_to_excel(results, target)


if __name__ == "__main__":
    main()