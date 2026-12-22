import csv
import os
import sys
import requests

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
ABUSEIPDB_URL = "https://" + "api.abuseipdb.com" + "/api/v2/check"

def classify_risk(score: int) -> str:
    if score >= 75:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"

def check_ip(ip_address: str) -> dict:
    if not ABUSEIPDB_API_KEY:
        raise EnvironmentError(
            "ABUSEIPDB_API_KEY is not set. Export your real API key first."
        )

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip_address.strip(),
        "maxAgeInDays": 90,
    }

    response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=10)
    response.raise_for_status()
    data = response.json().get("data", {})

    score = data.get("abuseConfidenceScore", 0)
    return {
        "ip": data.get("ipAddress", ip_address),
        "risk_level": classify_risk(score),
        "abuse_score": score,
        "total_reports": data.get("totalReports", 0),
        "country": data.get("countryCode", "N/A"),
        "isp": data.get("isp", "N/A"),
        "usage_type": data.get("usageType", "N/A"),
    }

def main():
    input_file = "sample_ips.csv"
    output_file = "ioc_report.csv"

    if not os.path.exists(input_file):
        print(f"[-] Input file '{input_file}' not found.")
        sys.exit(1)

    results = []
    with open(input_file, mode="r", encoding="utf-8") as infile:
        reader = csv.DictReader(infile)
        for row in reader:
            ip = row.get("ip_address", "").strip()
            if not ip:
                continue
            try:
                record = check_ip(ip)
                results.append(record)
                print(
                    f"[+] {record['ip']} | Risk: {record['risk_level']} "
                    f"({record['abuse_score']}%) | ISP: {record['isp']}"
                )
            except requests.exceptions.RequestException as req_err:
                print(f"[-] API error for {ip}: {req_err}")
            except Exception as err:
                print(f"[-] Unexpected error for {ip}: {err}")

    if results:
        fieldnames = [
            "ip",
            "risk_level",
            "abuse_score",
            "total_reports",
            "country",
            "isp",
            "usage_type",
        ]
        with open(output_file, mode="w", newline="", encoding="utf-8") as outfile:
            writer = csv.DictWriter(outfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)
        print(f"\n[✓] Enrichment complete. Report saved to '{output_file}'.")

if __name__ == "__main__":
    main()
