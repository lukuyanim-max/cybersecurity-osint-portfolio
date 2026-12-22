# Automated IP IoC Enrichment Tool

A lightweight Python CLI utility that automates Threat Intelligence lookups for suspicious IP addresses using the AbuseIPDB v2 API and exports a triaged CSV report.

## Features
- Batch-reads IPv4 indicators from `sample_ips.csv`
- Queries AbuseIPDB for abuse confidence scores, report counts, ASN/ISP ownership, and country codes
- Automatically classifies indicators into `HIGH`, `MEDIUM`, or `LOW` risk tiers
- Securely reads API credentials via environment variables (no hardcoded keys)

## Setup & Usage
1. Install dependencies: `pip install -r requirements.txt`
2. Set your AbuseIPDB API key: `export ABUSEIPDB_API_KEY="your_api_key"`
3. Run the script: `python ioc_checker.py`
