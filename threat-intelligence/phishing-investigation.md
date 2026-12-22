# Cyber Threat Intelligence Report: Credential Phishing Infrastructure Analysis

**Analyst:** Nelson Lukuyani  
**Date:** December 2026  
**Classification:** TLP:CLEAR (Public OSINT Lab)  
**Target Type:** Credential Harvesting / Brand Impersonation  

---

## 1. Executive Summary
A newly registered domain impersonating **[Target Brand, e.g., Microsoft 365 / Banking Portal]** was identified via public threat feeds. Passive OSINT and infrastructure analysis confirmed active credential-harvesting behavior hosted on **[Hosting Provider / ASN]**, registered **[X days]** prior to detection.

---

## 2. Indicators of Compromise (IoCs)
*(All indicators are defanged for safe handling)*

| Indicator Type | Defanged Value | Context / Role |
| :--- | :--- | :--- |
| **Phishing URL** | `hxxps://example-login-verify[.]com/auth` | Primary credential-harvesting landing page |
| **Root Domain** | `example-login-verify[.]com` | Registered on `[YYYY-MM-DD]` via `[Registrar]` |
| **Hosting IPv4** | `198[.]51[.]100[.]42` | Hosted on `[ASN & Cloud/Hosting Provider]` |
| **Page Title** | `"Sign in to your account"` | Mimics official login portal UI |

---

## 3. Technical & OSINT Findings
* **Domain Registration & Age:** WHOIS records show the domain was created on `[Date]`, indicating single-use campaign infrastructure.
* **Sandbox Behavior (`urlscan.io`):** Navigating to the initial URL triggers a `302` redirect to `[Final Path]`, loading a cloned login form designed to exfiltrate user credentials via HTTP `POST`.
* **Reputation & Threat Feeds (`VirusTotal` & `AbuseIPDB`):** Flagged by **[X/94]** security vendors as `Phishing`. Hosting IP scored **[X%]** confidence on AbuseIPDB.

---

## 4. Recommended Defensive & Mitigation Actions
1. **Perimeter & DNS Blocking:** Block the root domain (`example-login-verify[.]com`) and associated IP (`198[.]51[.]100[.]42`) across Secure Web Gateways (SWG), firewalls, and DNS resolvers.
2. **Email Gateway Rules:** Quarantine inbound emails containing links matching the defanged URL pattern or newly registered domains (< 30 days old).
3. **Registrar & Hosting Takedown:** Submit an abuse report to `[Registrar Abuse Contact]` and `[Hosting Provider Abuse Email]` with `urlscan.io` evidence for rapid takedown.
4. **User Awareness & Account Reset:** Audit proxy/DNS logs for any internal endpoints that queried the domain and force immediate password/MFA resets for affected accounts.

---

## 5. OSINT Evidence & Screenshots

### Sandbox Analysis (`urlscan.io`)
![urlscan.io Sandbox Capture](./screenshots/urlscan-sandbox.png)

### Vendor Detection Ratio (`VirusTotal`)
![VirusTotal Reputation Score](./screenshots/virustotal-detections.png)

### Domain Registration & Age (`WHOIS`)
![WHOIS Creation Date](./screenshots/whois-domain-age.png)
