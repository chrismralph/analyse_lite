# GTI Analysis Report
Generated on: 2026-07-31 13:31:59


## Executive AI Risk Report (Gemini)
# Threat Intelligence Risk Report: Domain Profile & Infrastructure Assessment

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Assessed:** [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the domain [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk) utilizing aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). The overall risk assessment for this domain and its associated infrastructure is **BENIGN / UNDETECTED**, with a severity rating of **NONE**. Out of 91 security vendors evaluated, **0** flagged the target domain as malicious or suspicious.

The domain [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk) is associated with an official UK educational guidance platform (managed by the Russell Group). Historical and operational network telemetry reveals hosting on Amazon Web Services (AWS) infrastructure within the United Kingdom region, mapped to IP addresses [35.178.153.235](https://www.virustotal.com/gui/ip-address/35.178.153.235) and [52.56.126.239](https://www.virustotal.com/gui/ip-address/52.56.126.239). All evaluated communication channels and subdomains display a clean security posture. No active phishing campaigns, command-and-control (C2) infrastructure, or malware distribution mechanisms were observed during this analysis cycle.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on available threat intelligence telemetry, **no known Threat Actors** are associated with [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk) or its resolved hosting infrastructure ([35.178.153.235](https://www.virustotal.com/gui/ip-address/35.178.153.235) and [52.56.126.239](https://www.virustotal.com/gui/ip-address/52.56.126.239)). 

### Active Campaigns
There is no evidence of active exploitation, watering hole attacks, or adversary campaigns leveraging this infrastructure. 

* **Targeting Analysis:** Educational domains (`.ac.uk`) are high-value targets for credential harvesting, typosquatting, and web application compromise. While the legitimate domain [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk) is currently clean, organizations operating within the academic sector should remain vigilant against brand typosquatting or unauthorized subdomain creation that could facilitate spear-phishing campaigns.

---

## III. Actionable Summary

### Recommended Defensive Steps
1. **Infrastructure Monitoring:** Continue standard security monitoring of the subdomains [www.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/www.informedchoices.ac.uk) and [burnhamgrammar.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/burnhamgrammar.informedchoices.ac.uk) for unexpected DNS or configuration changes.
2. **HTTP Redirection Enforcements:** Ensure legacy unencrypted endpoints—such as [http://informedchoices.ac.uk/](https://www.virustotal.com/gui/url/d9bb6ebdddc3e5f760fe319d8c9606adfd098a2925c4b3054878e43f1a77a511) and [http://www.informedchoices.ac.uk/](https://www.virustotal.com/gui/url/935a4788ca74caad8ddbdabac06ee31419a09f00376d0dd4aa3349982716e0c8)—enforce strict HTTP Strict Transport Security (HSTS) and redirect automatically to secure TLS endpoints ([https://informedchoices.ac.uk/](https://www.virustotal.com/gui/url/979a0c6ad17b24728335ed0d7f4ddfd20ef8f8f498a9da1a546dff8cfcfa0022)).
3. **Subdomain Takeover Audits:** Conduct periodic audits of legacy subdomains (e.g., [burnhamgrammar.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/burnhamgrammar.informedchoices.ac.uk)) to ensure CNAME pointer integrity and prevent dangling DNS vulnerabilities.

### Draft YARA Rule Syntax
To assist in proactively detecting local file artifacts, phishing kits, or web-scraping instances attempting to spoof or reference this legitimate educational infrastructure, the following YARA rule is provided:

```yara
rule Hunt_Educational_Domain_References {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects references to Informed Choices domain and infrastructure within potential threat artifacts"
        severity = "Informational"
    strings:
        $d1 = "informedchoices.ac.uk" ascii wide nocase
        $d2 = "burnhamgrammar.informedchoices.ac.uk" ascii wide nocase
        $ip1 = "35.178.153.235" ascii wide
        $ip2 = "52.56.126.239" ascii wide
    condition:
        any of them
}
```

### Network Blocklist Candidates
* **Malicious IPs:** **None.** Blocklisting [35.178.153.235](https://www.virustotal.com/gui/ip-address/35.178.153.235) or [52.56.126.239](https://www.virustotal.com/gui/ip-address/52.56.126.239) is **NOT recommended**, as these represent shared or standard AWS hosting infrastructure serving legitimate academic content.
* **Malicious Domains:** **None.** Do **NOT** block [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk), [www.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/www.informedchoices.ac.uk), or [burnhamgrammar.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/burnhamgrammar.informedchoices.ac.uk), as this would cause operational false positives for users accessing legitimate educational services.

---

## IV. Key Threats Identified

A thorough analysis of all communicative elements, URLs, and resolved IP addresses yields zero malicious threat indicators.

### Threat Severity Categorization
* **Critical Severity:** 0 Threat Vectors Identified
* **High Severity:** 0 Threat Vectors Identified
* **Medium Severity:** 0 Threat Vectors Identified
* **Low / Info Severity:** 0 Malicious File Hashes Identified

No malicious payloads, executables, or scripts were observed executing from or hosted on [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk).

---

## V. Undetected/Benign Observations

All observed technical artifacts in this dataset demonstrate benign properties and standard academic infrastructure patterns.

### Evaluated Infrastructure & URLs
1. **Target Domain:** [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk)
   * **Vendor Verdict:** 0/91 Malicious (Undetected)
   * **Purpose:** Academic guidance portal providing information on post-16 subject choices for UK higher education.

2. **Associated URLs Analyzed:**
   * [https://informedchoices.ac.uk/](https://www.virustotal.com/gui/url/979a0c6ad17b24728335ed0d7f4ddfd20ef8f8f498a9da1a546dff8cfcfa0022) — **0/92 vendor detections** (Clean HTTPS root)
   * [http://informedchoices.ac.uk/](https://www.virustotal.com/gui/url/d9bb6ebdddc3e5f760fe319d8c9606adfd098a2925c4b3054878e43f1a77a511) — **0/92 vendor detections** (Clean HTTP root)
   * [https://www.informedchoices.ac.uk/](https://www.virustotal.com/gui/url/862a599b8647307685e73684eead2aafff5a6c995d648c36bb010b1d198d62c4) — **0/94 vendor detections** (Clean HTTPS www subdomain)
   * [http://www.informedchoices.ac.uk/](https://www.virustotal.com/gui/url/935a4788ca74caad8ddbdabac06ee31419a09f00376d0dd4aa3349982716e0c8) — **0/97 vendor detections** (Clean HTTP www subdomain)

3. **Subdomain Infrastructure:**
   * [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk) (Apex domain)
   * [www.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/www.informedchoices.ac.uk) (Standard web entry point)
   * [burnhamgrammar.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/burnhamgrammar.informedchoices.ac.uk) (Institutional/school-specific sub-route)

4. **IP Resolutions (AWS Cloud Infrastructure - London Region):**
   * [35.178.153.235](https://www.virustotal.com/gui/ip-address/35.178.153.235) — Historical resolution date: 2019-11-28. Vendor assessment clean.
   * [52.56.126.239](https://www.virustotal.com/gui/ip-address/52.56.126.239) — Historical resolution date: 2019-11-28. Vendor assessment clean.

### Conclusion
The target domain [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk) currently poses **no direct threat** to internal systems or network security. Threat intelligence teams should maintain passive logging without blocking access to these endpoints.

---

## Target (DOMAIN): [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://informedchoices.ac.uk/](https://www.virustotal.com/gui/url/979a0c6ad17b24728335ed0d7f4ddfd20ef8f8f498a9da1a546dff8cfcfa0022) *(Verdict: 0/92 malicious)*
  - [http://informedchoices.ac.uk/](https://www.virustotal.com/gui/url/d9bb6ebdddc3e5f760fe319d8c9606adfd098a2925c4b3054878e43f1a77a511) *(Verdict: 0/92 malicious)*
  - [https://www.informedchoices.ac.uk/](https://www.virustotal.com/gui/url/862a599b8647307685e73684eead2aafff5a6c995d648c36bb010b1d198d62c4) *(Verdict: 0/94 malicious)*
  - [http://www.informedchoices.ac.uk/](https://www.virustotal.com/gui/url/935a4788ca74caad8ddbdabac06ee31419a09f00376d0dd4aa3349982716e0c8) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [35.178.153.235](https://www.virustotal.com/gui/ip-address/35.178.153.235) *(Date: 2019-11-28)*
  - [52.56.126.239](https://www.virustotal.com/gui/ip-address/52.56.126.239) *(Date: 2019-11-28)*
- **Subdomains**:
  - [informedchoices.ac.uk](https://www.virustotal.com/gui/domain/informedchoices.ac.uk)
  - [burnhamgrammar.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/burnhamgrammar.informedchoices.ac.uk)
  - [www.informedchoices.ac.uk](https://www.virustotal.com/gui/domain/www.informedchoices.ac.uk)
---