# GTI Analysis Report
Generated on: 2026-07-31 13:32:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report provides a threat intelligence evaluation of the domain [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk), associated with Salisbury Sixth Form College in the UK higher/further education sector. Telemetry retrieved from VirusTotal / Google Threat Intelligence (GTI) indicates a clean operational profile with an overall vendor assessment verdict of **UNDETECTED** and an overall risk severity assessment of **NONE**. Out of 91 security vendor engines evaluating the root domain [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk), zero (0/91) flagged the infrastructure as malicious or suspicious.

Analysis of associated communicative endpoints including [http://www.salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/65628c65f463e15f6ed1cb2cfa97dfd12be60f8733499f59d784ad9cf5dbf3e1), [http://salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/002a3c578c2851b0bd4415838de55bcb4403787c78d228345301124558947b08), and [https://salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/4b90f3ea4a76bd8f8aae35b09685314b3b47a1a77ef00e1bac9f5f24d89bfe8a) similarly revealed consistent clean ratings across 92 reporting engines (0/92). Historical DNS resolutions demonstrate typical enterprise hosting lifecycle transitions across various cloud and infrastructure providers dating back to 2019, including IPs [77.95.113.11](https://www.virustotal.com/gui/ip-address/77.95.113.11), [139.162.200.189](https://www.virustotal.com/gui/ip-address/139.162.200.189), [35.189.92.45](https://www.virustotal.com/gui/ip-address/35.189.92.45), [68.183.42.101](https://www.virustotal.com/gui/ip-address/68.183.42.101), and [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98).

There are currently no indicators of active compromise, infrastructure hijacking, or malicious domain squatting identified in the dataset.

---

## II. Threat Actors and Campaigns

### Explicit Threat Actor & Campaign Identification
No specific Threat Actors or active Cyber Threat Campaigns are explicitly tied to [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) within the provided telemetry. 

### Strategic Threat Context
Although no active threat actor or campaign is correlated with [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) at this time, institutions within the academic (`.ac.uk`) domain ecosystem remain high-value targets for several adversary archetypes:
* **Credential Harvesting & Spear-Phishing Actors**: Threat groups frequently construct spoofed login portals targeting academic institution subdomains such as [mail.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/mail.salisbury6c.ac.uk) or [autodiscover.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.salisbury6c.ac.uk) to capture student and staff SSO credentials.
* **Initial Access Brokers (IABs) & Ransomware Affiliates**: Educational networks are frequently scanned for vulnerable remote services. Threat actors attempt to leverage stolen mail or VPN credentials to gain initial access for ransomware deployment.

Continuous monitoring is advised to ensure that legitimate subdomains like [www.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/www.salisbury6c.ac.uk) are not targeted for domain fronting or unauthorized sub-domain takeovers.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Maintain Defensive DNS & Mail Security Controls**: Enforce strict Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), and Domain-based Message Authentication, Reporting, and Conformance (DMARC) policies on [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) to prevent malicious domain spoofing.
2. **Infrastructure Auditing**: Periodically verify historical and active IP allocations (such as [77.95.113.11](https://www.virustotal.com/gui/ip-address/77.95.113.11) and [139.162.200.189](https://www.virustotal.com/gui/ip-address/139.162.200.189)) to ensure deprecated hosting providers do not leave orphaned CNAME or A records subject to domain takeover.
3. **Continuous Monitoring**: Establish proactive alerts for new subdomains created under [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) or unauthorized dynamic DNS alterations.

### Draft YARA Rule
Although no malicious files were identified in this evaluation, the following proactive baseline YARA rule is drafted to detect potential offline web phishing templates or malicious scripts attempting to spoof or reference [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) endpoints:

```yara
rule Detect_Salisbury6c_Phishing_Spoof {
    meta:
        description = "Detects web artifacts or HTML templates spoofing or referencing salisbury6c.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain = "salisbury6c.ac.uk" ascii wide nocase
        $mail_host = "mail.salisbury6c.ac.uk" ascii wide nocase
        $autodiscover = "autodiscover.salisbury6c.ac.uk" ascii wide nocase
        $form_post = "action=" ascii wide nocase
        $input_pass = "type=\"password\"" ascii wide nocase
    condition:
        $domain and ($mail_host or $autodiscover or ($form_post and $input_pass))
}
```

### Network Blocklist Candidates
* **Current Recommendation**: **Do NOT block** any of the evaluated IPs or domains in production environments.
* The domain [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk), its subdomains ([www.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/www.salisbury6c.ac.uk), [mail.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/mail.salisbury6c.ac.uk), [autodiscover.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.salisbury6c.ac.uk)), and historical IP addresses ([77.95.113.11](https://www.virustotal.com/gui/ip-address/77.95.113.11), [139.162.200.189](https://www.virustotal.com/gui/ip-address/139.162.200.189), [35.189.92.45](https://www.virustotal.com/gui/ip-address/35.189.92.45), [68.183.42.101](https://www.virustotal.com/gui/ip-address/68.183.42.101), and [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98)) represent legitimate infrastructure assets. Unnecessary blocklisting could disrupt legitimate academic operations and mail routing.

---

## IV. Key Threats Identified

The threat dataset was evaluated and categorized across standard severity tiers:

### 1. Critical Severity
* *No threats identified.*

### 2. High Severity
* *No threats identified.*

### 3. Medium / Low Severity
* *No threats identified.*

### Detailed Malicious File Analysis
* **Status**: 0 Malicious Files Observed.
* No malicious file hashes, payloads, drop files, or embedded executables were associated with [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) in the telemetry provided. Security vendor detection consensus across all associated web properties stands at 0 positive detections.

---

## V. Undetected/Benign Observations

All assets evaluated in this dataset were confirmed as benign and undetected. Below is a detailed breakdown of the legitimate operational assets and infrastructure identified:

### 1. Primary Domains and Subdomains
* **[salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk)**: Apex domain for Salisbury Sixth Form College. Flagged by 0/91 security vendors. Verdict: **UNDETECTED**.
* **[www.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/www.salisbury6c.ac.uk)**: Primary web hostname serving the institutional web presence.
* **[mail.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/mail.salisbury6c.ac.uk)**: Dedicated hostname for institutional webmail / email server gateway access.
* **[autodiscover.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.salisbury6c.ac.uk)**: Standard Exchange/Microsoft 365 Autodiscover service used by mail clients for automatic profile configuration.

### 2. Evaluated Communication URLs
* **[http://www.salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/65628c65f463e15f6ed1cb2cfa97dfd12be60f8733499f59d784ad9cf5dbf3e1)**: 0/92 vendor detections. Benign HTTP web root endpoint.
* **[http://salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/002a3c578c2851b0bd4415838de55bcb4403787c78d228345301124558947b08)**: 0/92 vendor detections. Benign apex HTTP web root endpoint.
* **[https://salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/4b90f3ea4a76bd8f8aae35b09685314b3b47a1a77ef00e1bac9f5f24d89bfe8a)**: 0/92 vendor detections. Secure HTTPS apex landing page.

### 3. Historical IP Resolutions Profile
The historical resolution chain for [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) reveals benign infrastructure evolution over time:
* **[77.95.113.11](https://www.virustotal.com/gui/ip-address/77.95.113.11)** (Resolved: 2023-11-02): Latest recorded hosting endpoint.
* **[139.162.200.189](https://www.virustotal.com/gui/ip-address/139.162.200.189)** (Resolved: 2021-02-01): Akamai/Linode infrastructure hosting.
* **[35.189.92.45](https://www.virustotal.com/gui/ip-address/35.189.92.45)** (Resolved: 2020-05-06): Google Cloud Platform (GCP) hosting endpoint.
* **[68.183.42.101](https://www.virustotal.com/gui/ip-address/68.183.42.101)** (Resolved: 2019-11-26): DigitalOcean infrastructure hosting.
* **[185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98)** (Resolved: 2019-03-12): Historical web hosting server.

**Conclusion**: The domain [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk) poses no current security risk to the organization, displaying no indications of malicious activity, malvertising, malware hosting, or C2 capability.

---

## Target (DOMAIN): [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/65628c65f463e15f6ed1cb2cfa97dfd12be60f8733499f59d784ad9cf5dbf3e1) *(Verdict: 0/92 malicious)*
  - [http://salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/002a3c578c2851b0bd4415838de55bcb4403787c78d228345301124558947b08) *(Verdict: 0/92 malicious)*
  - [https://salisbury6c.ac.uk/](https://www.virustotal.com/gui/url/4b90f3ea4a76bd8f8aae35b09685314b3b47a1a77ef00e1bac9f5f24d89bfe8a) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [77.95.113.11](https://www.virustotal.com/gui/ip-address/77.95.113.11) *(Date: 2023-11-02)*
  - [139.162.200.189](https://www.virustotal.com/gui/ip-address/139.162.200.189) *(Date: 2021-02-01)*
  - [35.189.92.45](https://www.virustotal.com/gui/ip-address/35.189.92.45) *(Date: 2020-05-06)*
  - [68.183.42.101](https://www.virustotal.com/gui/ip-address/68.183.42.101) *(Date: 2019-11-26)*
  - [185.24.99.98](https://www.virustotal.com/gui/ip-address/185.24.99.98) *(Date: 2019-03-12)*
- **Subdomains**:
  - [salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/salisbury6c.ac.uk)
  - [autodiscover.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.salisbury6c.ac.uk)
  - [mail.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/mail.salisbury6c.ac.uk)
  - [www.salisbury6c.ac.uk](https://www.virustotal.com/gui/domain/www.salisbury6c.ac.uk)
---