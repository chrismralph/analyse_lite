# GTI Analysis Report
Generated on: 2026-07-31 12:59:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

An extensive threat intelligence assessment was performed for the domain **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** using current Google Threat Intelligence (GTI) and VirusTotal telemetry. Based on multi-engine scanning and infrastructure resolution history, **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** carries an overall assessment verdict of **UNDETECTED** with **NONE** overall severity across 91 security vendor engines. 

The domain belongs to an educational institutional framework (College and University Business Officers in the UK context), presenting standard operational subdomains including content delivery networks, enterprise device management endpoints, and email/marketing distribution infrastructure. Historical DNS resolution demonstrates migration across major cloud providers (AWS and OVH hosting). No active malicious payloads, direct command-and-control (C2) activity, or ongoing exploit campaigns were identified associated directly with this asset. Continuous baseline monitoring is recommended to ensure high-value educational infrastructure is protected against brand imposter and phishing risks.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the present time, **no specific Advanced Persistent Threat (APT) groups or known cybercriminal threat actors** are associated with **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** in the telemetry dataset. 

### Campaign Context & Industry Risk Assessment
While no malicious campaigns currently leverage **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** directly, academic and higher education operational networks (`.ac.uk` domains) remain high-value targets for various threat actors. Common risks facing academic institutions include:
* **Credential Harvesting:** Phishing campaigns impersonating academic portals to compromise institutional user accounts.
* **Domain Typosquatting:** Threat actors registering lookalike domains targeting higher education personnel.
* **Email Spoofing:** Misconfigured email subdomains (e.g., mail or marketing relay servers) abused for outbound spam/phishing distribution.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Continuous Domain & Subdomain Monitoring:** Implement automated monitoring for new subdomains created under **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** to prevent rogue endpoint provisioning.
2. **Email Security Enforcement:** Ensure rigid Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), and Domain-based Message Authentication, Reporting, and Conformance (DMARC) policies are configured, specifically around tracking subdomains like **[e.cubo.ac.uk](https://www.virustotal.com/gui/domain/e.cubo.ac.uk)** and **[url3554.cubo.ac.uk](https://www.virustotal.com/gui/domain/url3554.cubo.ac.uk)**.
3. **Endpoint Enrollment Auditing:** Monitor traffic pointing to **[enterpriseenrollment.cubo.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cubo.ac.uk)** to verify authorized Mobile Device Management (MDM) enrollment requests.

### Proactive Threat Hunting Rule
The following YARA rule is designed for proactive threat hunting within network web proxies and web scraping telemetry to detect suspicious HTML credential harvesters impersonating institutional portals under **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)**.

```yara
rule Hunt_Academic_Phishing_Landing_Page {
    meta:
        description = "Detects potential credential harvesting pages referencing target academic domain"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Baseline"
    strings:
        $domain = "cubo.ac.uk" ascii case_insensitive
        $input_pass = "type=\"password\"" ascii case_insensitive
        $form_action = "<form" ascii case_insensitive
    condition:
        all of ($*)
}
```

### Network Blocklist & Telemetry Monitoring Candidates
Because all identified IP addresses and subdomains are currently classified as benign, **active blocking is not recommended** at this time to prevent disruption of benign services. However, security teams should include the following infrastructure in passive SIEM/EDR monitoring logs:

#### Passive Infrastructure Telemetry Candidates (IP Addresses):
* **[57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91)** (OVH Hosting - Active 2025-12-04)
* **[57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34)** (OVH Hosting - Active 2024-05-29)
* **[54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76)** (OVH Hosting - Active 2023-04-05)
* **[35.173.82.140](https://www.virustotal.com/gui/ip-address/35.173.82.140)** (AWS US-East - Active 2019-10-23)
* **[35.169.50.49](https://www.virustotal.com/gui/ip-address/35.169.50.49)** (AWS US-East - Active 2019-10-23)
* **[35.174.132.21](https://www.virustotal.com/gui/ip-address/35.174.132.21)** (AWS US-East - Active 2019-10-23)

#### Observed Subdomains for Log Auditing:
* **[cdn.cubo.ac.uk](https://www.virustotal.com/gui/domain/cdn.cubo.ac.uk)**
* **[e.cubo.ac.uk](https://www.virustotal.com/gui/domain/e.cubo.ac.uk)**
* **[url3554.cubo.ac.uk](https://www.virustotal.com/gui/domain/url3554.cubo.ac.uk)**
* **[enterpriseenrollment.cubo.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cubo.ac.uk)**
* **[www.cubo.ac.uk](https://www.virustotal.com/gui/domain/www.cubo.ac.uk)**

---

## IV. Key Threats Identified

### Malicious File Analysis by Severity

* **Critical Severity Malicious Files:** None identified.
* **High Severity Malicious Files:** None identified.
* **Medium/Low Severity Malicious Files:** None identified.

No malicious files, scripts, or executable payloads were detected in direct association with **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** or its evaluated communication channels.

---

## V. Undetected/Benign Observations

Analysis of associated URLs and infrastructure confirms that all evaluated resources returned clean security engine verdicts.

### Evaluated Web URLs
* **[https://www.cubo.ac.uk/](https://www.virustotal.com/gui/url/0728e25b7b86544bea0faed4a7b7c737982180aa8c91ba53fcafc545e27fc12d)** — **0/92 Malicious Engines** (Primary HTTPS Portal)
* **[http://www.cubo.ac.uk/](https://www.virustotal.com/gui/url/8d3f103e32d77eeab211db0cb429097b61e9d987d72e1c419da8be94fa83d064)** — **0/92 Malicious Engines** (Primary HTTP Gateway / Redirect)
* **[https://cubo.ac.uk/](https://www.virustotal.com/gui/url/f2768d9c3b6ad8b2d5aa6bc27248a3492b5f0bd8a267717eab16d8b7f9ec8330)** — **0/97 Malicious Engines** (Apex HTTPS Entry Point)
* **[http://cubo.ac.uk/](https://www.virustotal.com/gui/url/8f3fa59d7fff801388be6add27cb833c4a8316e3829a3a0115a35e8ad9b1dc65)** — **0/71 Malicious Engines** (Apex HTTP Entry Point)

### Infrastructure & Subdomain Roles Analysis
* **[cdn.cubo.ac.uk](https://www.virustotal.com/gui/domain/cdn.cubo.ac.uk)**: Serves static web assets and resources for institutional web applications.
* **[e.cubo.ac.uk](https://www.virustotal.com/gui/domain/e.cubo.ac.uk)** & **[url3554.cubo.ac.uk](https://www.virustotal.com/gui/domain/url3554.cubo.ac.uk)**: Dedicated subdomains frequently leveraged for automated email communications, distribution newsletters, and click tracking metrics.
* **[enterpriseenrollment.cubo.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cubo.ac.uk)**: Standard domain record utilized by Microsoft Windows MDM / Enterprise Management protocols to support automated host registration.
* **[www.cubo.ac.uk](https://www.virustotal.com/gui/domain/www.cubo.ac.uk)**: Primary public-facing website node.

### Conclusion
The overall operational risk posture of **[cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)** is **LOW/BENIGN**. Threat intelligence teams should maintain standard logging procedures without enacting IP or domain block actions against these legitimate enterprise assets.

---

## Target (DOMAIN): [cubo.ac.uk](https://www.virustotal.com/gui/domain/cubo.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cubo.ac.uk/](https://www.virustotal.com/gui/url/0728e25b7b86544bea0faed4a7b7c737982180aa8c91ba53fcafc545e27fc12d) *(Verdict: 0/92 malicious)*
  - [http://www.cubo.ac.uk/](https://www.virustotal.com/gui/url/8d3f103e32d77eeab211db0cb429097b61e9d987d72e1c419da8be94fa83d064) *(Verdict: 0/92 malicious)*
  - [https://cubo.ac.uk/](https://www.virustotal.com/gui/url/f2768d9c3b6ad8b2d5aa6bc27248a3492b5f0bd8a267717eab16d8b7f9ec8330) *(Verdict: 0/97 malicious)*
  - [http://cubo.ac.uk/](https://www.virustotal.com/gui/url/8f3fa59d7fff801388be6add27cb833c4a8316e3829a3a0115a35e8ad9b1dc65) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [57.129.148.91](https://www.virustotal.com/gui/ip-address/57.129.148.91) *(Date: 2025-12-04)*
  - [57.128.141.34](https://www.virustotal.com/gui/ip-address/57.128.141.34) *(Date: 2024-05-29)*
  - [54.36.167.76](https://www.virustotal.com/gui/ip-address/54.36.167.76) *(Date: 2023-04-05)*
  - [35.173.82.140](https://www.virustotal.com/gui/ip-address/35.173.82.140) *(Date: 2019-10-23)*
  - [35.169.50.49](https://www.virustotal.com/gui/ip-address/35.169.50.49) *(Date: 2019-10-23)*
  - [35.174.132.21](https://www.virustotal.com/gui/ip-address/35.174.132.21) *(Date: 2019-10-23)*
- **Subdomains**:
  - [cdn.cubo.ac.uk](https://www.virustotal.com/gui/domain/cdn.cubo.ac.uk)
  - [e.cubo.ac.uk](https://www.virustotal.com/gui/domain/e.cubo.ac.uk)
  - [url3554.cubo.ac.uk](https://www.virustotal.com/gui/domain/url3554.cubo.ac.uk)
  - [enterpriseenrollment.cubo.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cubo.ac.uk)
  - [www.cubo.ac.uk](https://www.virustotal.com/gui/domain/www.cubo.ac.uk)
---