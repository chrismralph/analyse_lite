# GTI Analysis Report
Generated on: 2026-07-31 13:09:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the target domain **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)** (associated with the Higher Education Policy Institute) using telemetry aggregated from Google Threat Intelligence (GTI) and VirusTotal. 

Based on multi-engine scanning and infrastructure resolution history, the current overall assessment verdict for **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)** is **UNDETECTED** with **NONE** flagged severity (**0 out of 91** security vendors flagged the domain as malicious). 

### Key Findings & Trends:
* **Clean Security Posture**: Security vendor engines unanimously treat the apex domain **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)** and subdomains like **[www.hepi.ac.uk](https://www.virustotal.com/gui/domain/www.hepi.ac.uk)** as clean, with no active malicious indicators or payloads associated with the domain.
* **Modernized Infrastructure**: Historical DNS resolution records indicate a transition from legacy dedicated web hosting to Cloudflare’s CDN/proxy infrastructure ([172.67.170.48](https://www.virustotal.com/gui/ip-address/172.67.170.48) and [104.21.28.23](https://www.virustotal.com/gui/ip-address/104.21.28.23)), providing standard Distributed Denial of Service (DDoS) mitigation and Web Application Firewall (WAF) protections.
* **Low Direct Threat Profile**: No active malware distributions, command-and-control (C2) activity, or phishing campaigns were detected linking directly to these assets at the time of reporting.

---

## II. Threat Actors and Campaigns

### Analysis of Associated Threat Actors
The current intelligence data contains **no explicit indicators** directly attributing **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)** or its infrastructure to any active Advanced Persistent Threat (APT) groups or cybercrime threat actor infrastructure. 

### Contextual Threat Assessment
Although no specific campaign is linked to this domain in the current telemetry:
* **Target Sector Risks**: Educational and policy research organizations frequently represent strategic targets for cyber-espionage threat actors (e.g., state-sponsored APTs interested in higher education policies, research data, or geopolitical analysis).
* **Credential Harvesting Vector**: Standard vulnerability vectors for higher education policy organizations often include spear-phishing or typosquatting campaigns targeting organizational staff, rather than direct domain infection.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Strict HTTPS & HSTS Policy**: Ensure all unencrypted HTTP traffic—such as requests to **[http://hepi.ac.uk/](https://www.virustotal.com/gui/url/d2420ff3bdee15a7b9ef26658a359305b3c602245ee1b84b513ecce7894b2cb7)** or **[http://www.hepi.ac.uk/](https://www.virustotal.com/gui/url/b3ccc6b872e31b0f29536d457677a06eeea3b2cf0f1c26e5cbe9e3824110d2bc)**—is strictly redirected to secure HTTPS, and enforce HTTP Strict Transport Security (HSTS) headers.
2. **Review Historical DNS Records**: Ensure legacy hosting environments associated with historical IP addresses—such as **[104.248.161.27](https://www.virustotal.com/gui/ip-address/104.248.161.27)**, **[31.25.185.230](https://www.virustotal.com/gui/ip-address/31.25.185.230)**, **[185.151.28.159](https://www.virustotal.com/gui/ip-address/185.151.28.159)**, and **[79.170.44.108](https://www.virustotal.com/gui/ip-address/79.170.44.108)**—have been completely decommissioned to prevent dangling DNS or sub-domain takeover risks.
3. **Continuous Domain Brand Protection**: Implement typosquatting and domain spoofing monitoring to protect organizational branding from phishing abuses.

### Draft YARA Rules
Because no malicious binaries or malicious files were detected in the telemetry for **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)**, a proactive detection YARA rule has been drafted to scan web server environments for unauthorized web shells or backdoor scripts that commonly target web content management systems:

```yara
rule Generic_Webshell_PHP_Obfuscated {
    meta:
        description = "Proactive detection rule for obfuscated PHP web shells in public web servers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_tag = "<?php" ascii lower
        $eval1 = "eval(base64_decode(" ascii
        $eval2 = "eval(gzinflate(" ascii
        $exec1 = "system($_POST" ascii
        $exec2 = "passthru($_REQUEST" ascii
        $exec3 = "shell_exec(" ascii
    condition:
        $php_tag at 0 and (any of ($eval*) or 2 of ($exec*))
}
```

### Network Blocklist Candidates
* **Malicious IPs / Domains**: **None**. Currently, zero IPs or domains from this dataset are flagged as malicious.
* **Monitored Domain Assets**:
  * Domain: **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)**
  * Domain/Subdomain: **[www.hepi.ac.uk](https://www.virustotal.com/gui/domain/www.hepi.ac.uk)**
* **Active Infrastructure (For Infrastructure Access Controls)**:
  * IP: **[172.67.170.48](https://www.virustotal.com/gui/ip-address/172.67.170.48)** (Cloudflare Anycast)
  * IP: **[104.21.28.23](https://www.virustotal.com/gui/ip-address/104.21.28.23)** (Cloudflare Anycast)

---

## IV. Key Threats Identified

### Malicious Files Assessment

| Risk Severity | Hash / File Name | Malicious Detections | Threat Description |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None | 0 / 0 | No critical threats or malicious files identified in telemetry. |
| **HIGH** | None | 0 / 0 | No high-risk malware payloads detected. |
| **MEDIUM** | None | 0 / 0 | No medium-risk PUPs, adware, or compromised scripts found. |
| **LOW / INFORMATIONAL** | Unencrypted Web Request Vector | N/A | Plaintext HTTP entry points (**[http://hepi.ac.uk/](https://www.virustotal.com/gui/url/d2420ff3bdee15a7b9ef26658a359305b3c602245ee1b84b513ecce7894b2cb7)** and **[http://www.hepi.ac.uk/](https://www.virustotal.com/gui/url/b3ccc6b872e31b0f29536d457677a06eeea3b2cf0f1c26e5cbe9e3824110d2bc)**) present theoretical MITM vectors if HSTS isn't fully enforced. |

---

## V. Undetected/Benign Observations

Analysis of associated URLs, IP addresses, and subdomains confirms benign activity across all evaluated targets.

### Evaluated URLs
All inspected URLs demonstrate clean safety ratings across 90+ security scanning vendors:
* **[https://hepi.ac.uk/](https://www.virustotal.com/gui/url/d39b5d609d97a39bea5893a555eb5be975e43893ef0bd7f3dbac2809906f0545)** (Verdict: 0/92 malicious) — Primary Secure Web Gateway Landing.
* **[https://www.hepi.ac.uk/](https://www.virustotal.com/gui/url/b6ce2dc1f7712851cc92b4a863e9e60203ea24cbd3653d2ecb4fe03c3561bf2c)** (Verdict: 0/92 malicious) — Primary Subdomain Web Gateway.
* **[http://hepi.ac.uk/](https://www.virustotal.com/gui/url/d2420ff3bdee15a7b9ef26658a359305b3c602245ee1b84b513ecce7894b2cb7)** (Verdict: 0/92 malicious) — Standard HTTP Entry Endpoint.
* **[http://www.hepi.ac.uk/](https://www.virustotal.com/gui/url/b3ccc6b872e31b0f29536d457677a06eeea3b2cf0f1c26e5cbe9e3824110d2bc)** (Verdict: 0/93 malicious) — Standard HTTP Subdomain Endpoint.
* **[https://hepi.ac.uk/2024/01/18/regional-research-capacity-what-role-in-levelling-up](https://www.virustotal.com/gui/url/8373330d9979b278ed783726a4bc19f20b08128a0fdae997dfa540b3ff3314e6)** (Verdict: 0/93 malicious) — Publication page link; verified safe.

### Associated Infrastructure & Subdomains
1. **Active Cloudflare CDNs**:
   * **[172.67.170.48](https://www.virustotal.com/gui/ip-address/172.67.170.48)** (First seen May 24, 2023)
   * **[104.21.28.23](https://www.virustotal.com/gui/ip-address/104.21.28.23)** (First seen May 24, 2023)
2. **Historical IP Resolutions**:
   * **[104.248.161.27](https://www.virustotal.com/gui/ip-address/104.248.161.27)** (DigitalOcean infrastructure, resolved July 31, 2019)
   * **[31.25.185.230](https://www.virustotal.com/gui/ip-address/31.25.185.230)** (Resolved December 16, 2018)
   * **[185.151.28.159](https://www.virustotal.com/gui/ip-address/185.151.28.159)** (Resolved July 11, 2018)
   * **[79.170.44.108](https://www.virustotal.com/gui/ip-address/79.170.44.108)** (Resolved June 17, 2018)
3. **Subdomains**:
   * **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)**
   * **[www.hepi.ac.uk](https://www.virustotal.com/gui/domain/www.hepi.ac.uk)**

### Conclusion
The target **[hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)** exhibits a clean posture with no current threat actor associations, malicious files, or blacklisting flags. Continued routine monitoring and maintaining web application firewall hygiene are recommended.

---

## Target (DOMAIN): [hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hepi.ac.uk/](https://www.virustotal.com/gui/url/d39b5d609d97a39bea5893a555eb5be975e43893ef0bd7f3dbac2809906f0545) *(Verdict: 0/92 malicious)*
  - [https://www.hepi.ac.uk/](https://www.virustotal.com/gui/url/b6ce2dc1f7712851cc92b4a863e9e60203ea24cbd3653d2ecb4fe03c3561bf2c) *(Verdict: 0/92 malicious)*
  - [http://hepi.ac.uk/](https://www.virustotal.com/gui/url/d2420ff3bdee15a7b9ef26658a359305b3c602245ee1b84b513ecce7894b2cb7) *(Verdict: 0/92 malicious)*
  - [https://hepi.ac.uk/2024/01/18/regional-research-capacity-what-role-in-levelling-up](https://www.virustotal.com/gui/url/8373330d9979b278ed783726a4bc19f20b08128a0fdae997dfa540b3ff3314e6) *(Verdict: 0/93 malicious)*
  - [http://www.hepi.ac.uk/](https://www.virustotal.com/gui/url/b3ccc6b872e31b0f29536d457677a06eeea3b2cf0f1c26e5cbe9e3824110d2bc) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.170.48](https://www.virustotal.com/gui/ip-address/172.67.170.48) *(Date: 2023-05-24)*
  - [104.21.28.23](https://www.virustotal.com/gui/ip-address/104.21.28.23) *(Date: 2023-05-24)*
  - [104.248.161.27](https://www.virustotal.com/gui/ip-address/104.248.161.27) *(Date: 2019-07-31)*
  - [31.25.185.230](https://www.virustotal.com/gui/ip-address/31.25.185.230) *(Date: 2018-12-16)*
  - [185.151.28.159](https://www.virustotal.com/gui/ip-address/185.151.28.159) *(Date: 2018-07-11)*
  - [79.170.44.108](https://www.virustotal.com/gui/ip-address/79.170.44.108) *(Date: 2018-06-17)*
- **Subdomains**:
  - [hepi.ac.uk](https://www.virustotal.com/gui/domain/hepi.ac.uk)
  - [www.hepi.ac.uk](https://www.virustotal.com/gui/domain/www.hepi.ac.uk)
---