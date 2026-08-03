# GTI Analysis Report
Generated on: 2026-07-31 12:11:57


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Domain:** [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk)  
**Report Date:** July 31, 2026  
**Overall Risk Assessment:** LOW / INFORMATIONAL (0/91 Security Vendors Flagged)

---

## I. Executive Summary

An analysis of threat intelligence telemetry from VirusTotal and Google Threat Intelligence (GTI) for [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk) indicates an overall verdict of **UNDETECTED** with a severity rating of **NONE**. Out of 91 scanning engines, 0 security vendors identified malicious activity associated with the root domain or its associated core web endpoints.

The infrastructure reflects a typical academic and administrative network hosting environment. Key subdomains indicate reliance on cPanel/WHM control panels, Moodle Learning Management System (LMS) instances, and standard mail server configurations. Historical IP resolution analysis reveals a consistent migration across hosting environments between 2019 and 2024, resolving most recently to [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) (March 2024).

While no direct active threats or malicious payloads were identified in the telemetry, the exposure of public-facing administrative services (such as cPanel, WebHost Manager, and WebDisk) introduces operational exposure risks that require proactive hardening to prevent credential harvesting, brute-force attacks, or initial access compromises.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Cyber Campaigns** have been explicitly linked to [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk).

### Contextual Threat Analysis
Although no targeted threat campaigns were flagged in this dataset, educational infrastructure maintaining public management portals is routinely targeted by opportunistic threat actors, including:
* **Initial Access Brokers (IABs):** Threat actors seeking to exploit unpatched software vulnerabilities in public LMS platforms like Moodle ([moodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/moodle.academyofmusic.ac.uk), [amsmoodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/amsmoodle.academyofmusic.ac.uk)) or cPanel services ([cpanel.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/cpanel.academyofmusic.ac.uk), [whm.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/whm.academyofmusic.ac.uk)).
* **Credential Harvesters / Phishing Actors:** Leveraging user-facing mail endpoints ([webmail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webmail.academyofmusic.ac.uk), [mail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/mail.academyofmusic.ac.uk)) for credential theft campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Access Control & Interface Restrictions:**
   * Restrict access to administrative management services ([whm.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/whm.academyofmusic.ac.uk), [cpanel.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/cpanel.academyofmusic.ac.uk)) via administrative IP whitelisting or behind an internal VPN.
   * Disable unnecessary web features such as public WebDisk services ([webdisk.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webdisk.academyofmusic.ac.uk)) if not actively required.

2. **Authentication & Identity Hardening:**
   * Enforce mandatory Multi-Factor Authentication (MFA) across all email endpoints ([webmail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webmail.academyofmusic.ac.uk)) and LMS instances ([moodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/moodle.academyofmusic.ac.uk)).

3. **Infrastructure Audit & DNS Hygiene:**
   * Audit legacy IP addresses ([185.41.8.41](https://www.virustotal.com/gui/ip-address/185.41.8.41), [82.163.20.23](https://www.virustotal.com/gui/ip-address/82.163.20.23), [206.189.20.180](https://www.virustotal.com/gui/ip-address/206.189.20.180)) to verify that decommissioned infrastructure does not contain active DNS records susceptible to subdomain takeover.

---

### Detection Artifacts & YARA Rule Syntax

To proactively detect potential PHP webshells or backdoor upload attempts targeting administrative hosting interfaces (e.g., cPanel or Moodle web roots), the following YARA rule is recommended for endpoint and network monitoring:

```yara
rule Hunt_Webshell_PHP_Generic {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects generic suspicious PHP webshell artifacts and obfuscated execution commands on web servers."
        date = "2026-07-31"
        severity = "High"
    strings:
        $php = "<?php"
        $exec1 = "eval(base64_decode(" nocase
        $exec2 = "system($_POST" nocase
        $exec3 = "shell_exec($_POST" nocase
        $exec4 = "passthru($_REQUEST" nocase
    condition:
        $php and 1 of ($exec*)
}
```

---

### Network Infrastructure Monitoring Candidates

The following historical and active network artifacts connected to [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk) should be integrated into threat intelligence platform (TIP) monitoring lists for telemetry tracking:

#### Associated IP Addresses
* [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Active Resolution - March 2024)*
* [206.189.20.180](https://www.virustotal.com/gui/ip-address/206.189.20.180) *(Historical Resolution - March 2022)*
* [82.163.20.23](https://www.virustotal.com/gui/ip-address/82.163.20.23) *(Historical Resolution - December 2019)*
* [185.41.8.41](https://www.virustotal.com/gui/ip-address/185.41.8.41) *(Historical Resolution - July 2019)*

#### Domain Infrastructure & Subdomains
* [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk)
* [www.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/www.academyofmusic.ac.uk)
* [mailserver.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/mailserver.academyofmusic.ac.uk)
* [smtp.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/smtp.academyofmusic.ac.uk)
* [campaign.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/campaign.academyofmusic.ac.uk)
* [amsmoodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/amsmoodle.academyofmusic.ac.uk)
* [cpanel.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/cpanel.academyofmusic.ac.uk)
* [moodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/moodle.academyofmusic.ac.uk)
* [ns1.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/ns1.academyofmusic.ac.uk)
* [ns2.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/ns2.academyofmusic.ac.uk)
* [server1.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/server1.academyofmusic.ac.uk)
* [webdisk.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webdisk.academyofmusic.ac.uk)
* [whm.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/whm.academyofmusic.ac.uk)
* [webmail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webmail.academyofmusic.ac.uk)
* [mail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/mail.academyofmusic.ac.uk)

---

## IV. Key Threats Identified

A deep review of the dataset confirms **zero high-severity malicious file hashes or active threat payloads** targeting or originating from [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk). Threat findings are structured below by operational exposure severity:

### Critical / High Severity Threats
* *None Identified:* No vendor engines have reported active malware, command-and-control (C2) activity, or malicious file hosting associated with this domain.

### Medium Severity Risks (Operational Surface Exposure)
* **Exposed Administrative Management Infrastructure:**
  * Portals including [whm.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/whm.academyofmusic.ac.uk), [cpanel.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/cpanel.academyofmusic.ac.uk), and [webdisk.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webdisk.academyofmusic.ac.uk) provide full server administrative capabilities if compromised. Exposure to the public internet enables brute-force and credential stuffing attacks.

### Low Severity Risks (Information Disclosure & Legacy Formats)
* **Exposed User Email Syntax Endpoint:**
  * Detection telemetry includes a submission for [http://dave.phillips@academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/e23440d1bd107725cd068ac8d009ed7b0463b79125395c781d86159bf9988c91). While rated 0/96 malicious, URL formats containing inline email user accounts can lead to targeted spear-phishing or user enumeration.

---

## V. Undetected/Benign Observations

### Evaluation of Undetected Endpoints
All scanned URL variants for [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk) consistently demonstrated benign verdicts across all security vendors:

* **[https://academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/14e55b24a9c6d3f7cc4d1a25a323b14dea4f38b112557eb99a5be207e5597b99)**  
  *Verdict:* 0/92 Malicious Engines. Confirmed safe landing point.
* **[http://www.academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/626418fe4ecf8e0445520c989398768d7035e084349cc4b1c2a71c16bb031be0)**  
  *Verdict:* 0/92 Malicious Engines. Standard HTTP redirect endpoint.
* **[http://academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/05e1e2f573d9dc120f77d170d0c50b4fe48b5d1a1ff31a611b776d457fa77901)**  
  *Verdict:* 0/92 Malicious Engines. Standard root HTTP endpoint.
* **[https://www.academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/049a614e2370f2f97c3089ca05394bae111ba5d5e9385de9b3703dc7bd8f1eb0)**  
  *Verdict:* 0/94 Malicious Engines. Fully secured HTTPS main site host.
* **[http://dave.phillips@academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/e23440d1bd107725cd068ac8d009ed7b0463b79125395c781d86159bf9988c91)**  
  *Verdict:* 0/96 Malicious Engines. Clean status.

### Historical Infrastructure Analysis
The timeline of IP resolutions illustrates stable hosting progression over five years:
1. **July 25, 2019:** Resolved to [185.41.8.41](https://www.virustotal.com/gui/ip-address/185.41.8.41)
2. **December 06, 2019:** Resolved to [82.163.20.23](https://www.virustotal.com/gui/ip-address/82.163.20.23)
3. **March 02, 2022:** Resolved to [206.189.20.180](https://www.virustotal.com/gui/ip-address/206.189.20.180)
4. **March 12, 2024:** Resolved to [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21)

This infrastructure history reflects controlled host migrations without signs of rapid fast-flux DNS behavior or malicious redirection hijacking typically associated with malicious domain takeover. Continuous routine monitoring is recommended to maintain this security posture.

---

## Target (DOMAIN): [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/14e55b24a9c6d3f7cc4d1a25a323b14dea4f38b112557eb99a5be207e5597b99) *(Verdict: 0/92 malicious)*
  - [http://www.academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/626418fe4ecf8e0445520c989398768d7035e084349cc4b1c2a71c16bb031be0) *(Verdict: 0/92 malicious)*
  - [http://academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/05e1e2f573d9dc120f77d170d0c50b4fe48b5d1a1ff31a611b776d457fa77901) *(Verdict: 0/92 malicious)*
  - [https://www.academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/049a614e2370f2f97c3089ca05394bae111ba5d5e9385de9b3703dc7bd8f1eb0) *(Verdict: 0/94 malicious)*
  - [http://dave.phillips@academyofmusic.ac.uk/](https://www.virustotal.com/gui/url/e23440d1bd107725cd068ac8d009ed7b0463b79125395c781d86159bf9988c91) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2024-03-12)*
  - [206.189.20.180](https://www.virustotal.com/gui/ip-address/206.189.20.180) *(Date: 2022-03-02)*
  - [82.163.20.23](https://www.virustotal.com/gui/ip-address/82.163.20.23) *(Date: 2019-12-06)*
  - [185.41.8.41](https://www.virustotal.com/gui/ip-address/185.41.8.41) *(Date: 2019-07-25)*
- **Subdomains**:
  - [mailserver.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/mailserver.academyofmusic.ac.uk)
  - [smtp.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/smtp.academyofmusic.ac.uk)
  - [campaign.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/campaign.academyofmusic.ac.uk)
  - [amsmoodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/amsmoodle.academyofmusic.ac.uk)
  - [cpanel.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/cpanel.academyofmusic.ac.uk)
  - [moodle.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/moodle.academyofmusic.ac.uk)
  - [ns1.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/ns1.academyofmusic.ac.uk)
  - [ns2.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/ns2.academyofmusic.ac.uk)
  - [server1.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/server1.academyofmusic.ac.uk)
  - [webdisk.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webdisk.academyofmusic.ac.uk)
  - [whm.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/whm.academyofmusic.ac.uk)
  - [webmail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/webmail.academyofmusic.ac.uk)
  - [www.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/www.academyofmusic.ac.uk)
  - [mail.academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/mail.academyofmusic.ac.uk)
  - [academyofmusic.ac.uk](https://www.virustotal.com/gui/domain/academyofmusic.ac.uk)
---