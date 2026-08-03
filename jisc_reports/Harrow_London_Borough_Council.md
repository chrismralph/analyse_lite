# GTI Analysis Report
Generated on: 2026-07-31 13:08:06


## Executive AI Risk Report (Gemini)
# Cyber Threat Intelligence Executive Risk Report

**Target Domain:** [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk)  
**Report Date:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk), an educational institution web asset based in the United Kingdom. Aggregated security telemetry from VirusTotal and Google Threat Intelligence (GTI) yields a verdict of **UNDETECTED / BENIGN** with a risk severity score of **NONE** (0 out of 91 security vendor detections).

Key findings include:
* **Clean Reputation**: The primary domain [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk) and associated root URLs ([http://www.learnharrow.ac.uk/](https://www.virustotal.com/gui/url/1e1947e9e6db6b800db1d33fae6ca97f11df69eb401cc01b91c60c9be6622e56) and [http://learnharrow.ac.uk/](https://www.virustotal.com/gui/url/cfb0687faf044bf469a8365a329eb30438f29e53cb5e57c589836d6155a6835c)) show no current malicious flags across all scanning engines.
* **Modern Cloud Infrastructure**: Historical and active DNS resolutions demonstrate migration toward Cloudflare proxy infrastructure ([104.21.86.8](https://www.virustotal.com/gui/ip-address/104.21.86.8) and [172.67.213.185](https://www.virustotal.com/gui/ip-address/172.67.213.185)) alongside legacy hosting on Amazon Web Services ([35.178.217.129](https://www.virustotal.com/gui/ip-address/35.178.217.129)).
* **Exposed Administrative Attack Surface**: Multiple web administrative endpoints are configured as subdomains, including cPanel, Webmail, and WebDisk modules. While clean, these surfaces represent high-value targets for credential harvesting and brute-force attacks against educational platforms.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no explicit Threat Actor attribution** exists in relation to [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk) across public threat intelligence repositories. No Command-and-Control (C2) activity or targeted Advanced Persistent Threat (APT) campaigns were identified interacting with this infrastructure.

### Targeted Campaign Context
While no active campaigns were observed, academic domains (`.ac.uk`) are frequently targeted by opportunistic threat actors (e.g., Initial Access Brokers, credential harvesting campaigns, and phishing actors targeting cPanel/Webmail instances). Subdomains like [cpanel.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpanel.learnharrow.ac.uk) and [webmail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webmail.learnharrow.ac.uk) are classic vectors for credential theft if not protected by multi-factor authentication (MFA) and strict access controls.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Restrict Access to Administrative Interfaces**:
   * Enforce strict IP whitelisting or access via VPN for sensitive management interfaces including [cpanel.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpanel.learnharrow.ac.uk), [webdisk.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webdisk.learnharrow.ac.uk), and [test.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/test.learnharrow.ac.uk).
   * Mandate Multi-Factor Authentication (MFA) across all authentication endpoints on [webmail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webmail.learnharrow.ac.uk) and [mail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/mail.learnharrow.ac.uk).

2. **Decommission or Protect Staging Environments**:
   * Audit the exposure of [test.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/test.learnharrow.ac.uk) to prevent unpatched testing environments from becoming initial access vectors.

3. **Cloudflare WAF Optimization**:
   * Ensure active Web Application Firewall (WAF) proxy settings cover all edge IP resolutions, specifically [104.21.86.8](https://www.virustotal.com/gui/ip-address/104.21.86.8) and [172.67.213.185](https://www.virustotal.com/gui/ip-address/172.67.213.185), enforcing DDoS protection and bot mitigations.

### Proactive YARA Detection Rule

Because no malicious binary payloads were identified in the telemetry, the following draft YARA rule is designed for threat hunting against potential credential-harvesting phishing templates or spoofed landing pages targeting the institution's services:

```yara
rule Hunt_Academic_Phishing_LearnHarrow {
    meta:
        description = "Detects potential phishing landing pages targeting learnharrow.ac.uk user credentials"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence"
    strings:
        $domain = "learnharrow.ac.uk" ascii wide nocase
        $cpanel = "cPanel" ascii wide
        $webmail = "Webmail" ascii wide
        $login_form = "type=\"password\"" ascii wide nocase
        $auth_action = "action=" ascii wide nocase
    condition:
        uint16(0) != 0x5A4D and $domain and ($cpanel or $webmail) and $login_form and $auth_action
}
```

### Network Blocklist / Infrastructure Monitoring Candidates

The IPs below represent infrastructure hosting the target domain. While **not malicious**, these should be monitored for unexpected communication volume or rogue proxying if unauthenticated traffic spikes occur:

* **Cloudflare Anycast Proxy IPs** (Monitor/Do not block blindly):
  * [104.21.86.8](https://www.virustotal.com/gui/ip-address/104.21.86.8)
  * [172.67.213.185](https://www.virustotal.com/gui/ip-address/172.67.213.185)
* **Historical AWS Hosting Endpoint**:
  * [35.178.217.129](https://www.virustotal.com/gui/ip-address/35.178.217.129)

---

## IV. Key Threats Identified

Zero malicious files or high-severity threat payloads were identified in the telemetry for [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk). Below is the breakdown by severity level:

### Critical Severity Threats
* **None Identified**: No active exploits, malware payloads, or ransomware associations were observed.

### High Severity Threats
* **None Identified**: No known C2 callback servers or flagged malicious binaries associated with the infrastructure.

### Medium Severity Threats (Surface Exposure Risks)
* **Administrative Interface Exposure**: Public DNS resolution of administrative services creates an elevated risk surface for brute-force attacks and credential stuffing:
  * [cpanel.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpanel.learnharrow.ac.uk)
  * [webdisk.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webdisk.learnharrow.ac.uk)
  * [webmail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webmail.learnharrow.ac.uk)

### Low / Informational Severity Threats
* **Exposed Staging Subdomain**: The presence of [test.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/test.learnharrow.ac.uk) represents standard information disclosure that could aid attacker reconnaissance if left unmanaged.

---

## V. Undetected/Benign Observations

All observed domains, URLs, and underlying network infrastructure show zero security vendor detection hits and are evaluated as benign operating assets:

* **Primary Domain & Root Web Endpoints**:
  * [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk) (0/91 security engines)
  * [http://www.learnharrow.ac.uk/](https://www.virustotal.com/gui/url/1e1947e9e6db6b800db1d33fae6ca97f11df69eb401cc01b91c60c9be6622e56) (0/92 vendor flags)
  * [http://learnharrow.ac.uk/](https://www.virustotal.com/gui/url/cfb0687faf044bf469a8365a329eb30438f29e53cb5e57c589836d6155a6835c) (0/95 vendor flags)

* **Legitimate Institutional Subdomains**:
  * [www.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/www.learnharrow.ac.uk)
  * [mail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/mail.learnharrow.ac.uk)
  * [cpcalendars.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.learnharrow.ac.uk)
  * [cpcontacts.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.learnharrow.ac.uk)

* **Infrastructure IP Resolutions**:
  * [104.21.86.8](https://www.virustotal.com/gui/ip-address/104.21.86.8) (Active Cloudflare Reverse Proxy Node - 2025-11-30)
  * [172.67.213.185](https://www.virustotal.com/gui/ip-address/172.67.213.185) (Active Cloudflare Reverse Proxy Node - 2025-11-30)
  * [35.178.217.129](https://www.virustotal.com/gui/ip-address/35.178.217.129) (Historical AWS eu-west-2 Host Node - 2019-11-19)

**Conclusion**: The target entity displays a healthy domain threat posture with zero active threat indicators. Adherence to web application security best practices and attack surface reduction around cPanel subdomains will ensure continued protection against academic-focused threat actors.

---

## Target (DOMAIN): [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.learnharrow.ac.uk/](https://www.virustotal.com/gui/url/1e1947e9e6db6b800db1d33fae6ca97f11df69eb401cc01b91c60c9be6622e56) *(Verdict: 0/92 malicious)*
  - [http://learnharrow.ac.uk/](https://www.virustotal.com/gui/url/cfb0687faf044bf469a8365a329eb30438f29e53cb5e57c589836d6155a6835c) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.86.8](https://www.virustotal.com/gui/ip-address/104.21.86.8) *(Date: 2025-11-30)*
  - [172.67.213.185](https://www.virustotal.com/gui/ip-address/172.67.213.185) *(Date: 2025-11-30)*
  - [35.178.217.129](https://www.virustotal.com/gui/ip-address/35.178.217.129) *(Date: 2019-11-19)*
- **Subdomains**:
  - [learnharrow.ac.uk](https://www.virustotal.com/gui/domain/learnharrow.ac.uk)
  - [cpcalendars.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.learnharrow.ac.uk)
  - [cpcontacts.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.learnharrow.ac.uk)
  - [mail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/mail.learnharrow.ac.uk)
  - [webmail.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webmail.learnharrow.ac.uk)
  - [cpanel.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/cpanel.learnharrow.ac.uk)
  - [webdisk.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/webdisk.learnharrow.ac.uk)
  - [test.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/test.learnharrow.ac.uk)
  - [www.learnharrow.ac.uk](https://www.virustotal.com/gui/domain/www.learnharrow.ac.uk)
---