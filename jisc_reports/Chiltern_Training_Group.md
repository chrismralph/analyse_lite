# GTI Analysis Report
Generated on: 2026-07-31 12:57:52


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

**Target Analyzed:** [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk)  
**Report Date:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Vendors)  
**Overall Risk Severity:** NONE / BENIGN  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic domain [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk). Querying multi-source threat databases (VirusTotal/GTI) yielded a **0/91 security vendor detection rate**, resulting in an overall assessment verdict of **UNDETECTED** and a severity classification of **NONE**. 

The underlying infrastructure indicates that [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk) is routed through Cloudflare's Content Delivery Network (CDN) and edge protection infrastructure, as evidenced by recent IP resolutions such as [172.67.158.187](https://www.virustotal.com/gui/ip-address/172.67.158.187) and [104.21.73.75](https://www.virustotal.com/gui/ip-address/104.21.73.75). The associated main web URL [http://ctg.ac.uk/](https://www.virustotal.com/gui/url/db78c47cc6ecfc69e3fb2ef0add8a932734479dd9cdffbd0ab9c6bed190b6200) similarly evaluated cleanly across 71 security engines.

Despite the lack of active malicious indicators, the target domain maintains publicly accessible service infrastructure, including webmail ([webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk)), hosting administration ([cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk)), and learning management portals ([edulife.ctg.ac.uk](https://www.virustotal.com/gui/domain/edulife.ctg.ac.uk)). While clean, administrative exposures inherent to educational institutions remain primary targets for credential harvesting, phishing attacks, and spear-phishing campaigns. Security teams should maintain baseline monitoring over these endpoints.

---

## II. Threat Actors and Campaigns

Based on current aggregated intelligence and telemetry, **no Threat Actors or tracked Advanced Persistent Threat (APT) Groups** are associated with [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk) or its linked infrastructure. Furthermore, no active cyber campaigns (such as coordinated malware distribution, ransomware staging, or active phishing campaigns) were observed targeting or utilizing this domain.

### Threat Context Analysis
While no direct threat actor attribution exists, academic domains ending in `.ac.uk` frequently attract low-to-medium level opportunistic threats and credential harvesting campaigns targeting staff and student credentials. Threat vectors typically leverage exposed administration interfaces like [cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk) or authentication pages like [webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk). Continuous monitoring is advised to prevent domain hijack attempts or typosquatting campaigns mimicking these assets.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Access Control & Authentication Enforcement:**
   * Restrict or enforce strict Multi-Factor Authentication (MFA) on administrative portals including [cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk) and user portals such as [webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk).
   * Restrict access to control panels ([cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk)) via IP whitelisting or VPN tunnels where applicable.

2. **Email Security Alignment:**
   * Verify strong Sender Policy Framework (SPF), DomainKeys Identified Mail (DKIM), and Domain-based Message Authentication, Reporting, and Conformance (DMARC) policies (`p=reject`) for mail gateways operating via [mail.ctg.ac.uk](https://www.virustotal.com/gui/domain/mail.ctg.ac.uk) to prevent domain spoofing.

3. **CDN and WAF Policy Tuning:**
   * Maintain active Web Application Firewall (WAF) rules on Cloudflare edge IPs ([172.67.158.187](https://www.virustotal.com/gui/ip-address/172.67.158.187) and [104.21.73.75](https://www.virustotal.com/gui/ip-address/104.21.73.75)) to inspect traffic bound for [www.ctg.ac.uk](https://www.virustotal.com/gui/domain/www.ctg.ac.uk) and [edulife.ctg.ac.uk](https://www.virustotal.com/gui/domain/edulife.ctg.ac.uk).

### Threat Hunting YARA Rule Syntax

The following YARA rule is crafted to proactively hunt for malicious HTML phishing artifacts or spoofed login pages impersonating the login portals hosted under [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk):

```yara
rule Phish_Academic_Credential_Harvesting_CTG {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects phishing templates and unauthorized login forms targeting ctg.ac.uk webmail and cPanel systems"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence"
    strings:
        $domain = "ctg.ac.uk" ascii nocase
        $str_cpanel = "cpanel" ascii nocase
        $str_webmail = "webmail" ascii nocase
        $form_pass = "type=\"password\"" ascii nocase
        $form_user = "type=\"text\"" ascii nocase
    condition:
        uint16(0) != 0x5A4D and $domain and ($str_cpanel or $str_webmail) and ($form_pass and $form_user)
}
```

### Network Monitoring & Infrastructure Candidates

The following table categorizes all identified hostnames and historical IP infrastructure associated with [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk) for SIEM integration and passive logging monitoring:

| Identifier Type | Indicator / Infrastructure | Assessment / Category |
| :--- | :--- | :--- |
| **Domain (Main)** | [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk) | Benign Primary Domain |
| **Domain (Subdomain)** | [www.ctg.ac.uk](https://www.virustotal.com/gui/domain/www.ctg.ac.uk) | Main Web Interface |
| **Domain (Subdomain)** | [mail.ctg.ac.uk](https://www.virustotal.com/gui/domain/mail.ctg.ac.uk) | Mail Gateway |
| **Domain (Subdomain)** | [webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk) | Webmail Login Service |
| **Domain (Subdomain)** | [cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk) | Hosting Administration Portal |
| **Domain (Subdomain)** | [edulife.ctg.ac.uk](https://www.virustotal.com/gui/domain/edulife.ctg.ac.uk) | Academic Services Portal |
| **IP Address (Recent)** | [172.67.158.187](https://www.virustotal.com/gui/ip-address/172.67.158.187) | Cloudflare Proxy IP |
| **IP Address (Recent)** | [104.21.73.75](https://www.virustotal.com/gui/ip-address/104.21.73.75) | Cloudflare Proxy IP |
| **IP Address (Historical)**| [104.21.26.130](https://www.virustotal.com/gui/ip-address/104.21.26.130) | Historical Resolution (2021) |
| **IP Address (Historical)**| [172.67.168.73](https://www.virustotal.com/gui/ip-address/172.67.168.73) | Historical Resolution (2020) |
| **IP Address (Historical)**| [104.28.5.209](https://www.virustotal.com/gui/ip-address/104.28.5.209) | Historical Resolution (2019) |
| **IP Address (Historical)**| [104.28.4.209](https://www.virustotal.com/gui/ip-address/104.28.4.209) | Historical Resolution (2019) |
| **IP Address (Historical)**| [91.103.219.229](https://www.virustotal.com/gui/ip-address/91.103.219.229) | Legacy Hosting Server (2019) |
| **IP Address (Historical)**| [77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98) | Legacy Hosting Server (2019) |
| **IP Address (Historical)**| [185.11.240.12](https://www.virustotal.com/gui/ip-address/185.11.240.12) | Legacy Hosting Server (2019) |
| **IP Address (Historical)**| [74.201.154.208](https://www.virustotal.com/gui/ip-address/74.201.154.208) | Legacy Hosting Server (2015) |

---

## IV. Key Threats Identified

A complete audit of the dataset reveals **no malicious files, malware samples, or malicious URL endpoints** directly linked to the target. Below is the severity matrix breakdown for this dataset:

### Critical Severity
* *No threats identified in this category.*

### High Severity
* *No threats identified in this category.*

### Medium Severity
* *No threats identified in this category.*

### Low / Informational Exposure Vectors
* **Exposed Administrative Interfaces:** Subdomains [cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk) and [webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk) present minor risk surfaces standard for web hosting deployments. If unmanaged or poorly authenticated, these endpoints present risk vectors for automated brute-force attempts and credential stuffing.

---

## V. Undetected / Benign Observations

Analysis confirms that the primary domain [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk) and its queried HTTP service [http://ctg.ac.uk/](https://www.virustotal.com/gui/url/db78c47cc6ecfc69e3fb2ef0add8a932734479dd9cdffbd0ab9c6bed190b6200) are entirely benign and clean of malicious code. 

### Infrastructure Progression Analysis
Analysis of IP resolutions reveals a transition from traditional hosting infrastructure to edge cloud management:
* **Current Cloud Provisioning:** Resolves to Cloudflare IPs [172.67.158.187](https://www.virustotal.com/gui/ip-address/172.67.158.187) and [104.21.73.75](https://www.virustotal.com/gui/ip-address/104.21.73.75) (active as of May 2025). This provides DDoS protection and web application firewalls.
* **Historical Transitions:** The domain previously resolved to legacy hosted servers, including [91.103.219.229](https://www.virustotal.com/gui/ip-address/91.103.219.229), [77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98), [185.11.240.12](https://www.virustotal.com/gui/ip-address/185.11.240.12), and [74.201.154.208](https://www.virustotal.com/gui/ip-address/74.201.154.208). None of these historical points demonstrate persistent threat contamination, reflecting standard administrative infrastructure upgrades.

### Subdomain Functional Breakdown
* [www.ctg.ac.uk](https://www.virustotal.com/gui/domain/www.ctg.ac.uk): Standard organizational web frontend.
* [mail.ctg.ac.uk](https://www.virustotal.com/gui/domain/mail.ctg.ac.uk): Inbound/outbound SMTP server infrastructure.
* [webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk): Web-based client interface for organizational email access.
* [cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk): Web-hosting management panel.
* [edulife.ctg.ac.uk](https://www.virustotal.com/gui/domain/edulife.ctg.ac.uk): Educational portal/LMS service.

**Final Assessment:** Domain posture is clean and poses zero immediate threat. Standard perimeter defense hygiene and portal security measures should be maintained.

---

## Target (DOMAIN): [ctg.ac.uk](https://www.virustotal.com/gui/domain/ctg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ctg.ac.uk/](https://www.virustotal.com/gui/url/db78c47cc6ecfc69e3fb2ef0add8a932734479dd9cdffbd0ab9c6bed190b6200) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.158.187](https://www.virustotal.com/gui/ip-address/172.67.158.187) *(Date: 2025-05-06)*
  - [104.21.73.75](https://www.virustotal.com/gui/ip-address/104.21.73.75) *(Date: 2025-05-06)*
  - [104.21.26.130](https://www.virustotal.com/gui/ip-address/104.21.26.130) *(Date: 2021-04-12)*
  - [172.67.168.73](https://www.virustotal.com/gui/ip-address/172.67.168.73) *(Date: 2020-06-13)*
  - [104.28.5.209](https://www.virustotal.com/gui/ip-address/104.28.5.209) *(Date: 2019-12-05)*
  - [104.28.4.209](https://www.virustotal.com/gui/ip-address/104.28.4.209) *(Date: 2019-12-05)*
  - [91.103.219.229](https://www.virustotal.com/gui/ip-address/91.103.219.229) *(Date: 2019-11-21)*
  - [77.72.1.98](https://www.virustotal.com/gui/ip-address/77.72.1.98) *(Date: 2019-09-23)*
  - [185.11.240.12](https://www.virustotal.com/gui/ip-address/185.11.240.12) *(Date: 2019-09-12)*
  - [74.201.154.208](https://www.virustotal.com/gui/ip-address/74.201.154.208) *(Date: 2015-11-08)*
- **Subdomains**:
  - [mail.ctg.ac.uk](https://www.virustotal.com/gui/domain/mail.ctg.ac.uk)
  - [cpanel.ctg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.ctg.ac.uk)
  - [edulife.ctg.ac.uk](https://www.virustotal.com/gui/domain/edulife.ctg.ac.uk)
  - [webmail.ctg.ac.uk](https://www.virustotal.com/gui/domain/webmail.ctg.ac.uk)
  - [www.ctg.ac.uk](https://www.virustotal.com/gui/domain/www.ctg.ac.uk)
---