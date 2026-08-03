# GTI Analysis Report
Generated on: 2026-07-31 13:07:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Domain Assessment

**Target Domain:** [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** LOW / INFORMATIONAL (0/91 Malicious Detections)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk), an educational domain associated with Goodenough College (UK). Multi-engine security telemetry evaluated across 91 threat detection vendors indicates **zero malicious activity**, resulting in an overall verdict of **UNDETECTED / BENIGN**.

Analysis of the domain's operational footprint identified 15 subdomains, 6 associated URL resources, and 3 historical IP address resolutions. Key subdomains represent critical administrative, authentication, remote access, and institutional management systems (e.g., VPNs, SSO authentication, residence management, and staging environments). While no active compromise or malicious hosting was identified during this assessment, the exposed operational surface—specifically staging environments and remote access portals—presents potential vector points for adversary targeting if left unmonitored.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, **no threat actors** are directly linked or attributed to [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk) within the analyzed telemetry. 

### Associated Campaigns
No active cyber espionage, ransomware, or widespread phishing campaigns were observed using [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk) or its subdomains as Command and Control (C2) infrastructure or payload distribution points.

*Note for Security Operations:* The Higher Education sector is frequently targeted by opportunistic threat actors (such as credential access brokers and phishing threat groups) seeking access to academic research, VPN credentials, and sensitive student/staff identity data. Continued threat hunting around exposed authentication endpoints remains recommended despite current clean status.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Secure Exposed Remote Access & Authentication Endpoints:**
   * Enforce Multi-Factor Authentication (MFA) across critical gateways, specifically [vpn.goodenough.ac.uk](https://www.virustotal.com/gui/domain/vpn.goodenough.ac.uk), [auth.goodenough.ac.uk](https://www.virustotal.com/gui/domain/auth.goodenough.ac.uk), and [password.goodenough.ac.uk](https://www.virustotal.com/gui/domain/password.goodenough.ac.uk).
   * Restrict access to internal-only portals via IP whitelisting or zero-trust network access (ZTNA).

2. **Decommission or Restrict Staging and Testing Subdomains:**
   * Restrict public access to non-production environments such as [stage.goodenough.ac.uk](https://www.virustotal.com/gui/domain/stage.goodenough.ac.uk), [test.goodenough.ac.uk](https://www.virustotal.com/gui/domain/test.goodenough.ac.uk), and [portaltest.goodenough.ac.uk](https://www.virustotal.com/gui/domain/portaltest.goodenough.ac.uk) to prevent information disclosure or exploitation of unpatched staging applications.

3. **Domain & Subdomain Takeover Monitoring:**
   * Continuously audit DNS records for inactive subdomains pointed to third-party CNAMEs to mitigate the risk of subdomain takeover.

---

### Proactive Detection: YARA Rule
Although no malicious binaries were identified in this telemetry dataset, the following proactive YARA rule is provided to detect potential phishing kits or credential harvesting artifacts targeting Goodenough College web services:

```yara
rule Phish_Targeting_Goodenough_College {
    meta:
        author = "Senior Threat Intelligence Analyst"
        description = "Detects credential harvesting templates or fake login pages spoofing Goodenough College authentication portals"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $org_name = "Goodenough College" ascii wide nocase
        $domain_ref = "goodenough.ac.uk" ascii wide nocase
        $html_form = "<form" ascii wide nocase
        $pass_field = "type=\"password\"" ascii wide nocase
        $auth_portal = "auth.goodenough.ac.uk" ascii wide nocase
    condition:
        ($org_name or $domain_ref) and $html_form and $pass_field and not $auth_portal
}
```

---

### Network Blocklist Candidates
Because all infrastructure elements returned clean verdicts across vendor engines, **no indicators are recommended for inbound/outbound blocking at this time**. Blocking these targets would disrupt legitimate academic services.

* **Malicious Domains:** None identified.
* **Malicious IP Addresses:** None identified.

---

## IV. Key Threats Identified

No active malicious files, payloads, or malware infrastructure were identified in the telemetry for [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk).

| Severity Level | Indicator / File Hash | Threat Classification | Details & Impact |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | *None* | N/A | No critical-severity payloads or active exploitation observed. |
| **HIGH** | *None* | N/A | No high-severity threats detected. |
| **MEDIUM** | *None* | N/A | No medium-severity threats detected. |
| **LOW / INFORMATIONAL** | Exposed Authentication / VPN Surface | Operational Risk | Exposed portals ([vpn.goodenough.ac.uk](https://www.virustotal.com/gui/domain/vpn.goodenough.ac.uk), [auth.goodenough.ac.uk](https://www.virustotal.com/gui/domain/auth.goodenough.ac.uk)) represent potential targets for password spraying or brute-force attacks. |

---

## V. Undetected/Benign Observations

All associated domain resources, URLs, and IP resolutions analyzed during this review returned 0 vendor detections, confirming legitimate institutional usage.

### Evaluated Web Resources & URLs
The following main endpoints were evaluated and confirmed clean (0 flags across 92 to 97 security vendors):
* Main Web Server: [https://www.goodenough.ac.uk/](https://www.virustotal.com/gui/url/c44174d96dcf666969d72d4481f5306f99c3bab54f233af2e835ac1060687e85) *(0/92)*
* Root Endpoint: [https://goodenough.ac.uk/](https://www.virustotal.com/gui/url/ede0c863e5c0516b8bce1c06e2286dab9daa559c6ebe403eac7d054361f72e63) *(0/92)*
* HTTP Redirections: [http://goodenough.ac.uk/](https://www.virustotal.com/gui/url/7242469c5615a5f8fe672712b9d75632b927fe92593dc55906867ff743599c6f) *(0/92)* and [http://www.goodenough.ac.uk/](https://www.virustotal.com/gui/url/70e4ab9f73473ba6bf788e42574474fad847eca9a3cdd59b4ddd3f0a60a26f6f) *(0/92)*
* Institutional Extension/Sub-site: [https://theburn.goodenough.ac.uk/](https://www.virustotal.com/gui/url/43cb2b7c8240a5e14413f9eda12399de4293c270457bcb3ab3f91cbf14b8db77) *(0/97)*
* IT Portal Endpoint: [http://it.goodenough.ac.uk/](https://www.virustotal.com/gui/url/0ddfdc6135fd7550297590d9e497f08dcb5f0fe8b11759637838175ef35581bf) *(0/96)*

### Identified Subdomains Inventory
The institutional domain infrastructure consists of the following key subdomains:
* **Authentication & Access:** [auth.goodenough.ac.uk](https://www.virustotal.com/gui/domain/auth.goodenough.ac.uk), [vpn.goodenough.ac.uk](https://www.virustotal.com/gui/domain/vpn.goodenough.ac.uk), [password.goodenough.ac.uk](https://www.virustotal.com/gui/domain/password.goodenough.ac.uk)
* **Testing & Staging:** [stage.goodenough.ac.uk](https://www.virustotal.com/gui/domain/stage.goodenough.ac.uk), [test.goodenough.ac.uk](https://www.virustotal.com/gui/domain/test.goodenough.ac.uk), [portaltest.goodenough.ac.uk](https://www.virustotal.com/gui/domain/portaltest.goodenough.ac.uk)
* **Operational & Administrative Services:** [starrez.goodenough.ac.uk](https://www.virustotal.com/gui/domain/starrez.goodenough.ac.uk) (Student Accommodation System), [opera.goodenough.ac.uk](https://www.virustotal.com/gui/domain/opera.goodenough.ac.uk) (Property Management), [portaldocs.goodenough.ac.uk](https://www.virustotal.com/gui/domain/portaldocs.goodenough.ac.uk), [rdss.goodenough.ac.uk](https://www.virustotal.com/gui/domain/rdss.goodenough.ac.uk), [bookings.goodenough.ac.uk](https://www.virustotal.com/gui/domain/bookings.goodenough.ac.uk), [butterfly.goodenough.ac.uk](https://www.virustotal.com/gui/domain/butterfly.goodenough.ac.uk)
* **Fundraising Platforms:** [giveearly.goodenough.ac.uk](https://www.virustotal.com/gui/domain/giveearly.goodenough.ac.uk), [givingday.goodenough.ac.uk](https://www.virustotal.com/gui/domain/givingday.goodenough.ac.uk)

### Historical IP Resolutions
Historical DNS mapping indicates legitimate hosting resolutions across the following public IP addresses:
* [62.182.21.241](https://www.virustotal.com/gui/ip-address/62.182.21.241) *(Resolution date: 2023-04-06)*
* [35.197.241.213](https://www.virustotal.com/gui/ip-address/35.197.241.213) *(Resolution date: 2020-03-04 - Google Cloud)*
* [212.124.207.242](https://www.virustotal.com/gui/ip-address/212.124.207.242) *(Resolution date: 2019-08-15)*

**Conclusion:** [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk) poses no immediate risk to internal security posture. Regular monitoring of exposed external subdomains and access management protocols remains standard best practice.

---

## Target (DOMAIN): [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.goodenough.ac.uk/](https://www.virustotal.com/gui/url/c44174d96dcf666969d72d4481f5306f99c3bab54f233af2e835ac1060687e85) *(Verdict: 0/92 malicious)*
  - [http://goodenough.ac.uk/](https://www.virustotal.com/gui/url/7242469c5615a5f8fe672712b9d75632b927fe92593dc55906867ff743599c6f) *(Verdict: 0/92 malicious)*
  - [http://www.goodenough.ac.uk/](https://www.virustotal.com/gui/url/70e4ab9f73473ba6bf788e42574474fad847eca9a3cdd59b4ddd3f0a60a26f6f) *(Verdict: 0/92 malicious)*
  - [https://goodenough.ac.uk/](https://www.virustotal.com/gui/url/ede0c863e5c0516b8bce1c06e2286dab9daa559c6ebe403eac7d054361f72e63) *(Verdict: 0/92 malicious)*
  - [https://theburn.goodenough.ac.uk/](https://www.virustotal.com/gui/url/43cb2b7c8240a5e14413f9eda12399de4293c270457bcb3ab3f91cbf14b8db77) *(Verdict: 0/97 malicious)*
  - [http://it.goodenough.ac.uk/](https://www.virustotal.com/gui/url/0ddfdc6135fd7550297590d9e497f08dcb5f0fe8b11759637838175ef35581bf) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.21.241](https://www.virustotal.com/gui/ip-address/62.182.21.241) *(Date: 2023-04-06)*
  - [35.197.241.213](https://www.virustotal.com/gui/ip-address/35.197.241.213) *(Date: 2020-03-04)*
  - [212.124.207.242](https://www.virustotal.com/gui/ip-address/212.124.207.242) *(Date: 2019-08-15)*
- **Subdomains**:
  - [goodenough.ac.uk](https://www.virustotal.com/gui/domain/goodenough.ac.uk)
  - [portaldocs.goodenough.ac.uk](https://www.virustotal.com/gui/domain/portaldocs.goodenough.ac.uk)
  - [starrez.goodenough.ac.uk](https://www.virustotal.com/gui/domain/starrez.goodenough.ac.uk)
  - [password.goodenough.ac.uk](https://www.virustotal.com/gui/domain/password.goodenough.ac.uk)
  - [stage.goodenough.ac.uk](https://www.virustotal.com/gui/domain/stage.goodenough.ac.uk)
  - [butterfly.goodenough.ac.uk](https://www.virustotal.com/gui/domain/butterfly.goodenough.ac.uk)
  - [auth.goodenough.ac.uk](https://www.virustotal.com/gui/domain/auth.goodenough.ac.uk)
  - [portaltest.goodenough.ac.uk](https://www.virustotal.com/gui/domain/portaltest.goodenough.ac.uk)
  - [rdss.goodenough.ac.uk](https://www.virustotal.com/gui/domain/rdss.goodenough.ac.uk)
  - [test.goodenough.ac.uk](https://www.virustotal.com/gui/domain/test.goodenough.ac.uk)
  - [opera.goodenough.ac.uk](https://www.virustotal.com/gui/domain/opera.goodenough.ac.uk)
  - [bookings.goodenough.ac.uk](https://www.virustotal.com/gui/domain/bookings.goodenough.ac.uk)
  - [vpn.goodenough.ac.uk](https://www.virustotal.com/gui/domain/vpn.goodenough.ac.uk)
  - [giveearly.goodenough.ac.uk](https://www.virustotal.com/gui/domain/giveearly.goodenough.ac.uk)
  - [givingday.goodenough.ac.uk](https://www.virustotal.com/gui/domain/givingday.goodenough.ac.uk)
---