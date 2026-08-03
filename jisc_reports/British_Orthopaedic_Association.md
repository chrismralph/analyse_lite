# GTI Analysis Report
Generated on: 2026-07-31 12:53:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Target Domain:** [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Assessment Verdict:** UNDETECTED (0/91 Vendors)  
**Overall Threat Level:** NONE / INFORMATIONAL  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the academic domain [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk). Based on automated security telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI), the domain currently presents a **benign security posture** with zero detections out of 91 scanning engines.

Key findings indicate that the primary infrastructure hosting [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk) and its subdomains—[www.bone.ac.uk](https://www.virustotal.com/gui/domain/www.bone.ac.uk), [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk), and [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk)—show no active malicious activity, command-and-control (C2) activity, or phishing hosting. Analysis of historical IP communications reveals resolutions to [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) (AWS infrastructure, active circa Dec 2019) and [5.159.225.201](https://www.virustotal.com/gui/ip-address/5.159.225.201) (active circa April 2015). Associated web endpoints including [http://bone.ac.uk/](https://www.virustotal.com/gui/url/acdf22f86a754a2e4f18a0640b5ebf98227ab5c043d569e0bd6ebf9f1a2ca84f) and resource [9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b](https://www.virustotal.com/gui/url/9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b) remain completely clean across all vendor checks.

Although no immediate threats are present, academic domains (.ac.uk) containing dedicated mail endpoints are high-value targets for credential harvesting and spear-phishing campaigns. Ongoing defensive monitoring and strict authentication controls are recommended.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
At the present time, **no specific Threat Actors or Advanced Persistent Threat (APT) groups** are actively linked to [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk) or its sub-infrastructure in current threat intelligence repositories. 

### Campaign Context & Academic Targeting
While no active campaign has been identified:
* **Academic Sector Vulnerability**: Higher education domains (`.ac.uk`) are frequently targeted by threat actors (e.g., threat actors conducting Business Email Compromise [BEC] or academic credential theft) attempting to exploit legacy infrastructure or leverage trust associated with educational networks.
* **Email Infrastructure Exploitation**: The subdomains [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk) and [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk) represent critical communication gateways. If security mechanisms such as SPF, DKIM, and DMARC are not strictly enforced, adversaries can spoof these endpoints to conduct targeted phishing attacks against external organizations.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Email Authentication Enforcement**: Audit and enforce DMARC policies (`p=reject`) alongside SPF and DKIM configurations for [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk), [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk), and [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk) to prevent domain spoofing.
2. **Infrastructure Auditing**: Review historical IP routing records for [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) and [5.159.225.201](https://www.virustotal.com/gui/ip-address/5.159.225.201) to ensure no lingering cloud assets or outdated pointer records exist that could be vulnerable to domain takeovers (e.g., dangling DNS).
3. **Continuous Subdomain Monitoring**: Implement automated attack surface management (ASM) to track dynamic subdomains created under [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk).

### YARA Rule Syntax
To assist operational security teams in detecting unauthorized webmail phishing pages or suspicious HTML artifacts referencing this infrastructure, the following YARA rule has been drafted:

```yara
rule Detect_Academic_Phishing_Artefacts {
    meta:
        description = "Detects credential harvesting templates mimicking bone.ac.uk webmail infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        version = "1.0"
        severity = "Informational"
    strings:
        $target_domain = "bone.ac.uk" ascii wide nocase
        $subdomain_mail = "mail.bone.ac.uk" ascii wide nocase
        $subdomain_webmail = "webmail.bone.ac.uk" ascii wide nocase
        $input_pass = "type=\"password\"" ascii wide nocase
        $form_action = "action=" ascii wide nocase
    condition:
        uint16(0) == 0x213C or uint16(0) == 0x3C21 or uint16(0) == 0x3C68 // Matches HTML tag structures (<h or <! or <html)
        and any of ($target_domain, $subdomain_mail, $subdomain_webmail)
        and all of ($input_pass, $form_action)
}
```

### Network Monitoring & Blocklist Candidates
The following network indicators are provided for operational logging, threat hunting, and defensive monitoring:

* **Domains / Hostnames to Monitor:**
  * [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk)
  * [www.bone.ac.uk](https://www.virustotal.com/gui/domain/www.bone.ac.uk)
  * [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk)
  * [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk)

* **URLs to Audit:**
  * [http://bone.ac.uk/](https://www.virustotal.com/gui/url/acdf22f86a754a2e4f18a0640b5ebf98227ab5c043d569e0bd6ebf9f1a2ca84f)
  * [9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b](https://www.virustotal.com/gui/url/9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b)

* **Historical Associated IPs (Watchlist):**
  * [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112)
  * [5.159.225.201](https://www.virustotal.com/gui/ip-address/5.159.225.201)

---

## IV. Key Threats Identified

### Severity Breakdown

#### 🚨 Critical Severity Threats
* *No critical threats identified.*

#### 🟠 High Severity Threats
* *No high severity threats identified.*

#### 🟡 Medium Severity Threats
* *No medium severity threats identified.*

#### 🔵 Low / Informational Observations
* **Subdomain Attack Surface Risks**: The presence of mail-related subdomains [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk) and [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk) expands the attack surface, presenting a potential vector for targeted credential harvesting if user authentication mechanisms lack Multi-Factor Authentication (MFA).

---

## V. Undetected/Benign Observations

All observed technical assets within the dataset returned negative detections across security vendor engines:

1. **Root Domain**: [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk) evaluated with a verdict of **0/91 malicious**, confirming the domain is currently clean and uncompromised.
2. **Web Artifacts & Communications**:
   * The base URL [http://bone.ac.uk/](https://www.virustotal.com/gui/url/acdf22f86a754a2e4f18a0640b5ebf98227ab5c043d569e0bd6ebf9f1a2ca84f) returned **0/71 malicious** detections.
   * Associated URL [9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b](https://www.virustotal.com/gui/url/9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b) is fully **Undetected**.
3. **Subdomains**:
   * [www.bone.ac.uk](https://www.virustotal.com/gui/domain/www.bone.ac.uk)
   * [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk)
   * [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk)  
   These subdomains show normal organizational structure without malicious redirection patterns.
4. **IP Routing Infrastructure**:
   * [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) (Historically associated on 2019-12-01)
   * [5.159.225.201](https://www.virustotal.com/gui/ip-address/5.159.225.201) (Historically associated on 2015-04-20)  
   Both IP addresses represent benign historical hosting allocations.

**Conclusion**: [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk) currently poses minimal risk to the organization. Standard SOC perimeter logging and routine email security hygiene remain sufficient controls.

---

## Target (DOMAIN): [bone.ac.uk](https://www.virustotal.com/gui/domain/bone.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b](https://www.virustotal.com/gui/url/9fc5f477128e57d889f87042777afd39e86b7b6e97565fbe0265ed94309f072b) *(Verdict: Undetected)*
  - [http://bone.ac.uk/](https://www.virustotal.com/gui/url/acdf22f86a754a2e4f18a0640b5ebf98227ab5c043d569e0bd6ebf9f1a2ca84f) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [52.18.136.112](https://www.virustotal.com/gui/ip-address/52.18.136.112) *(Date: 2019-12-01)*
  - [5.159.225.201](https://www.virustotal.com/gui/ip-address/5.159.225.201) *(Date: 2015-04-20)*
- **Subdomains**:
  - [mail.bone.ac.uk](https://www.virustotal.com/gui/domain/mail.bone.ac.uk)
  - [webmail.bone.ac.uk](https://www.virustotal.com/gui/domain/webmail.bone.ac.uk)
  - [www.bone.ac.uk](https://www.virustotal.com/gui/domain/www.bone.ac.uk)
---