# GTI Analysis Report
Generated on: 2026-07-31 13:37:20


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure Assessment for `sparqs.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Target:** [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure associated with [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk) (Student Partnerships in Quality Scotland). Aggregate data across **91 security vendors** indicates an **UNDETECTED** assessment verdict with **NONE** overall severity (0/91 malicious detections). 

The target infrastructure relies on modern content delivery services, resolving to IP address [185.199.220.70](https://www.virustotal.com/gui/ip-address/185.199.220.70) (associated with CDN/GitHub Pages infrastructure as of 2024-07-23) while previously utilizing IP address [79.170.40.224](https://www.virustotal.com/gui/ip-address/79.170.40.224) (recorded on 2019-11-28).

All evaluated web endpoints, including [https://sparqs.ac.uk/](https://www.virustotal.com/gui/url/d664137eee994b05528e8f34d5922a081d2fc7c6fbef67c06cb0973ab00b2d28), [http://www.sparqs.ac.uk/](https://www.virustotal.com/gui/url/e0a48050de548077585a3339291e3ed50087e73abcfd589a20eb52a034a243fa), [http://sparqs.ac.uk/](https://www.virustotal.com/gui/url/e77ada370c2d660c395a1ebbca690694242e6cf686e514997f80652d3b8c04f2), and [https://www.sparqs.ac.uk/](https://www.virustotal.com/gui/url/d3f09b51138b5b0f1cc0567cfb0779fbede5d4b95fdb4e0c7be34d5318da25d0), showed zero flags across up to 93 URL security engines. 

However, external attack surface evaluation reveals a legacy and multi-lingual subdomain exposure footprint (e.g., [poczta.sparqs.ac.uk](https://www.virustotal.com/gui/domain/poczta.sparqs.ac.uk), [correo.sparqs.ac.uk](https://www.virustotal.com/gui/domain/correo.sparqs.ac.uk), [smtpseguro.sparqs.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.sparqs.ac.uk)). While currently uncompromised, unused or unmonitored subdomains represent potential attack surface vectors for Subdomain Takeover (STO) and Business Email Compromise (BEC) spoofing.

---

## II. Threat Actors and Campaigns

### Explicit Analysis
Currently, **no explicit Threat Actors or active Campaigns** have been associated with [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk) or its resolved IP infrastructure based on available global threat intelligence (GTI) data.

### Contextual Sector Threat Profile
Academic and educational sectors (`.ac.uk`) are historically targeted by Advanced Persistent Threat (APT) groups and opportunistic Cybercrime (FIN) groups for:
1. **Credential Harvesting / Phishing Campaigns**: Leveraging trusted academic domain reputation to bypass secure email gateways (SEGs).
2. **Subdomain Hijacking**: Weaponizing orphaned subdomains (such as [sniper.sparqs.ac.uk](https://www.virustotal.com/gui/domain/sniper.sparqs.ac.uk) or [m.sparqs.ac.uk](https://www.virustotal.com/gui/domain/m.sparqs.ac.uk)) for hosting command-and-control (C2) redirectors or credential harvesting forms.
3. **Mail Infrastructure Exploitation**: Multi-lingual mail subdomains like [poczta.sparqs.ac.uk](https://www.virustotal.com/gui/domain/poczta.sparqs.ac.uk) (Polish for "mail") and [correo.sparqs.ac.uk](https://www.virustotal.com/gui/domain/correo.sparqs.ac.uk) (Spanish for "mail") suggest legacy CPanel/Plesk host provisioning or shared hosting templates, which can become targets if default administrative panels remain internet-facing without Multi-Factor Authentication (MFA).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **DNS & Subdomain Hygiene Audit**: Review all 14 subdomains (particularly legacy mail routing endpoints like [mail01.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mail01.sparqs.ac.uk), [mail02.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mail02.sparqs.ac.uk), [pop3.sparqs.ac.uk](https://www.virustotal.com/gui/domain/pop3.sparqs.ac.uk), and [smtpseguro.sparqs.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.sparqs.ac.uk)) to verify active CNAME pointers and prevent stale DNS record hijacking.
2. **Email Security Controls**: Ensure strict enforcement of DMARC (reject policy `p=reject`), SPF, and DKIM across [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk) to prevent domain spoofing in BEC campaigns.
3. **Historical IP Decommissioning**: Audit routing tables and egress rules to ensure no dependencies remain on historical address [79.170.40.224](https://www.virustotal.com/gui/ip-address/79.170.40.224).

### Detection Rules (YARA)
The following YARA rule is drafted for deployment on Network Intrusion Detection Systems (NIDS) or SIEM string-matching pipelines to detect unmanaged network traffic referencing external domain endpoints:

```yara
rule Network_Sparqs_Domain_Infrastructure_Monitor {
    meta:
        description = "Detects network requests and string references to sparqs.ac.uk domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI Infrastructure Assessment"
    strings:
        $domain_root = "sparqs.ac.uk" ascii wide case_insensitive
        $sub_mail1  = "smtpseguro.sparqs.ac.uk" ascii wide case_insensitive
        $sub_mail2  = "poczta.sparqs.ac.uk" ascii wide case_insensitive
        $sub_mail3  = "correo.sparqs.ac.uk" ascii wide case_insensitive
        $sub_sniper = "sniper.sparqs.ac.uk" ascii wide case_insensitive
    condition:
        any of them
}
```

### Network Blocklist Candidates & Audit Target Infrastructure
While these indicators are currently benign/undetected, SOC teams should maintain baseline monitoring over these IP resolutions and subdomains:

* **IP Infrastructure to Audit**:
  * [185.199.220.70](https://www.virustotal.com/gui/ip-address/185.199.220.70) (Active Resolution - GitHub Pages CDN)
  * [79.170.40.224](https://www.virustotal.com/gui/ip-address/79.170.40.224) (Historical Resolution)

* **Key Subdomains to Monitor for Takeover/Spoofing Risks**:
  * [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk)
  * [postmaster.sparqs.ac.uk](https://www.virustotal.com/gui/domain/postmaster.sparqs.ac.uk)
  * [ns1.sparqs.ac.uk](https://www.virustotal.com/gui/domain/ns1.sparqs.ac.uk)
  * [mail01.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mail01.sparqs.ac.uk)
  * [mail02.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mail02.sparqs.ac.uk)
  * [mailserver.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sparqs.ac.uk)
  * [mailer.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mailer.sparqs.ac.uk)
  * [mx2.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mx2.sparqs.ac.uk)
  * [pop3.sparqs.ac.uk](https://www.virustotal.com/gui/domain/pop3.sparqs.ac.uk)
  * [smtpseguro.sparqs.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.sparqs.ac.uk)
  * [poczta.sparqs.ac.uk](https://www.virustotal.com/gui/domain/poczta.sparqs.ac.uk)
  * [correo.sparqs.ac.uk](https://www.virustotal.com/gui/domain/correo.sparqs.ac.uk)
  * [comune.sparqs.ac.uk](https://www.virustotal.com/gui/domain/comune.sparqs.ac.uk)
  * [sniper.sparqs.ac.uk](https://www.virustotal.com/gui/domain/sniper.sparqs.ac.uk)
  * [m.sparqs.ac.uk](https://www.virustotal.com/gui/domain/m.sparqs.ac.uk)

---

## IV. Key Threats Identified

The threat intelligence telemetry did not yield high or critical malicious binaries, active malware payloads, or malicious C2 activity directly linked to the domain. Threats are categorized strictly by architectural risk:

### 1. Critical Severity Threats
* **None Identified**: No active malware binaries, ransomware links, or known exploit payloads are currently linked to [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk).

### 2. High Severity Threats
* **None Identified**: No active C2 nodes or phishing sites detected by GTI vendor scanning engines.

### 3. Medium Severity Threats (Attack Surface Exposure Risks)
* **Excessive/Legacy Mail Subdomain Footprint**: Multiple mail-related aliases present extended attack surfaces:
  * Multilingual mail subdomains like [poczta.sparqs.ac.uk](https://www.virustotal.com/gui/domain/poczta.sparqs.ac.uk) and [correo.sparqs.ac.uk](https://www.virustotal.com/gui/domain/correo.sparqs.ac.uk) are typical artifacts of automated web hosting panels (e.g., cPanel). If dangling CNAME records point to expired third-party hosting instances, attackers can register those instances to execute Subdomain Takeovers.
  * Specialized entry points such as [smtpseguro.sparqs.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.sparqs.ac.uk) and [sniper.sparqs.ac.uk](https://www.virustotal.com/gui/domain/sniper.sparqs.ac.uk) warrant validation to ensure webmail software/portals are protected by patch management standards and access controls.

### 4. Low Severity Threats
* **Historical IP Persistence**: Historical DNS mapping to [79.170.40.224](https://www.virustotal.com/gui/ip-address/79.170.40.224) indicates a host migration. Unmaintained old IP bindings can present risk if traffic is improperly routed.

---

## V. Undetected / Benign Observations

The evaluated data confirms that [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk) and its core web endpoints present a clean security profile across global threat intelligence engines.

### Endpoint & URL Telemetry Breakdown
* **Target Domain**: [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk)  
  * **Status**: Clean / Benign (0/91 Security Vendors Flagged)
* **Evaluated Web Endpoints**:
  * [https://sparqs.ac.uk/](https://www.virustotal.com/gui/url/d664137eee994b05528e8f34d5922a081d2fc7c6fbef67c06cb0973ab00b2d28) (0/92 malicious flags)
  * [http://www.sparqs.ac.uk/](https://www.virustotal.com/gui/url/e0a48050de548077585a3339291e3ed50087e73abcfd589a20eb52a034a243fa) (0/93 malicious flags)
  * [http://sparqs.ac.uk/](https://www.virustotal.com/gui/url/e77ada370c2d660c395a1ebbca690694242e6cf686e514997f80652d3b8c04f2) (0/92 malicious flags)
  * [https://www.sparqs.ac.uk/](https://www.virustotal.com/gui/url/d3f09b51138b5b0f1cc0567cfb0779fbede5d4b95fdb4e0c7be34d5318da25d0) (0/93 malicious flags)

### Infrastructure Integrity
* **Active Hosting**: Resolution to [185.199.220.70](https://www.virustotal.com/gui/ip-address/185.199.220.70) demonstrates reliance on secure, high-availability static web hosting platforms (Fastly/GitHub Pages CDN infrastructure), providing strong resilience against DDoS attacks and web application security risks.
* **Core DNS Services**: Core subdomains including [ns1.sparqs.ac.uk](https://www.virustotal.com/gui/domain/ns1.sparqs.ac.uk) and administration handles like [postmaster.sparqs.ac.uk](https://www.virustotal.com/gui/domain/postmaster.sparqs.ac.uk) follow standard RFC-compliant domain administrative conventions without evidence of malicious redirection.

---

## Target (DOMAIN): [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sparqs.ac.uk/](https://www.virustotal.com/gui/url/d664137eee994b05528e8f34d5922a081d2fc7c6fbef67c06cb0973ab00b2d28) *(Verdict: 0/92 malicious)*
  - [http://www.sparqs.ac.uk/](https://www.virustotal.com/gui/url/e0a48050de548077585a3339291e3ed50087e73abcfd589a20eb52a034a243fa) *(Verdict: 0/93 malicious)*
  - [http://sparqs.ac.uk/](https://www.virustotal.com/gui/url/e77ada370c2d660c395a1ebbca690694242e6cf686e514997f80652d3b8c04f2) *(Verdict: 0/92 malicious)*
  - [https://www.sparqs.ac.uk/](https://www.virustotal.com/gui/url/d3f09b51138b5b0f1cc0567cfb0779fbede5d4b95fdb4e0c7be34d5318da25d0) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.70](https://www.virustotal.com/gui/ip-address/185.199.220.70) *(Date: 2024-07-23)*
  - [79.170.40.224](https://www.virustotal.com/gui/ip-address/79.170.40.224) *(Date: 2019-11-28)*
- **Subdomains**:
  - [sparqs.ac.uk](https://www.virustotal.com/gui/domain/sparqs.ac.uk)
  - [postmaster.sparqs.ac.uk](https://www.virustotal.com/gui/domain/postmaster.sparqs.ac.uk)
  - [ns1.sparqs.ac.uk](https://www.virustotal.com/gui/domain/ns1.sparqs.ac.uk)
  - [mail02.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mail02.sparqs.ac.uk)
  - [sniper.sparqs.ac.uk](https://www.virustotal.com/gui/domain/sniper.sparqs.ac.uk)
  - [mailserver.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mailserver.sparqs.ac.uk)
  - [m.sparqs.ac.uk](https://www.virustotal.com/gui/domain/m.sparqs.ac.uk)
  - [poczta.sparqs.ac.uk](https://www.virustotal.com/gui/domain/poczta.sparqs.ac.uk)
  - [correo.sparqs.ac.uk](https://www.virustotal.com/gui/domain/correo.sparqs.ac.uk)
  - [comune.sparqs.ac.uk](https://www.virustotal.com/gui/domain/comune.sparqs.ac.uk)
  - [mail01.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mail01.sparqs.ac.uk)
  - [smtpseguro.sparqs.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.sparqs.ac.uk)
  - [mx2.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mx2.sparqs.ac.uk)
  - [mailer.sparqs.ac.uk](https://www.virustotal.com/gui/domain/mailer.sparqs.ac.uk)
  - [pop3.sparqs.ac.uk](https://www.virustotal.com/gui/domain/pop3.sparqs.ac.uk)
---