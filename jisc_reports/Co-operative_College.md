# GTI Analysis Report
Generated on: 2026-07-31 12:58:59


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Date of Analysis:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Source Data:** VirusTotal / GTI Aggregated Intelligence  

---

## I. Executive Summary

This Executive Risk Report evaluates threat intelligence telemetry for five primary academic domain assets associated with the Co-operative College / Co-operative University initiative:
* [co-op.ac.uk](https://www.virustotal.com/gui/domain/co-op.ac.uk)
* [co-opcollege.ac.uk](https://www.virustotal.com/gui/domain/co-opcollege.ac.uk)
* [co-operative-university.ac.uk](https://www.virustotal.com/gui/domain/co-operative-university.ac.uk)
* [co-operative.ac.uk](https://www.virustotal.com/gui/domain/co-operative.ac.uk)
* [co-operativeuniversity.ac.uk](https://www.virustotal.com/gui/domain/co-operativeuniversity.ac.uk)

### Core Findings & Risk Assessment
* **Overall Threat Verdict:** **UNDETECTED / BENIGN**
* **Aggregated Malicious Detections:** **0 across 91+ security vendor engines.**
* **Overall Severity:** **NONE**

Across all target assets, no malicious software binaries, active command-and-control (C2) communication, or malicious redirection vectors were identified. The domain ecosystem exhibits characteristics typical of legitimate higher-education enterprise infrastructure, resolving to standard CDN services (Cloudflare) and cloud hosting providers (AWS, Azure). 

Subdomain evaluation indicates standard operational functions including Virtual Learning Environments ([vle.co-op.ac.uk](https://www.virustotal.com/gui/domain/vle.co-op.ac.uk)), internal portals ([intranet.co-op.ac.uk](https://www.virustotal.com/gui/domain/intranet.co-op.ac.uk)), archive systems ([archive.co-op.ac.uk](https://www.virustotal.com/gui/domain/archive.co-op.ac.uk)), and mail communication infrastructure ([email.co-op.ac.uk](https://www.virustotal.com/gui/domain/email.co-op.ac.uk), [mail.co-op.ac.uk](https://www.virustotal.com/gui/domain/mail.co-op.ac.uk)).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors:** None observed.
* **Analysis:** Based on current threat intelligence telemetry, no Advanced Persistent Threat (APT) groups or cybercrime syndicates are actively leveraging or targeting the evaluated domains as infrastructure or staging environments.

### Campaign Analysis
* **Identified Campaigns:** None observed.
* **Analysis:** There are no active malicious campaigns, phishing operations, or malware distribution campaigns correlated with [co-op.ac.uk](https://www.virustotal.com/gui/domain/co-op.ac.uk), [co-opcollege.ac.uk](https://www.virustotal.com/gui/domain/co-opcollege.ac.uk), [co-operative-university.ac.uk](https://www.virustotal.com/gui/domain/co-operative-university.ac.uk), [co-operative.ac.uk](https://www.virustotal.com/gui/domain/co-operative.ac.uk), or [co-operativeuniversity.ac.uk](https://www.virustotal.com/gui/domain/co-operativeuniversity.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
1. **Brand Impersonation & Typosquatting Monitoring:** Continuously monitor domain registrations mimicking variations of [co-operative.ac.uk](https://www.virustotal.com/gui/domain/co-operative.ac.uk) or [co-opcollege.ac.uk](https://www.virustotal.com/gui/domain/co-opcollege.ac.uk) on non-academic TLDs (e.g., `.com`, `.org`, `.info`) to preempt spear-phishing campaigns targeting students or faculty.
2. **Email Authentication Hardening:** Maintain strict SPF, DKIM, and DMARC (`p=reject`) policies on mail-enabled subdomains like [email.co-op.ac.uk](https://www.virustotal.com/gui/domain/email.co-op.ac.uk) and [mail.co-op.ac.uk](https://www.virustotal.com/gui/domain/mail.co-op.ac.uk) to prevent domain spoofing.
3. **Subdomain Hijacking Defense:** Conduct periodic audits of DNS CNAME entries for retired subdomains to avoid dangling DNS pointing to third-party cloud assets.

### YARA Rule Syntax (Defensive / Spoofing Detection)
Because no malicious files were detected in this analysis dataset, the following detection rule is provided to detect potential malicious payloads or documents referencing institutional domain strings during proactive threat hunting:

```yara
rule Hunt_Academic_Domain_Impersonation
{
    meta:
        author = "CTI Analyst"
        description = "Detects files containing referenced academic domain strings for potential phishing or credential harvesting artifacts."
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $d1 = "co-op.ac.uk" ascii wide nocase
        $d2 = "co-opcollege.ac.uk" ascii wide nocase
        $d3 = "co-operative-university.ac.uk" ascii wide nocase
        $d4 = "co-operative.ac.uk" ascii wide nocase
        $d5 = "co-operativeuniversity.ac.uk" ascii wide nocase

    condition:
        any of ($d*)
}
```

### Network Blocklist Candidates
* **Active Malicious Candidates:** **None.** Blocklisting these infrastructure elements is **not recommended**, as it would block legitimate academic web traffic.
* **Baselined Infrastructure (For Monitoring/Allowlisting):**
  * `[104.21.11.166](https://www.virustotal.com/gui/ip-address/104.21.11.166)` (Cloudflare CDN)
  * `[172.67.166.171](https://www.virustotal.com/gui/ip-address/172.67.166.171)` (Cloudflare CDN)
  * `[3.127.4.112](https://www.virustotal.com/gui/ip-address/3.127.4.112)` (AWS EU-Central)
  * `[40.115.55.251](https://www.virustotal.com/gui/ip-address/40.115.55.251)` (Microsoft Azure)
  * `[52.16.254.107](https://www.virustotal.com/gui/ip-address/52.16.254.107)` (AWS EU-West)
  * `[54.194.172.67](https://www.virustotal.com/gui/ip-address/54.194.172.67)` (AWS EU-West)

---

## IV. Key Threats Identified

No malicious files, scripts, or payloads were identified within the target dataset.

* **Critical Severity Threats:** 0
* **High Severity Threats:** 0
* **Medium Severity Threats:** 0
* **Low Severity Threats:** 0

---

## V. Undetected/Benign Observations

All assets evaluated in this dataset returned clean verdicts. Below is a detailed breakdown of the legitimate infrastructure components:

### Primary Academic Domains
1. [co-op.ac.uk](https://www.virustotal.com/gui/domain/co-op.ac.uk) — Verdict: **0/91 Vendors Flagged (UNDETECTED)**
2. [co-opcollege.ac.uk](https://www.virustotal.com/gui/domain/co-opcollege.ac.uk) — Verdict: **0/91 Vendors Flagged (UNDETECTED)**
3. [co-operative-university.ac.uk](https://www.virustotal.com/gui/domain/co-operative-university.ac.uk) — Verdict: **0/91 Vendors Flagged (UNDETECTED)**
4. [co-operative.ac.uk](https://www.virustotal.com/gui/domain/co-operative.ac.uk) — Verdict: **0/91 Vendors Flagged (UNDETECTED)**
5. [co-operativeuniversity.ac.uk](https://www.virustotal.com/gui/domain/co-operativeuniversity.ac.uk) — Verdict: **0/91 Vendors Flagged (UNDETECTED)**

### Evaluated Endpoint URLs
* [https://co-op.ac.uk/](https://www.virustotal.com/gui/url/8044cc5878f2bfb408ec97d97b47480bb7d089fe2ba9318297c8a0a9106dc5ec) (0/92 malicious) — Standard HTTPS root portal.
* [http://co-op.ac.uk/](https://www.virustotal.com/gui/url/095c00ea36fff9f8768f14d10a7075f994e6617832b0bf7dcc040489ac515009) (0/92 malicious) — Standard HTTP redirect endpoint.
* [https://www.co-op.ac.uk/](https://www.virustotal.com/gui/url/bb14c71adc5503f92aa872706100910a28f251f1cbf2c8086715f35246352f61) (0/97 malicious) — Secure WWW web server endpoint.
* [http://www.co-op.ac.uk/](https://www.virustotal.com/gui/url/ca9a4add40b352d08756e71d4d64453ba5472a5130d33ebf44f063578769f688) (0/96 malicious) — Non-SSL WWW portal.
* [http://archive.co-op.ac.uk/](https://www.virustotal.com/gui/url/aeb555de28da160c4ad7878d01f042a1fc6362c9437cbfde2ff8a14985344da5) (0/93 malicious) — HTTP portal for archive services.
* [https://archive.co-op.ac.uk/](https://www.virustotal.com/gui/url/7a7a7ecdd1062b89510d6358b28f66382a777ea1d9143a5855d670a3777343bf) (0/93 malicious) — HTTPS portal for archive services.

### Identified Subdomains
* [co-op.ac.uk](https://www.virustotal.com/gui/domain/co-op.ac.uk) & [www.co-op.ac.uk](https://www.virustotal.com/gui/domain/www.co-op.ac.uk) — Primary institutional web presence.
* [vle.co-op.ac.uk](https://www.virustotal.com/gui/domain/vle.co-op.ac.uk) — Virtual Learning Environment platform for academic course material.
* [intranet.co-op.ac.uk](https://www.virustotal.com/gui/domain/intranet.co-op.ac.uk) — Staff and internal operations portal.
* [museum.co-op.ac.uk](https://www.virustotal.com/gui/domain/museum.co-op.ac.uk) — Dedicated institutional history and archives site.
* [archive.co-op.ac.uk](https://www.virustotal.com/gui/domain/archive.co-op.ac.uk) — Historical repository resources.
* [email.co-op.ac.uk](https://www.virustotal.com/gui/domain/email.co-op.ac.uk) & [mail.co-op.ac.uk](https://www.virustotal.com/gui/domain/mail.co-op.ac.uk) — Enterprise email exchange infrastructure.

### Historical & Active IP Resolutions
* [104.21.11.166](https://www.virustotal.com/gui/ip-address/104.21.11.166) (Active, Cloudflare CDN)
* [172.67.166.171](https://www.virustotal.com/gui/ip-address/172.67.166.171) (Active, Cloudflare CDN)
* [3.127.4.112](https://www.virustotal.com/gui/ip-address/3.127.4.112) (Historical - 2020, AWS)
* [40.115.55.251](https://www.virustotal.com/gui/ip-address/40.115.55.251) (Historical - 2019, Microsoft Azure)
* [52.16.254.107](https://www.virustotal.com/gui/ip-address/52.16.254.107) (Historical - 2016, AWS)
* [54.194.172.67](https://www.virustotal.com/gui/ip-address/54.194.172.67) (Historical - 2015, AWS)

---

## Target (DOMAIN): [co-op.ac.uk](https://www.virustotal.com/gui/domain/co-op.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://co-op.ac.uk/](https://www.virustotal.com/gui/url/8044cc5878f2bfb408ec97d97b47480bb7d089fe2ba9318297c8a0a9106dc5ec) *(Verdict: 0/92 malicious)*
  - [http://archive.co-op.ac.uk/](https://www.virustotal.com/gui/url/aeb555de28da160c4ad7878d01f042a1fc6362c9437cbfde2ff8a14985344da5) *(Verdict: 0/93 malicious)*
  - [https://archive.co-op.ac.uk/](https://www.virustotal.com/gui/url/7a7a7ecdd1062b89510d6358b28f66382a777ea1d9143a5855d670a3777343bf) *(Verdict: 0/93 malicious)*
  - [http://co-op.ac.uk/](https://www.virustotal.com/gui/url/095c00ea36fff9f8768f14d10a7075f994e6617832b0bf7dcc040489ac515009) *(Verdict: 0/92 malicious)*
  - [https://www.co-op.ac.uk/](https://www.virustotal.com/gui/url/bb14c71adc5503f92aa872706100910a28f251f1cbf2c8086715f35246352f61) *(Verdict: 0/97 malicious)*
  - [http://www.co-op.ac.uk/](https://www.virustotal.com/gui/url/ca9a4add40b352d08756e71d4d64453ba5472a5130d33ebf44f063578769f688) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.11.166](https://www.virustotal.com/gui/ip-address/104.21.11.166) *(Date: 2026-06-11)*
  - [172.67.166.171](https://www.virustotal.com/gui/ip-address/172.67.166.171) *(Date: 2026-06-11)*
  - [3.127.4.112](https://www.virustotal.com/gui/ip-address/3.127.4.112) *(Date: 2020-06-02)*
  - [40.115.55.251](https://www.virustotal.com/gui/ip-address/40.115.55.251) *(Date: 2019-10-17)*
  - [52.16.254.107](https://www.virustotal.com/gui/ip-address/52.16.254.107) *(Date: 2016-11-04)*
  - [54.194.172.67](https://www.virustotal.com/gui/ip-address/54.194.172.67) *(Date: 2015-03-26)*
- **Subdomains**:
  - [email.co-op.ac.uk](https://www.virustotal.com/gui/domain/email.co-op.ac.uk)
  - [archive.co-op.ac.uk](https://www.virustotal.com/gui/domain/archive.co-op.ac.uk)
  - [mail.co-op.ac.uk](https://www.virustotal.com/gui/domain/mail.co-op.ac.uk)
  - [museum.co-op.ac.uk](https://www.virustotal.com/gui/domain/museum.co-op.ac.uk)
  - [vle.co-op.ac.uk](https://www.virustotal.com/gui/domain/vle.co-op.ac.uk)
  - [intranet.co-op.ac.uk](https://www.virustotal.com/gui/domain/intranet.co-op.ac.uk)
  - [co-op.ac.uk](https://www.virustotal.com/gui/domain/co-op.ac.uk)
  - [www.co-op.ac.uk](https://www.virustotal.com/gui/domain/www.co-op.ac.uk)
---
## Target (DOMAIN): [co-opcollege.ac.uk](https://www.virustotal.com/gui/domain/co-opcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [co-operative-university.ac.uk](https://www.virustotal.com/gui/domain/co-operative-university.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [co-operative.ac.uk](https://www.virustotal.com/gui/domain/co-operative.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [co-operativeuniversity.ac.uk](https://www.virustotal.com/gui/domain/co-operativeuniversity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---