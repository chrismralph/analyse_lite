# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Infrastructure & Domain Analysis

**Target Domain:** [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk)  
**Assessment Date:** July 31, 2026  
**Overall Threat Level:** **NONE / UNDETECTED**  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain target [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk) using aggregate telemetry from VirusTotal and Google Threat Intelligence (GTI). Based on evaluation across 91 security vendor engines, the target domain maintains an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating (0/91 malicious vendor flags).

Key findings include:
* **Clean Security Profile:** Primary web endpoints [https://bshm.ac.uk/](https://www.virustotal.com/gui/url/e99b6c93044310ff3a5637d48773cf11b0b24f151482eb3b37ab015c6e8da3d1) and [http://bshm.ac.uk/](https://www.virustotal.com/gui/url/bdf658bdb0a8c167292a7941f62070ab90023891cedce6909d25d2b1c05ea12d) present clean reputations across 93 security vendors.
* **Infrastructure Evolution:** Domain resolution history indicates an active hosting shift from historical IP address [213.138.97.180](https://www.virustotal.com/gui/ip-address/213.138.97.180) (recorded September 2019) to [77.72.1.47](https://www.virustotal.com/gui/ip-address/77.72.1.47) (recorded January 2026).
* **Attack Surface Exposure:** While no malicious payloads or active threat campaigns were identified, telemetry reveals 14 active subdomains. The presence of legacy web assets (`[old.bshm.ac.uk](https://www.virustotal.com/gui/domain/old.bshm.ac.uk)`, `[oldsite.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldsite.bshm.ac.uk)`), staging environments (`[staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk)`), and management interfaces (`[cpanel.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bshm.ac.uk)`) expands the organization's passive attack surface, presenting standard operational risks related to unpatched legacy services or potential subdomain takeover.

---

## II. Threat Actors and Campaigns

### Explicit Threat Attribution
Based on current GTI telemetry, **no specific Threat Actors or active Threat Campaigns** are currently linked to [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk) or its subdomains.

### Threat Context & Tactical Risk Analysis
Although no advanced persistent threat (APT) groups or organized cybercrime syndicates are associated with this domain, academic and educational institutional domains (.ac.uk) are routinely targeted by threat actors for:
1. **Credential Harvesting:** Leveraging login portals such as [webmail.bshm.ac.uk](https://www.virustotal.com/gui/domain/webmail.bshm.ac.uk) and [cpanel.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bshm.ac.uk) via spear-phishing campaigns.
2. **Subdomain Takeover / Unmaintained Assets:** Exploiting orphaned DNS CNAME or A records associated with unmaintained servers like [oldweb2.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldweb2.bshm.ac.uk) or [staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk) to host malicious phishing content under a trusted domain umbrella.
3. **Email Reputational Abuse:** Utilizing open mail relays or misconfigured SMTP gateways (e.g., [mailout.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailout.bshm.ac.uk) or [authsmtp.bshm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.bshm.ac.uk)) for spam distribution or spear-phishing.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Decommission Legacy Infrastructure:** Conduct a DNS audit to archive and remove obsolete DNS records for subdomains no longer in active operational use, including [old.bshm.ac.uk](https://www.virustotal.com/gui/domain/old.bshm.ac.uk), [oldweb2.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldweb2.bshm.ac.uk), and [oldsite.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldsite.bshm.ac.uk).
2. **Restrict Administrative & Staging Environments:** Apply strict IP whitelisting or place administrative portals ([cpanel.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bshm.ac.uk)) and development assets ([staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk)) behind a Zero-Trust Network Access (ZTNA) or VPN boundary.
3. **Enforce Multi-Factor Authentication (MFA):** Ensure mandatory MFA on user-facing mail and access portals, specifically [webmail.bshm.ac.uk](https://www.virustotal.com/gui/domain/webmail.bshm.ac.uk) and [lyncaccess01.bshm.ac.uk](https://www.virustotal.com/gui/domain/lyncaccess01.bshm.ac.uk).
4. **Network Guardrail Verification:** Verify that DNS resolution settings for [77.72.1.47](https://www.virustotal.com/gui/ip-address/77.72.1.47) align with current authoritative hosting policies, and deprecate routing rules pointing to legacy IP [213.138.97.180](https://www.virustotal.com/gui/ip-address/213.138.97.180).

### Proactive Detection Signatures (YARA)
Because no specific malicious files were identified in this target analysis, the following proactive YARA hunting rule is provided to detect webshells or backdoor scripts commonly placed on compromised legacy or staging web servers (e.g., targeting assets like [staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk)).

```yara
rule Proactive_Generic_Webshell_Detection {
    meta:
        description = "Detects common PHP webshell signatures and obfuscated execution commands on web infrastructure."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii
        $eval = "eval(" ascii wide
        $passthru = "passthru(" ascii wide
        $system = "system(" ascii wide
        $shell_exec = "shell_exec(" ascii wide
        $b64_decode = "base64_decode(" ascii wide
        $gzinflate = "gzinflate(" ascii wide
    condition:
        $php_tag at 0 and 2 of ($eval, $passthru, $system, $shell_exec, $b64_decode, $gzinflate)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified in telemetry.
* **Malicious Domains:** None identified in telemetry.
* *Note on Infrastructure Monitoring:* The IP addresses [77.72.1.47](https://www.virustotal.com/gui/ip-address/77.72.1.47) and [213.138.97.180](https://www.virustotal.com/gui/ip-address/213.138.97.180) are benign/neutral infrastructure host IPs associated with the target domain. They should **not** be blocked on perimeter firewalls, but monitored internally for baseline traffic anomalies.

---

## IV. Key Threats Identified

The infrastructure profile was categorized by risk level based on exposure indicators rather than active malware detections.

```
+-----------------------------------------------------------------------+
|                         SEVERITY BREAKDOWN                            |
+-----------------------------------------------------------------------+
| [CRITICAL] -------------------------------------------------- 0 items |
| [HIGH]     -------------------------------------------------- 0 items |
| [MEDIUM]   -- Attack Surface / Legacy Assets ------------- 4 items |
| [LOW/INFO] -- Benign Core Infrastructure Services ------- 11 items |
+-----------------------------------------------------------------------+
```

### Critical Severity Threats
* *None Identified.*

### High Severity Threats
* *None Identified.*

### Medium Severity Threats (Attack Surface & Shadow IT Risks)
* **Legacy Web Infrastructure Exposure:**
  * Subdomains: [old.bshm.ac.uk](https://www.virustotal.com/gui/domain/old.bshm.ac.uk), [oldweb2.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldweb2.bshm.ac.uk), [oldsite.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldsite.bshm.ac.uk)
  * *Analysis:* Outdated legacy sites frequently run end-of-life CMS installations or unpatched web server components, creating entry points for opportunistic exploit scripts.
* **Exposed Staging Environment:**
  * Subdomain: [staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk)
  * *Analysis:* Publicly accessible staging environments often contain debugging code, unencrypted database credentials, or weaker authentication controls compared to production environments.
* **Exposed Control Panel Interface:**
  * Subdomain: [cpanel.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bshm.ac.uk)
  * *Analysis:* Direct web hosting control panels represent high-value targets for brute-force attacks and credential stuffing.

### Low / Informational Severity (Standard Network Services)
* **Communication & Collaboration Endpoints:**
  * Subdomains: [webmail.bshm.ac.uk](https://www.virustotal.com/gui/domain/webmail.bshm.ac.uk), [lyncaccess01.bshm.ac.uk](https://www.virustotal.com/gui/domain/lyncaccess01.bshm.ac.uk), [cpcalendars.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.bshm.ac.uk), [scheduler.bshm.ac.uk](https://www.virustotal.com/gui/domain/scheduler.bshm.ac.uk)
  * *Analysis:* Standard operational endpoints; require standard corporate MFA and TLS encryption enforcement.
* **Mail Ingress/Egress Infrastructure:**
  * Subdomains: [mailout.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailout.bshm.ac.uk), [mailgate.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailgate.bshm.ac.uk), [authsmtp.bshm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.bshm.ac.uk), [imap2.bshm.ac.uk](https://www.virustotal.com/gui/domain/imap2.bshm.ac.uk)
  * *Analysis:* Enterprise mail architecture components; require stringent SPF, DKIM, and DMARC record policies.
* **Core Network Infrastructure:**
  * Subdomain: [ns2.bshm.ac.uk](https://www.virustotal.com/gui/domain/ns2.bshm.ac.uk)
  * *Analysis:* Secondary Authoritative Name Server. Ensure secure DNS zone transfers and protection against DNS amplification attacks.

---

## V. Undetected / Benign Observations

All elements within the provided dataset reflect benign status across security intelligence feeds.

### Detailed Asset Breakdown

| Element Type | Asset Name / Identifier | Detection Ratio | Operational Status & Context |
| :--- | :--- | :--- | :--- |
| **Domain Target** | [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk) | 0/91 | Clean. Primary organizational domain. |
| **URL Endpoint** | [https://bshm.ac.uk/](https://www.virustotal.com/gui/url/e99b6c93044310ff3a5637d48773cf11b0b24f151482eb3b37ab015c6e8da3d1) | 0/93 | Clean. HTTPS main portal link. |
| **URL Endpoint** | [http://bshm.ac.uk/](https://www.virustotal.com/gui/url/bdf658bdb0a8c167292a7941f62070ab90023891cedce6909d25d2b1c05ea12d) | 0/93 | Clean. HTTP web fallback link. |
| **Active IP** | [77.72.1.47](https://www.virustotal.com/gui/ip-address/77.72.1.47) | 0 Engines | Active resolution as of Jan 6, 2026. Host infrastructure. |
| **Historical IP** | [213.138.97.180](https://www.virustotal.com/gui/ip-address/213.138.97.180) | 0 Engines | Historical resolution record (Sep 26, 2019). |
| **Subdomain** | [old.bshm.ac.uk](https://www.virustotal.com/gui/domain/old.bshm.ac.uk) | Undetected | Legacy site record. |
| **Subdomain** | [oldweb2.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldweb2.bshm.ac.uk) | Undetected | Legacy site record. |
| **Subdomain** | [staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk) | Undetected | Development/staging asset. |
| **Subdomain** | [oldsite.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldsite.bshm.ac.uk) | Undetected | Legacy site record. |
| **Subdomain** | [cpanel.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bshm.ac.uk) | Undetected | Web hosting administration portal. |
| **Subdomain** | [cpcalendars.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.bshm.ac.uk) | Undetected | cPanel calendar service. |
| **Subdomain** | [scheduler.bshm.ac.uk](https://www.virustotal.com/gui/domain/scheduler.bshm.ac.uk) | Undetected | Scheduling application endpoint. |
| **Subdomain** | [lyncaccess01.bshm.ac.uk](https://www.virustotal.com/gui/domain/lyncaccess01.bshm.ac.uk) | Undetected | Skype for Business / Lync Edge access. |
| **Subdomain** | [mailout.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailout.bshm.ac.uk) | Undetected | Outbound email gateway. |
| **Subdomain** | [ns2.bshm.ac.uk](https://www.virustotal.com/gui/domain/ns2.bshm.ac.uk) | Undetected | Secondary DNS server. |
| **Subdomain** | [mailgate.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailgate.bshm.ac.uk) | Undetected | Email filtering security gateway. |
| **Subdomain** | [authsmtp.bshm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.bshm.ac.uk) | Undetected | Authenticated SMTP submission endpoint. |
| **Subdomain** | [webmail.bshm.ac.uk](https://www.virustotal.com/gui/domain/webmail.bshm.ac.uk) | Undetected | User webmail interface. |
| **Subdomain** | [imap2.bshm.ac.uk](https://www.virustotal.com/gui/domain/imap2.bshm.ac.uk) | Undetected | Mail retrieval protocol endpoint. |

### Summary Conclusion
The analyzed domain [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk) presents no indicators of active compromise or malicious association across current global threat telemetry. Security operations teams are recommended to focus effort on standard attack surface hygiene by reviewing DNS hygiene for deprecated subdomains.

---

## Target (DOMAIN): [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bshm.ac.uk/](https://www.virustotal.com/gui/url/e99b6c93044310ff3a5637d48773cf11b0b24f151482eb3b37ab015c6e8da3d1) *(Verdict: 0/93 malicious)*
  - [http://bshm.ac.uk/](https://www.virustotal.com/gui/url/bdf658bdb0a8c167292a7941f62070ab90023891cedce6909d25d2b1c05ea12d) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.1.47](https://www.virustotal.com/gui/ip-address/77.72.1.47) *(Date: 2026-01-06)*
  - [213.138.97.180](https://www.virustotal.com/gui/ip-address/213.138.97.180) *(Date: 2019-09-26)*
- **Subdomains**:
  - [bshm.ac.uk](https://www.virustotal.com/gui/domain/bshm.ac.uk)
  - [old.bshm.ac.uk](https://www.virustotal.com/gui/domain/old.bshm.ac.uk)
  - [oldweb2.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldweb2.bshm.ac.uk)
  - [staging.bshm.ac.uk](https://www.virustotal.com/gui/domain/staging.bshm.ac.uk)
  - [oldsite.bshm.ac.uk](https://www.virustotal.com/gui/domain/oldsite.bshm.ac.uk)
  - [cpanel.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpanel.bshm.ac.uk)
  - [cpcalendars.bshm.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.bshm.ac.uk)
  - [scheduler.bshm.ac.uk](https://www.virustotal.com/gui/domain/scheduler.bshm.ac.uk)
  - [lyncaccess01.bshm.ac.uk](https://www.virustotal.com/gui/domain/lyncaccess01.bshm.ac.uk)
  - [mailout.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailout.bshm.ac.uk)
  - [ns2.bshm.ac.uk](https://www.virustotal.com/gui/domain/ns2.bshm.ac.uk)
  - [mailgate.bshm.ac.uk](https://www.virustotal.com/gui/domain/mailgate.bshm.ac.uk)
  - [authsmtp.bshm.ac.uk](https://www.virustotal.com/gui/domain/authsmtp.bshm.ac.uk)
  - [webmail.bshm.ac.uk](https://www.virustotal.com/gui/domain/webmail.bshm.ac.uk)
  - [imap2.bshm.ac.uk](https://www.virustotal.com/gui/domain/imap2.bshm.ac.uk)
---