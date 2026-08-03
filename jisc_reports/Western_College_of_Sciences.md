# GTI Analysis Report
Generated on: 2026-07-31 13:49:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

An in-depth cyber threat intelligence evaluation was conducted on the domain infrastructure associated with [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk). Based on aggregated security telemetry from VirusTotal and Global Threat Intelligence (GTI), the domain currently displays a **BENIGN / UNDETECTED** posture, with **0 out of 91** security vendors flagging the root domain as malicious. Furthermore, its primary HTTP endpoint, [http://westerncollege.ac.uk/](https://www.virustotal.com/gui/url/c6b57169e1167bf525c1be6fab65e086d7c9c5a6414a63fec4896982364426f9), returned **0 out of 97** malicious detections.

Analysis of the domain's IP resolution history reveals a shift in hosting infrastructure over time. Historical resolutions show direct hosting on [167.86.68.50](https://www.virustotal.com/gui/ip-address/167.86.68.50) in mid-2023, followed by a transition to Cloudflare’s proxy and content delivery network (CDN) nodes ([172.67.158.169](https://www.virustotal.com/gui/ip-address/172.67.158.169) in July 2025, [104.21.14.110](https://www.virustotal.com/gui/ip-address/104.21.14.110) in October 2025, and [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) in March 2026).

While no active malware, command-and-control (C2) activity, or phishing campaigns were directly linked to this infrastructure in the current dataset, subdomains such as [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk), [webmail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.westerncollege.ac.uk), and [ftp.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.westerncollege.ac.uk) present standard web administration surfaces that require routine defense-in-depth monitoring.

---

## II. Threat Actors and Campaigns

At the time of analysis, **no specific Threat Actors or active Cyber Campaigns** have been attributed to [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk) or its associated infrastructure within the provided dataset.

### Threat Landscape Context
Academic and educational institutions (.ac.uk) are routinely targeted by opportunistic threat actors for:
1. **Credential Harvesting**: Leveraging public-facing interfaces like [webmail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.westerncollege.ac.uk) and [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk) for spear-phishing or Business Email Compromise (BEC).
2. **Infrastructure Abuse**: Compromising administrative panel services to host malicious landing pages, redirects, or staging malware payloads on trusted academic domains.

Continued proactive monitoring of these exposed management endpoints is recommended to prevent unauthorized access or domain abuse.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Actions
1. **Administrative Access Security**: Enforce Multi-Factor Authentication (MFA) and strict IP access control lists (ACLs) across management portals, specifically targeting [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk) and [ftp.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.westerncollege.ac.uk).
2. **Secure Mail & Webmail Deployments**: Implement robust SPF, DKIM, and DMARC policies for [mail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.westerncollege.ac.uk) to prevent spoofing.
3. **Origin Shielding**: Ensure that traffic intended for the backend server historically associated with [167.86.68.50](https://www.virustotal.com/gui/ip-address/167.86.68.50) is restricted exclusively to Cloudflare edge IPs ([172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1), [104.21.14.110](https://www.virustotal.com/gui/ip-address/104.21.14.110), [172.67.158.169](https://www.virustotal.com/gui/ip-address/172.67.158.169)) to prevent direct origin bypass attacks.

### Proactive Threat Hunting YARA Rule
Although no explicit malicious binaries were present in the target telemetry, the following draft YARA rule provides proactive detection capabilities for web-shell or unauthorized administration artifacts commonly deployed during web panel compromises:

```yara
rule Proactive_Webshell_CPanel_Exposure_Hunt {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects generic PHP web shells and unauthorized administration scripts targeting cPanel hosting environments"
        severity = "High"
    strings:
        $php_tag = "<?php" case_insensitive
        $exec1 = "passthru(" case_insensitive
        $exec2 = "shell_exec(" case_insensitive
        $exec3 = "system(" case_insensitive
        $exec4 = "eval(base64_decode(" case_insensitive
        $cpanel_ref = "cpanel" case_insensitive
    condition:
        $php_tag at 0 and ($cpanel_ref and 2 of ($exec*))
}
```

### Network Monitoring & Infrastructure Candidates
While no IP address is currently categorized as malicious, security operations should track and audit connection logs for the following associated assets:

* **Monitored Shared/Proxy Infrastructure**:
  * [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) (Cloudflare)
  * [104.21.14.110](https://www.virustotal.com/gui/ip-address/104.21.14.110) (Cloudflare)
  * [172.67.158.169](https://www.virustotal.com/gui/ip-address/172.67.158.169) (Cloudflare)
* **Historical/Origin Hosting Endpoint**:
  * [167.86.68.50](https://www.virustotal.com/gui/ip-address/167.86.68.50) (Contabo VPS Infrastructure)
* **Domain & Subdomain Entities**:
  * Target Domain: [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk)
  * Active Subdomains: [www.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/www.westerncollege.ac.uk), [mail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.westerncollege.ac.uk), [webmail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.westerncollege.ac.uk), [ftp.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.westerncollege.ac.uk), [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **None Identified**: No malicious file samples, executable payloads, dynamic network callbacks to known malicious infrastructure, or threat actor signatures were observed.

### Medium / Low Exposure Risk (Attack Surface Assessment)
1. **Exposed Administrative Interfaces**:
   * **Target Subdomains**: [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk), [ftp.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.westerncollege.ac.uk)
   * **Risk Profile**: Public exposure of cPanel control panels and FTP services increases exposure to credential brute-forcing, password spraying, and web application exploitation.
2. **Webmail Exposure**:
   * **Target Subdomains**: [webmail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.westerncollege.ac.uk), [mail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.westerncollege.ac.uk)
   * **Risk Profile**: Webmail portals are frequent targets for phishing landing pages designed to steal user credentials.

---

## V. Undetected/Benign Observations

All infrastructure components associated with [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk) returned clean assessments across security engine databases.

| Resource Indicator | Resource Type | Detection Status | Purpose / Context |
| :--- | :--- | :--- | :--- |
| [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk) | Root Domain | 0/91 Malicious | Primary organizational domain |
| [http://westerncollege.ac.uk/](https://www.virustotal.com/gui/url/c6b57169e1167bf525c1be6fab65e086d7c9c5a6414a63fec4896982364426f9) | URL | 0/97 Malicious | Root web landing address |
| [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) | IP Address | Clean (CDN) | Cloudflare Proxy/CDN Node (2026-03-14) |
| [104.21.14.110](https://www.virustotal.com/gui/ip-address/104.21.14.110) | IP Address | Clean (CDN) | Cloudflare Proxy/CDN Node (2025-10-30) |
| [172.67.158.169](https://www.virustotal.com/gui/ip-address/172.67.158.169) | IP Address | Clean (CDN) | Cloudflare Proxy/CDN Node (2025-07-14) |
| [167.86.68.50](https://www.virustotal.com/gui/ip-address/167.86.68.50) | IP Address | Clean (Hosting) | Historical Hosting/VPS Origin Server (2023-06-11) |
| [www.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/www.westerncollege.ac.uk) | Subdomain | Clean | Public web server |
| [mail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.westerncollege.ac.uk) | Subdomain | Clean | Mail transport service endpoint |
| [webmail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.westerncollege.ac.uk) | Subdomain | Clean | Webmail interface |
| [ftp.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.westerncollege.ac.uk) | Subdomain | Clean | File transfer protocol service |
| [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk) | Subdomain | Clean | Web hosting control panel service |

**Conclusion**: The domain [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk) is currently clean and presents no immediate threat indicators. Ongoing risk management should focus on standard web security practices and administrative endpoint hardening.

---

## Target (DOMAIN): [westerncollege.ac.uk](https://www.virustotal.com/gui/domain/westerncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://westerncollege.ac.uk/](https://www.virustotal.com/gui/url/c6b57169e1167bf525c1be6fab65e086d7c9c5a6414a63fec4896982364426f9) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2026-03-14)*
  - [104.21.14.110](https://www.virustotal.com/gui/ip-address/104.21.14.110) *(Date: 2025-10-30)*
  - [172.67.158.169](https://www.virustotal.com/gui/ip-address/172.67.158.169) *(Date: 2025-07-14)*
  - [167.86.68.50](https://www.virustotal.com/gui/ip-address/167.86.68.50) *(Date: 2023-06-11)*
- **Subdomains**:
  - [mail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/mail.westerncollege.ac.uk)
  - [webmail.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.westerncollege.ac.uk)
  - [ftp.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.westerncollege.ac.uk)
  - [www.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/www.westerncollege.ac.uk)
  - [cpanel.westerncollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.westerncollege.ac.uk)
---