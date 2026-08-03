# GTI Analysis Report
Generated on: 2026-07-31 13:05:46


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Analysis of [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk)

## I. Executive Summary

This Executive Risk Report presents a comprehensive Cyber Threat Intelligence (CTI) assessment of the domain target **[fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk)** based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

### Key Findings Overview:
* **Target Domain**: [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk)
* **Overall Assessment Verdict**: **UNDETECTED**
* **Security Vendor Detection Ratio**: **0/91** vendors flagged this domain as malicious.
* **Assessed Risk Level**: **NONE / BENIGN**

Analysis of the domain infrastructure reveals an educational institution domain (`.ac.uk` TLD) with a clean historical and operational security posture. Evaluation of associated web resources (9 communicating URLs), historical IP resolutions (8 distinct IP endpoints recorded between 2015 and 2026), and registered subdomains (15 active/historical subdomains) yielded zero positive detections across all evaluated security engines. There are no signs of active compromise, malicious hosting, command-and-control (C2) activity, or phishing distribution tied to this environment.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry and cross-correlation with known threat group repositories, **no Threat Actors or specialized threat campaigns** are currently associated with **[fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk)** or its infrastructure.

### Tactical Context & Threat Landscape Analysis:
While no adversary activity (such as APT campaigns or ransomware syndicates) has been observed leveraging this domain, academic and educational institutions under the `.ac.uk` TLD remain general targets for opportunistic cyber threat actors. Common threat models targeting academic infrastructure include:
1. **Credential Harvesting & Phishing**: Exploiting mail services (such as [vmail.fipc.ac.uk](https://www.virustotal.com/gui/domain/vmail.fipc.ac.uk) or [mailgw.fipc.ac.uk](https://www.virustotal.com/gui/domain/mailgw.fipc.ac.uk)) to gain access to institutional accounts.
2. **Infrastructure Subversion**: Compromising legacy hosting endpoints to host unauthorized landing pages or web shells.
3. **Subdomain Hijacking**: Abandoned subdomains or stale DNS records targeting older IP infrastructure (e.g., historical resolutions like [79.170.43.15](https://www.virustotal.com/gui/ip-address/79.170.43.15)) could potentially present hijacking risks if DNS hygiene is neglected.

Currently, telemetry confirms **zero active threat group engagement or campaign operations**.

---

## III. Actionable Summary

### Prioritized Remediation & Security Posture Recommendations

1. **Maintain Subdomain & DNS Hygiene**: Auditing registered subdomains—specifically administrative and email gateways such as [root.fipc.ac.uk](https://www.virustotal.com/gui/domain/root.fipc.ac.uk), [server1.fipc.ac.uk](https://www.virustotal.com/gui/domain/server1.fipc.ac.uk), and [gw.fipc.ac.uk](https://www.virustotal.com/gui/domain/gw.fipc.ac.uk)—to ensure pointing records do not resolve to stale or deallocated IP space.
2. **Email Security Controls**: Enforce SPF, DKIM, and DMARC policies across mail subdomains ([smtp3.fipc.ac.uk](https://www.virustotal.com/gui/domain/smtp3.fipc.ac.uk), [vmail.fipc.ac.uk](https://www.virustotal.com/gui/domain/vmail.fipc.ac.uk), [mail5.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail5.fipc.ac.uk), [mail7.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail7.fipc.ac.uk), and [mail11.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail11.fipc.ac.uk)) to prevent domain spoofing.
3. **HTTP Encrypted Transport Enforcement**: Enforce global HTTPS redirect across legacy endpoints such as [http://fipc.ac.uk/](https://www.virustotal.com/gui/url/57f1d89384a5dcd7204aa716c275e36d0bf139837899bc1bbe20898053a20dad) to ensure encrypted communications.

### Defensive Rules (Draft YARA Rule Syntax)

Although no malicious payloads were identified in this evaluation, the following generic threat hunting YARA rule is drafted for proactive monitoring of web servers hosting resources under [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk) against unauthorized web shells or malicious script injections:

```yara
rule Hunt_Academic_Webshell_Injections {
    meta:
        description = "Proactive threat hunting rule for unauthorized web shell scripts on educational web infrastructure"
        author = "Senior CTI Analyst"
        target_domain = "fipc.ac.uk"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii lower
        $cmd = "passthru($_POST" ascii lower
        $exec = "shell_exec($_GET" ascii lower
        $system = "system($_REQUEST" ascii lower

    condition:
        $php_tag at 0 and any of ($eval, $cmd, $exec, $system)
}
```

### Network Blocklist Candidates

* **Malicious Domains / IPs**: **None**. No IP address or domain endpoint evaluated in this dataset currently exhibits a malicious verdict.
* **Monitoring Infrastructure List** (For logging/observation, *not* blocking):
  * Active IP Endpoint: [147.79.98.228](https://www.virustotal.com/gui/ip-address/147.79.98.228) (Resolved 2026-01-16)
  * Historical IP Endpoints: [62.182.21.67](https://www.virustotal.com/gui/ip-address/62.182.21.67), [46.29.91.63](https://www.virustotal.com/gui/ip-address/46.29.91.63), [176.32.230.28](https://www.virustotal.com/gui/ip-address/176.32.230.28), [149.255.58.54](https://www.virustotal.com/gui/ip-address/149.255.58.54), [149.255.62.83](https://www.virustotal.com/gui/ip-address/149.255.62.83), [149.255.58.101](https://www.virustotal.com/gui/ip-address/149.255.58.101), [79.170.43.15](https://www.virustotal.com/gui/ip-address/79.170.43.15).

---

## IV. Key Threats Identified

A thorough review of the intelligence dataset reveals **zero (0) high, medium, or low severity threats** associated with files or payloads linked to [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk).

| Threat Category | File / Artifact | Severity | Detection Ratio | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Critical Threats** | *None Identified* | N/A | 0/90+ | Clean |
| **High Threats** | *None Identified* | N/A | 0/90+ | Clean |
| **Medium Threats** | *None Identified* | N/A | 0/90+ | Clean |
| **Low Threats** | *None Identified* | N/A | 0/90+ | Clean |

---

## V. Undetected/Benign Observations

All observed endpoints, URLs, IP resolutions, and subdomains associated with [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk) display clean vendor telemetry and benign characteristics.

### 1. Evaluated Web Endpoints (Communicating URLs)
The following website pages were analyzed and confirmed fully benign:
* [https://fipc.ac.uk/](https://www.virustotal.com/gui/url/ceea0b02288e933b8c700f50e49af44b6dddc7d1f3adff86f1125195d8f56aaa) *(0/93 malicious)* — Primary HTTPS homepage.
* [http://fipc.ac.uk/](https://www.virustotal.com/gui/url/57f1d89384a5dcd7204aa716c275e36d0bf139837899bc1bbe20898053a20dad) *(0/83 malicious)* — Standard HTTP entry point.
* [https://fipc.ac.uk/about-us/](https://www.virustotal.com/gui/url/1d189f6dfbe52225af01c195f2f7b95da91fe7b42799f6e1372668af565529ae) *(0/97 malicious)* — Information page.
* [https://fipc.ac.uk/about-us/our-team-2/](https://www.virustotal.com/gui/url/97b84d202ba525040ea78c063c03f9e94442c9357220f158ad1b7b5bd76325da) *(0/96 malicious)* — Team directory page.
* [https://fipc.ac.uk/contact-us/](https://www.virustotal.com/gui/url/0109b50adb1e22a585685d700ab5389cdbb6ad1cd8533e9a9c6041e35b7d2d5b) *(0/97 malicious)* — Contact form page.
* [https://fipc.ac.uk/how-to-apply/](https://www.virustotal.com/gui/url/8b6ba6c96b73358ac1fef02b49a0091cb24c9ebe904d19a587ee07e6686f4e50) *(0/96 malicious)* — Application instructions page.
* [https://fipc.ac.uk/routes/](https://www.virustotal.com/gui/url/4ca55cdd56a3eb687ffb47f411965d49a492749d5c20aad78b7a3726ec1222e8) *(0/90 malicious)* — Educational routes page.
* [https://fipc.ac.uk/routes/qts-and-pgce-non-salaried-school-direct/](https://www.virustotal.com/gui/url/81b6440153b8e0ae6274dfa5d59c1ee3754b80338ace4ebccb5431cb8bde78ed) *(0/95 malicious)* — Specific course overview page.
* [https://fipc.ac.uk/why-choose-us/](https://www.virustotal.com/gui/url/cac9bb37763cfb9aeeabb1a735c1ad84833c42b5228cda03d2b201b83b15f8ca) *(0/93 malicious)* — Institutional rationale page.

### 2. DNS & Network Resolution Telemetry
The domain [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk) has resolved across the following infrastructure IP nodes over time, all of which present clean reputations:
* [147.79.98.228](https://www.virustotal.com/gui/ip-address/147.79.98.228) *(Latest active resolution: 2026-01-16)*
* [62.182.21.67](https://www.virustotal.com/gui/ip-address/62.182.21.67) *(Historical: 2022-07-24)*
* [46.29.91.63](https://www.virustotal.com/gui/ip-address/46.29.91.63) *(Historical: 2020-09-10)*
* [176.32.230.28](https://www.virustotal.com/gui/ip-address/176.32.230.28) *(Historical: 2019-12-04)*
* [149.255.58.54](https://www.virustotal.com/gui/ip-address/149.255.58.54) *(Historical: 2019-11-28)*
* [149.255.62.83](https://www.virustotal.com/gui/ip-address/149.255.62.83) *(Historical: 2019-03-13)*
* [149.255.58.101](https://www.virustotal.com/gui/ip-address/149.255.58.101) *(Historical: 2018-04-18)*
* [79.170.43.15](https://www.virustotal.com/gui/ip-address/79.170.43.15) *(Historical: 2015-08-07)*

### 3. Enumerated Subdomains
Fifteen subdomains belonging to the target domain structure were identified and mapped. All are standard operational web, mail, administrative, and nameserver hosts:
* **DNS Infrastructure**: [ns.fipc.ac.uk](https://www.virustotal.com/gui/domain/ns.fipc.ac.uk), [ns1.fipc.ac.uk](https://www.virustotal.com/gui/domain/ns1.fipc.ac.uk), [ns2.fipc.ac.uk](https://www.virustotal.com/gui/domain/ns2.fipc.ac.uk)
* **Email Infrastructure**: [smtp3.fipc.ac.uk](https://www.virustotal.com/gui/domain/smtp3.fipc.ac.uk), [vmail.fipc.ac.uk](https://www.virustotal.com/gui/domain/vmail.fipc.ac.uk), [mail5.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail5.fipc.ac.uk), [mail7.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail7.fipc.ac.uk), [mail11.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail11.fipc.ac.uk), [mailgw.fipc.ac.uk](https://www.virustotal.com/gui/domain/mailgw.fipc.ac.uk)
* **Server & Gateway Infrastructure**: [root.fipc.ac.uk](https://www.virustotal.com/gui/domain/root.fipc.ac.uk), [host.fipc.ac.uk](https://www.virustotal.com/gui/domain/host.fipc.ac.uk), [server1.fipc.ac.uk](https://www.virustotal.com/gui/domain/server1.fipc.ac.uk), [srv.fipc.ac.uk](https://www.virustotal.com/gui/domain/srv.fipc.ac.uk), [gw.fipc.ac.uk](https://www.virustotal.com/gui/domain/gw.fipc.ac.uk), [comune.fipc.ac.uk](https://www.virustotal.com/gui/domain/comune.fipc.ac.uk)

### Conclusion
Target domain **[fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk)** currently presents no observable malicious risk. Standard periodic monitoring and ongoing DNS configuration hygiene remain the recommended operational course of action.

---

## Target (DOMAIN): [fipc.ac.uk](https://www.virustotal.com/gui/domain/fipc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fipc.ac.uk/contact-us/](https://www.virustotal.com/gui/url/0109b50adb1e22a585685d700ab5389cdbb6ad1cd8533e9a9c6041e35b7d2d5b) *(Verdict: 0/97 malicious)*
  - [https://fipc.ac.uk/about-us/](https://www.virustotal.com/gui/url/1d189f6dfbe52225af01c195f2f7b95da91fe7b42799f6e1372668af565529ae) *(Verdict: 0/97 malicious)*
  - [https://fipc.ac.uk/about-us/our-team-2/](https://www.virustotal.com/gui/url/97b84d202ba525040ea78c063c03f9e94442c9357220f158ad1b7b5bd76325da) *(Verdict: 0/96 malicious)*
  - [https://fipc.ac.uk/how-to-apply/](https://www.virustotal.com/gui/url/8b6ba6c96b73358ac1fef02b49a0091cb24c9ebe904d19a587ee07e6686f4e50) *(Verdict: 0/96 malicious)*
  - [https://fipc.ac.uk/routes/](https://www.virustotal.com/gui/url/4ca55cdd56a3eb687ffb47f411965d49a492749d5c20aad78b7a3726ec1222e8) *(Verdict: 0/90 malicious)*
  - [https://fipc.ac.uk/routes/qts-and-pgce-non-salaried-school-direct/](https://www.virustotal.com/gui/url/81b6440153b8e0ae6274dfa5d59c1ee3754b80338ace4ebccb5431cb8bde78ed) *(Verdict: 0/95 malicious)*
  - [https://fipc.ac.uk/why-choose-us/](https://www.virustotal.com/gui/url/cac9bb37763cfb9aeeabb1a735c1ad84833c42b5228cda03d2b201b83b15f8ca) *(Verdict: 0/93 malicious)*
  - [https://fipc.ac.uk/](https://www.virustotal.com/gui/url/ceea0b02288e933b8c700f50e49af44b6dddc7d1f3adff86f1125195d8f56aaa) *(Verdict: 0/93 malicious)*
  - [http://fipc.ac.uk/](https://www.virustotal.com/gui/url/57f1d89384a5dcd7204aa716c275e36d0bf139837899bc1bbe20898053a20dad) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [147.79.98.228](https://www.virustotal.com/gui/ip-address/147.79.98.228) *(Date: 2026-01-16)*
  - [62.182.21.67](https://www.virustotal.com/gui/ip-address/62.182.21.67) *(Date: 2022-07-24)*
  - [46.29.91.63](https://www.virustotal.com/gui/ip-address/46.29.91.63) *(Date: 2020-09-10)*
  - [176.32.230.28](https://www.virustotal.com/gui/ip-address/176.32.230.28) *(Date: 2019-12-04)*
  - [149.255.58.54](https://www.virustotal.com/gui/ip-address/149.255.58.54) *(Date: 2019-11-28)*
  - [149.255.62.83](https://www.virustotal.com/gui/ip-address/149.255.62.83) *(Date: 2019-03-13)*
  - [149.255.58.101](https://www.virustotal.com/gui/ip-address/149.255.58.101) *(Date: 2018-04-18)*
  - [79.170.43.15](https://www.virustotal.com/gui/ip-address/79.170.43.15) *(Date: 2015-08-07)*
- **Subdomains**:
  - [ns1.fipc.ac.uk](https://www.virustotal.com/gui/domain/ns1.fipc.ac.uk)
  - [root.fipc.ac.uk](https://www.virustotal.com/gui/domain/root.fipc.ac.uk)
  - [ns2.fipc.ac.uk](https://www.virustotal.com/gui/domain/ns2.fipc.ac.uk)
  - [ns.fipc.ac.uk](https://www.virustotal.com/gui/domain/ns.fipc.ac.uk)
  - [smtp3.fipc.ac.uk](https://www.virustotal.com/gui/domain/smtp3.fipc.ac.uk)
  - [vmail.fipc.ac.uk](https://www.virustotal.com/gui/domain/vmail.fipc.ac.uk)
  - [mail5.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail5.fipc.ac.uk)
  - [host.fipc.ac.uk](https://www.virustotal.com/gui/domain/host.fipc.ac.uk)
  - [comune.fipc.ac.uk](https://www.virustotal.com/gui/domain/comune.fipc.ac.uk)
  - [server1.fipc.ac.uk](https://www.virustotal.com/gui/domain/server1.fipc.ac.uk)
  - [mailgw.fipc.ac.uk](https://www.virustotal.com/gui/domain/mailgw.fipc.ac.uk)
  - [mail7.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail7.fipc.ac.uk)
  - [gw.fipc.ac.uk](https://www.virustotal.com/gui/domain/gw.fipc.ac.uk)
  - [srv.fipc.ac.uk](https://www.virustotal.com/gui/domain/srv.fipc.ac.uk)
  - [mail11.fipc.ac.uk](https://www.virustotal.com/gui/domain/mail11.fipc.ac.uk)
---