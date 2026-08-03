# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `thebcc.ac.uk`

**Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk), an academic domain associated with the Building Crafts College (UK). Current aggregated telemetry from VirusTotal / Google Threat Intelligence (GTI) indicates a **NONE / UNDETECTED** security severity rating, with 0 out of 91 security vendors flagging the root domain as malicious.

### Key Observations & Strategic Risk Overview
1. **Malicious Activity & Reputation:** No active malicious activity, phishing campaigns, or malware hosting events were identified across the target domain or its immediate URLs. All evaluated content pages returned clean verdicts across standard engine checks.
2. **Attack Surface & Subdomain Exposure:** Intelligence analysis identified multiple operational subdomains, including administrative and remote endpoints such as [intranet.thebcc.ac.uk](https://www.virustotal.com/gui/domain/intranet.thebcc.ac.uk), [remote.thebcc.ac.uk](https://www.virustotal.com/gui/domain/remote.thebcc.ac.uk), [mail.thebcc.ac.uk](https://www.virustotal.com/gui/domain/mail.thebcc.ac.uk), and [autodiscover.thebcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.thebcc.ac.uk). While these services are standard for institutional infrastructure, exposed remote management and mail configuration interfaces represent potential vectors for credential harvesting or brute-force initial access.
3. **Infrastructure Dynamic:** Domain resolution history shows transition across multiple hosting assets over time, spanning from historical IP [81.143.3.100](https://www.virustotal.com/gui/ip-address/81.143.3.100) (2014) to more recent hosting infrastructure including [185.27.21.26](https://www.virustotal.com/gui/ip-address/185.27.21.26) (November 2023) and [176.32.230.251](https://www.virustotal.com/gui/ip-address/176.32.230.251) (February 2023).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current telemetry and GTI metadata, **no specific Advanced Persistent Threat (APT) groups, known cybercrime syndicates, or active threat campaigns** are currently tied to [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk) or its historical infrastructure.

### Industry Context & Threat Landscape
Although no direct targeting or malicious indicators were identified in this dataset, educational and vocational training institutions within the `.ac.uk` TLD face specific contextual threats:
* **Initial Access Brokers (IABs):** Frequently target exposed remote portals like [remote.thebcc.ac.uk](https://www.virustotal.com/gui/domain/remote.thebcc.ac.uk) via stolen credentials or unpatched VPN/Remote Access vulnerabilities to establish persistent access.
* **Credential Harvesting & Phishing:** Subdomains such as [autodiscover.thebcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.thebcc.ac.uk) and [mail.thebcc.ac.uk](https://www.virustotal.com/gui/domain/mail.thebcc.ac.uk) represent high-value targets for adversary-in-the-middle (AiTM) phishing kits aimed at compromising student and staff Office 365 / Exchange accounts.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations
1. **Access Control & Multi-Factor Authentication (MFA):** Ensure strict, phishing-resistant MFA (FIDO2/WebAuthn) is enforced on all external-facing portals, specifically [remote.thebcc.ac.uk](https://www.virustotal.com/gui/domain/remote.thebcc.ac.uk) and [intranet.thebcc.ac.uk](https://www.virustotal.com/gui/domain/intranet.thebcc.ac.uk).
2. **Subdomain Hardening:** Perform continuous attack surface management (ASM) to ensure internal development endpoints or deprecated subdomains are not left exposed without adequate access controls or IP whitelisting.
3. **Mail Security Posture:** Verify strict implementation of SPF, DKIM, and DMARC (`p=reject`) policies to prevent unauthorized spoofing of emails originating from [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk) or [mail.thebcc.ac.uk](https://www.virustotal.com/gui/domain/mail.thebcc.ac.uk).

### YARA Rule (Proactive Web Shell & Endpoint Security Monitoring)
Since no malicious binaries were present in the target telemetry, the following proactive YARA rule is provided to detect potential generic PHP web shells or webshell artifacts that target PHP-based academic web servers:

```yara
rule Generic_PHP_Webshell_Detection {
    meta:
        description = "Detects common generic PHP web shell backdoor artifacts on web servers"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii lower
        $eval = "eval(base64_decode(" ascii
        $system = "system($_POST[" ascii
        $passthru = "passthru($_GET[" ascii
        $exec = "shell_exec(" ascii
        $cmd = "preg_replace(\"/.*/e\"" ascii
    condition:
        $php_tag at 0 and any of ($eval, $system, $passthru, $exec, $cmd)
}
```

### Network Blocklist Candidates
* **Malicious IPs / Domains:** **None.** Based on GTI multi-engine scanning, zero security vendors have flagged [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk) or its resolved hosting infrastructure as malicious. Immediate blocklisting is **not recommended** to prevent legitimate traffic disruption to educational resources.
* **Infrastructure Monitoring List:** For threat hunting and SIEM logging, monitor traffic targeting historically resolved infrastructure to detect unexpected shifts:
  * [185.27.21.26](https://www.virustotal.com/gui/ip-address/185.27.21.26)
  * [176.32.230.251](https://www.virustotal.com/gui/ip-address/176.32.230.251)
  * [91.227.222.87](https://www.virustotal.com/gui/ip-address/91.227.222.87)
  * [91.227.222.86](https://www.virustotal.com/gui/ip-address/91.227.222.86)
  * [81.143.3.100](https://www.virustotal.com/gui/ip-address/81.143.3.100)

---

## IV. Key Threats Identified

### Malicious File & Hash Breakdown

| Severity | File Name / Hash | Verdict / Score | Malware Family | Context / Analysis |
| :--- | :--- | :--- | :--- | :--- |
| **Critical** | None | N/A | N/A | No critical malicious payloads found. |
| **High** | None | N/A | N/A | No high-severity threats detected in telemetry. |
| **Medium** | None | N/A | N/A | No medium-risk binaries associated with domain. |
| **Low / Info** | Internal Web Portals | Benign (0/91) | Informational | Potential attack surface vectors via remote/intranet subdomains. |

### Exposure & Vulnerability Risk Analysis
* **Remote Access Exposure:** The presence of [remote.thebcc.ac.uk](https://www.virustotal.com/gui/domain/remote.thebcc.ac.uk) and [intranet.thebcc.ac.uk](https://www.virustotal.com/gui/domain/intranet.thebcc.ac.uk) indicates remote workforce/student access services. Unmanaged exposure of these endpoints could allow password spraying or vulnerability exploitation if services are unpatched.
* **Mail Autodiscovery:** The [autodiscover.thebcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.thebcc.ac.uk) subdomain represents Exchange/email setup infrastructure. Monitoring login telemetry on associated services is required to detect brute-force attempts.

---

## V. Undetected/Benign Observations

All sampled web pages and subdomains associated with [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk) yielded clean assessments across security engines. The content reflects standard educational course materials, administrative contact pages, and application portals.

### Sampled Safe URLs
* [https://thebcc.ac.uk/](https://www.virustotal.com/gui/url/6c94aebdcabb1addbf0cee18637c6cfb2275fb975a765f6b2613416a169f16a7) *(0/92 malicious)* — Main college homepage.
* [https://thebcc.ac.uk/courses/stonemasonry-heritage-course-city-guilds-assured-full-time/](https://www.virustotal.com/gui/url/b2a036f4547b1289b311bfaa44d2a23db815158d2149d098cde73c4dbcd702fb) *(0/92 malicious)* — Course descriptive page.
* [https://thebcc.ac.uk/stonemasonry/](https://www.virustotal.com/gui/url/bf9127cff3eb64499ef9b6c913f08b511429dc23c19f5651ead7102226fd01b9) *(0/92 malicious)* — Departmental informational page.
* [http://thebcc.ac.uk/](https://www.virustotal.com/gui/url/95260fec2e798062c96ba70779588287d06767fd1b273859ddc36d6898b8b8fa) *(0/93 malicious)* — Standard HTTP landing endpoint.
* [https://thebcc.ac.uk/courses/](https://www.virustotal.com/gui/url/b5393cb412a1b5f2d130515782a2306b8cccc0b3193ce53be274a7b83ffebbb2) *(0/98 malicious)* — Course directory index.
* [https://thebcc.ac.uk/courses/fine-furniture-design-making-diploma-part-time/](https://www.virustotal.com/gui/url/9501008a943236f18a82d72721bec629aa4023987dab5142c8d70f6cc40c54f4) *(0/98 malicious)* — Vocational course details page.
* [http://www.thebcc.ac.uk/](https://www.virustotal.com/gui/url/67a68bf2181bda244f6f42a47acae07c30977722fd613ed147129f5e9c9928b7) *(0/97 malicious)* — Standard web alias.
* [https://thebcc.ac.uk/contact/](https://www.virustotal.com/gui/url/d7f3cd476466d68e63f40c1037df01464bbf2f125e334933618e121276136b2e) *(0/97 malicious)* — Public contact form.
* [https://thebcc.ac.uk/apply-now/](https://www.virustotal.com/gui/url/80f453f6dfae725cb051a15cf5205499cdbde4c358c6c50c20f4db0c55b6fa81) *(0/90 malicious)* — Enrollment application interface.
* [https://thebcc.ac.uk/courses/fine-furniture-design-making-diploma-september-2023/](https://www.virustotal.com/gui/url/438f47fae4a055445f28292f1bd86cde112d89ab3404d5a78e274ca7b6915436) *(0/90 malicious)* — Historical course offering page.

### Evaluated Infrastructure & Subdomains
* [www.thebcc.ac.uk](https://www.virustotal.com/gui/domain/www.thebcc.ac.uk) — Primary public web server alias.
* [mail.thebcc.ac.uk](https://www.virustotal.com/gui/domain/mail.thebcc.ac.uk) — Mail server domain endpoint.

### Summary Verdict
Target domain [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk) exhibits a clean security profile with zero malicious flags. Security teams should maintain routine patch management on web platforms and remote portals while enforcing multi-factor authentication across public-facing services.

---

## Target (DOMAIN): [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://thebcc.ac.uk/](https://www.virustotal.com/gui/url/6c94aebdcabb1addbf0cee18637c6cfb2275fb975a765f6b2613416a169f16a7) *(Verdict: 0/92 malicious)*
  - [https://thebcc.ac.uk/courses/stonemasonry-heritage-course-city-guilds-assured-full-time/](https://www.virustotal.com/gui/url/b2a036f4547b1289b311bfaa44d2a23db815158d2149d098cde73c4dbcd702fb) *(Verdict: 0/92 malicious)*
  - [https://thebcc.ac.uk/stonemasonry/](https://www.virustotal.com/gui/url/bf9127cff3eb64499ef9b6c913f08b511429dc23c19f5651ead7102226fd01b9) *(Verdict: 0/92 malicious)*
  - [http://thebcc.ac.uk/](https://www.virustotal.com/gui/url/95260fec2e798062c96ba70779588287d06767fd1b273859ddc36d6898b8b8fa) *(Verdict: 0/93 malicious)*
  - [https://thebcc.ac.uk/courses/](https://www.virustotal.com/gui/url/b5393cb412a1b5f2d130515782a2306b8cccc0b3193ce53be274a7b83ffebbb2) *(Verdict: 0/98 malicious)*
  - [https://thebcc.ac.uk/courses/fine-furniture-design-making-diploma-part-time/](https://www.virustotal.com/gui/url/9501008a943236f18a82d72721bec629aa4023987dab5142c8d70f6cc40c54f4) *(Verdict: 0/98 malicious)*
  - [http://www.thebcc.ac.uk/](https://www.virustotal.com/gui/url/67a68bf2181bda244f6f42a47acae07c30977722fd613ed147129f5e9c9928b7) *(Verdict: 0/97 malicious)*
  - [https://thebcc.ac.uk/contact/](https://www.virustotal.com/gui/url/d7f3cd476466d68e63f40c1037df01464bbf2f125e334933618e121276136b2e) *(Verdict: 0/97 malicious)*
  - [https://thebcc.ac.uk/apply-now/](https://www.virustotal.com/gui/url/80f453f6dfae725cb051a15cf5205499cdbde4c358c6c50c20f4db0c55b6fa81) *(Verdict: 0/90 malicious)*
  - [https://thebcc.ac.uk/courses/fine-furniture-design-making-diploma-september-2023/](https://www.virustotal.com/gui/url/438f47fae4a055445f28292f1bd86cde112d89ab3404d5a78e274ca7b6915436) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.27.21.26](https://www.virustotal.com/gui/ip-address/185.27.21.26) *(Date: 2023-11-10)*
  - [176.32.230.251](https://www.virustotal.com/gui/ip-address/176.32.230.251) *(Date: 2023-02-08)*
  - [91.227.222.87](https://www.virustotal.com/gui/ip-address/91.227.222.87) *(Date: 2019-09-27)*
  - [91.227.222.86](https://www.virustotal.com/gui/ip-address/91.227.222.86) *(Date: 2019-06-10)*
  - [81.143.3.100](https://www.virustotal.com/gui/ip-address/81.143.3.100) *(Date: 2014-07-17)*
- **Subdomains**:
  - [thebcc.ac.uk](https://www.virustotal.com/gui/domain/thebcc.ac.uk)
  - [intranet.thebcc.ac.uk](https://www.virustotal.com/gui/domain/intranet.thebcc.ac.uk)
  - [remote.thebcc.ac.uk](https://www.virustotal.com/gui/domain/remote.thebcc.ac.uk)
  - [autodiscover.thebcc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.thebcc.ac.uk)
  - [mail.thebcc.ac.uk](https://www.virustotal.com/gui/domain/mail.thebcc.ac.uk)
  - [www.thebcc.ac.uk](https://www.virustotal.com/gui/domain/www.thebcc.ac.uk)
---