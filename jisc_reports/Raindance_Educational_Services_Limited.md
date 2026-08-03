# GTI Analysis Report
Generated on: 2026-07-31 13:28:57


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Assessment Report

## I. Executive Summary

This Executive Risk Report presents an in-depth threat intelligence evaluation of the domain target [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) based on aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). 

As of July 31, 2026, analysis of the target domain indicates an overall threat assessment verdict of **UNDETECTED** with a **NONE** severity rating. Out of 91 security vendors evaluated, zero (0/91) have flagged [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) or its associated infrastructure as malicious. 

Telemetry indicates that [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) is an active academic domain belonging to the Raindance Film School (.ac.uk UK higher education domain extension). The domain's network footprint exhibits a natural hosting progression over time, transitioning from historical IP resolutions to its most recent active hosting IP address at [209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46) (recorded July 28, 2026). Associated web pages, marketing collateral (e.g., prospectuses), administrative portals, and subdomains demonstrate consistent benign behavior across all security engine evaluations.

---

## II. Threat Actors and Campaigns

Based on current threat telemetry, **no explicit Threat Actors or known state-sponsored/cybercrime Campaigns** are linked to [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) or its child infrastructure.

### Strategic Threat Vector Analysis
While no active campaigns or threat actor groups are associated with this domain, educational and academic domains (.ac.uk) are frequently targeted by opportunistic cyberthreat actors for the following reasons:
1. **Content Management System (CMS) Exposure**: Telemetry indicates the target site utilizes WordPress (evidenced by assets hosted under paths such as `/wp-content/uploads/2026/02/Raindance-Film-School-PROSPECTUS-2026.pdf`). Outdated WordPress core files, themes, or third-party plugins remain primary attack vectors for web skimming, SEO poisoning, and webshell installation.
2. **Subdomain Hijacking / Exposure**: Administrative subdomains such as [manage.raindance.ac.uk](https://www.virustotal.com/gui/domain/manage.raindance.ac.uk) and community domains like [alumni.raindance.ac.uk](https://www.virustotal.com/gui/domain/alumni.raindance.ac.uk) represent critical administrative attack surfaces requiring strong access controls to prevent credential harvesting or unauthorized access.

---

## III. Actionable Summary

### Prioritized Remediation & Preventive Measures
1. **Access Control Hardening**: Secure administrative portals, particularly [manage.raindance.ac.uk](https://www.virustotal.com/gui/domain/manage.raindance.ac.uk), behind strict Multi-Factor Authentication (MFA), IP whitelisting, or a Web Application Firewall (WAF) to prevent brute-force attacks and unauthorized access.
2. **CMS Maintenance & Asset Auditing**: Continuously audit and patch web content management systems, plugins, and upload directories (such as `/wp-content/uploads/`) to prevent weaponized PDF or PHP webshell deployments.
3. **URL Parameter Sanitization**: Investigate parameterized and dynamic URLs like [https://raindance.ac.uk/index.phpsproduct/zsunosj874915?id=182](https://www.virustotal.com/gui/url/4168ccdfab1b0ab217b8c34d9749f4bdad5b3cf2e2ad80048e4fab0b3da9af19) to ensure proper server-side input handling and rule out legacy/orphaned plugin rewrite paths.

### Defensive YARA Detection Rule
Although no malicious files were extracted from the current dataset, the following proactive YARA rule is designed for threat hunting across web servers to detect generic obfuscated PHP webshells commonly uploaded into public upload directories (such as `/wp-content/uploads/`).

```yara
rule Generic_PHP_Webshell_In_Uploads
{
    meta:
        description = "Detects generic obfuscated PHP webshells in upload directories"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "Proactive Defense Rule"

    strings:
        $php_tag = "<?php" ascii lower
        $s1 = "eval(base64_decode(" ascii
        $s2 = "system($_POST[" ascii
        $s3 = "passthru($_REQUEST[" ascii
        $s4 = "shell_exec(" ascii
        $s5 = "gzinflate(base64_decode(" ascii

    condition:
        filesize < 500KB and $php_tag at 0 and (1 of ($s*))
}
```

### Network Monitoring & Blocklist Considerations
*Note: Because all evaluated infrastructure elements returned benign verdicts (0 detections), blocking these indicators across enterprise boundary devices is **not recommended** as it would disrupt legitimate access to the academic portal. However, these network indicators should be ingested into Security Information and Event Management (SIEM) systems for logging and behavioral monitoring.*

* **Active Primary IP**: [209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46)
* **Historical Infrastructure IPs**:
  * [35.214.8.9](https://www.virustotal.com/gui/ip-address/35.214.8.9)
  * [89.200.139.104](https://www.virustotal.com/gui/ip-address/89.200.139.104)
  * [185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72)
* **Monitored Domain & Subdomains**:
  * [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk)
  * [www.raindance.ac.uk](https://www.virustotal.com/gui/domain/www.raindance.ac.uk)
  * [alumni.raindance.ac.uk](https://www.virustotal.com/gui/domain/alumni.raindance.ac.uk)
  * [manage.raindance.ac.uk](https://www.virustotal.com/gui/domain/manage.raindance.ac.uk)

---

## IV. Key Threats Identified

A rigorous analysis of all submitted telemetry indicates that **no critical, high, medium, or low-severity malicious threat artifacts** were detected.

| Threat Item | Severity Category | Vendor Detections | Assessment |
| :--- | :--- | :--- | :--- |
| Core Infrastructure ([raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk)) | **NONE** | 0/91 | Confirmed Benign / Clean |
| Associated URLs & Uploaded Media | **NONE** | 0/90 to 0/98 | Confirmed Benign / Clean |
| Subdomain Infrastructure | **NONE** | Clean Resolution | Monitored Infrastructure |

---

## V. Undetected/Benign Observations

### Analysis of Communicating Infrastructure & Associated URLs
All 15 analyzed URLs returned zero security vendor flags, validating that the public-facing content hosted under [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) is benign and non-malicious. Notable legitimate URLs include:

* **Legitimate Academic & Institutional Pages**:
  * Base Domain Endpoints: [https://raindance.ac.uk/](https://www.virustotal.com/gui/url/69aa022b1dcde07c813e550a39dfbc9cc72b7fe6dc1797ebd16c20c71dbc0991), [http://raindance.ac.uk/](https://www.virustotal.com/gui/url/1d7764ffb6afd10a5f75b919c0d38a2fe849e180437be26b50bbadb42c1c9de8), and [http://www.raindance.ac.uk/](https://www.virustotal.com/gui/url/952948da683aa2921745cd2b309d0c9cacbaf5818441ca73273df3d19a9a6956) *(0/95 malicious)*.
  * Course & Application Pages: [https://raindance.ac.uk/apply-now/](https://www.virustotal.com/gui/url/2bb942b87bdfdf9c970c7677c4990b971dc799f8d727f1a463b48f6945426730) *(0/92)*, [https://raindance.ac.uk/clearing/](https://www.virustotal.com/gui/url/732cbbc6f9f73e20207a6774dd8865b98dd8255b414c17ec5b5f4a7fb8181995) *(0/94)*, [https://raindance.ac.uk/ba-performing-arts/](https://www.virustotal.com/gui/url/8e6ba020ff47650cf2ba20586ead6799fa5b8b41b90b8ca2aa9afe802107ded6) *(0/97)*, [https://raindance.ac.uk/hnd-filmmaking/](https://www.virustotal.com/gui/url/45b1624f53f82e3e2e56c5b265ee07912b82f1b10597df30b0841f5c07ad4df8) *(0/92)*, and [https://raindance.ac.uk/postgraduate/ma-in-filmmaking/](https://www.virustotal.com/gui/url/737986bb2df8a6c81e4968b1d49b09555b416601005600eeff3e2d2e3cf5ea89) *(0/92)*.
  * Global Campus Hubs: [https://raindance.ac.uk/campus/](https://www.virustotal.com/gui/url/fa65aa00a06340fce7975348669ed6e57104994b6b8461db71090b4b6468fe96) *(0/98)*, [https://raindance.ac.uk/mexico/](https://www.virustotal.com/gui/url/9e28e4ad871c4cb9d7760f88b868a6c4ed46e839af9ddbb4229c877a0facb144) *(0/95)*, [https://raindance.ac.uk/dubai/](https://www.virustotal.com/gui/url/1a3689f00310ead8db583b8e4729daed73b59019c523f277e3ffbc4617580edf) *(0/90)*, and [https://raindance.ac.uk/postgraduate-dubai/ma-in-filmmaking-dubai/](https://www.virustotal.com/gui/url/73f138eda6692cd66eedfef4cc53c7777b21e8a54cb39661d9adcd5672765596) *(0/90)*.
  * Historical Archives: [https://raindance.ac.uk/short-courses-2023/](https://www.virustotal.com/gui/url/116102f2a26965a4ec7d06b01f2dbb972be285322cf3ae3bd727cdd84f065984) *(0/90)*.
* **Document Downloads**:
  * Prospectus PDF: [https://raindance.ac.uk/wp-content/uploads/2026/02/Raindance-Film-School-PROSPECTUS-2026.pdf](https://www.virustotal.com/gui/url/02376ea91f7350882de880f02efe12a26adeb25c9d8c1ce3dc70f372c8b0dbd1) *(0/94 malicious)*.
* **Dynamic Endpoint Query**:
  * Parameterized URL: [https://raindance.ac.uk/index.phpsproduct/zsunosj874915?id=182](https://www.virustotal.com/gui/url/4168ccdfab1b0ab217b8c34d9749f4bdad5b3cf2e2ad80048e4fab0b3da9af19) *(0/95 malicious)*.

### Subdomains Assessment
The identified subdomains represent standard institutional operational components:
* [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) & [www.raindance.ac.uk](https://www.virustotal.com/gui/domain/www.raindance.ac.uk): Main web application portals.
* [alumni.raindance.ac.uk](https://www.virustotal.com/gui/domain/alumni.raindance.ac.uk): Student and graduate engagement portal.
* [manage.raindance.ac.uk](https://www.virustotal.com/gui/domain/manage.raindance.ac.uk): Internal staff/administrative control panel.

### Historical IP Resolution Timeline
The domain [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) shows a typical cloud/hosting migration pattern:
1. **2021-03-26**: [185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72)
2. **2022-03-08**: [89.200.139.104](https://www.virustotal.com/gui/ip-address/89.200.139.104)
3. **2022-04-12**: [35.214.8.9](https://www.virustotal.com/gui/ip-address/35.214.8.9) (Google Cloud Platform)
4. **2026-07-28**: [209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46) (Current Active Resolution Host)

### Conclusion
The target domain [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk) poses **no current security risk** to the organization. Standard perimeter monitoring and routine web application security practices remain sufficient to maintain this security posture.

---

## Target (DOMAIN): [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.raindance.ac.uk/](https://www.virustotal.com/gui/url/952948da683aa2921745cd2b309d0c9cacbaf5818441ca73273df3d19a9a6956) *(Verdict: 0/95 malicious)*
  - [https://raindance.ac.uk/clearing/](https://www.virustotal.com/gui/url/732cbbc6f9f73e20207a6774dd8865b98dd8255b414c17ec5b5f4a7fb8181995) *(Verdict: 0/94 malicious)*
  - [https://raindance.ac.uk/wp-content/uploads/2026/02/Raindance-Film-School-PROSPECTUS-2026.pdf](https://www.virustotal.com/gui/url/02376ea91f7350882de880f02efe12a26adeb25c9d8c1ce3dc70f372c8b0dbd1) *(Verdict: 0/94 malicious)*
  - [http://raindance.ac.uk/](https://www.virustotal.com/gui/url/1d7764ffb6afd10a5f75b919c0d38a2fe849e180437be26b50bbadb42c1c9de8) *(Verdict: 0/94 malicious)*
  - [https://raindance.ac.uk/campus/](https://www.virustotal.com/gui/url/fa65aa00a06340fce7975348669ed6e57104994b6b8461db71090b4b6468fe96) *(Verdict: 0/98 malicious)*
  - [https://raindance.ac.uk/ba-performing-arts/](https://www.virustotal.com/gui/url/8e6ba020ff47650cf2ba20586ead6799fa5b8b41b90b8ca2aa9afe802107ded6) *(Verdict: 0/97 malicious)*
  - [https://raindance.ac.uk/index.phpsproduct/zsunosj874915?id=182](https://www.virustotal.com/gui/url/4168ccdfab1b0ab217b8c34d9749f4bdad5b3cf2e2ad80048e4fab0b3da9af19) *(Verdict: 0/95 malicious)*
  - [https://raindance.ac.uk/mexico/](https://www.virustotal.com/gui/url/9e28e4ad871c4cb9d7760f88b868a6c4ed46e839af9ddbb4229c877a0facb144) *(Verdict: 0/95 malicious)*
  - [https://raindance.ac.uk/](https://www.virustotal.com/gui/url/69aa022b1dcde07c813e550a39dfbc9cc72b7fe6dc1797ebd16c20c71dbc0991) *(Verdict: 0/95 malicious)*
  - [https://raindance.ac.uk/hnd-filmmaking/](https://www.virustotal.com/gui/url/45b1624f53f82e3e2e56c5b265ee07912b82f1b10597df30b0841f5c07ad4df8) *(Verdict: 0/92 malicious)*
  - [https://raindance.ac.uk/apply-now/](https://www.virustotal.com/gui/url/2bb942b87bdfdf9c970c7677c4990b971dc799f8d727f1a463b48f6945426730) *(Verdict: 0/92 malicious)*
  - [https://raindance.ac.uk/postgraduate/ma-in-filmmaking/](https://www.virustotal.com/gui/url/737986bb2df8a6c81e4968b1d49b09555b416601005600eeff3e2d2e3cf5ea89) *(Verdict: 0/92 malicious)*
  - [https://raindance.ac.uk/short-courses-2023/](https://www.virustotal.com/gui/url/116102f2a26965a4ec7d06b01f2dbb972be285322cf3ae3bd727cdd84f065984) *(Verdict: 0/90 malicious)*
  - [https://raindance.ac.uk/dubai/](https://www.virustotal.com/gui/url/1a3689f00310ead8db583b8e4729daed73b59019c523f277e3ffbc4617580edf) *(Verdict: 0/90 malicious)*
  - [https://raindance.ac.uk/postgraduate-dubai/ma-in-filmmaking-dubai/](https://www.virustotal.com/gui/url/73f138eda6692cd66eedfef4cc53c7777b21e8a54cb39661d9adcd5672765596) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [209.42.17.46](https://www.virustotal.com/gui/ip-address/209.42.17.46) *(Date: 2026-07-28)*
  - [35.214.8.9](https://www.virustotal.com/gui/ip-address/35.214.8.9) *(Date: 2022-04-12)*
  - [89.200.139.104](https://www.virustotal.com/gui/ip-address/89.200.139.104) *(Date: 2022-03-08)*
  - [185.103.119.72](https://www.virustotal.com/gui/ip-address/185.103.119.72) *(Date: 2021-03-26)*
- **Subdomains**:
  - [alumni.raindance.ac.uk](https://www.virustotal.com/gui/domain/alumni.raindance.ac.uk)
  - [manage.raindance.ac.uk](https://www.virustotal.com/gui/domain/manage.raindance.ac.uk)
  - [raindance.ac.uk](https://www.virustotal.com/gui/domain/raindance.ac.uk)
  - [www.raindance.ac.uk](https://www.virustotal.com/gui/domain/www.raindance.ac.uk)
---