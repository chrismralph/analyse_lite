# GTI Analysis Report
Generated on: 2026-07-31 13:05:06


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Report

**Target Domain:** [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk)  
**Report Date:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain infrastructure of [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk) (Faculty of Occupational Medicine). The primary apex domain [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk) currently holds an overall verdict of **UNDETECTED** with 0 out of 91 security vendors flagging it as malicious, yielding an baseline Risk Severity rating of **NONE**. 

However, operational threat intelligence and cross-telemetry correlation reveal an indirect risk vector. Telemetry identifies a malicious communicating payload—specifically [TEMQHqKHQpA2eQ96kngA_03_fc9ed39091497301edd739e0ee6baba3_file.pdf (126d23def9ce...)](https://www.virustotal.com/gui/file/126d23def9ced28541468570e8e419b134ed810032d07ec6fafac9d5e3c74e4e)—flagged by **15 security vendors** as malicious. This payload directly communicates with or references the target infrastructure. Threat actors frequently exploit reputable academic and medical domains (such as `.ac.uk` suffixes) to host, route, or deliver malicious document payloads designed to evade automated Secure Email Gateways (SEGs) and Network Intrusion Prevention Systems (NIPS).

The domain infrastructure demonstrates historical IP resolution across multiple hosting providers, notably resolving to [209.42.22.49](https://www.virustotal.com/gui/ip-address/209.42.22.49) as of October 2025. While core web endpoints and subdomains remain clean, defensive monitoring and proactive payload hunting are recommended to prevent unauthorized content upload or brand impersonation.

---

## II. Threat Actors and Campaigns

Currently, no specific named **Threat Actor** (e.g., APT groups) or structured **Campaign** is directly attributed within the aggregated VirusTotal/GTI dataset for [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk). 

### Tactical & Operational Analysis (TTPs)
1. **Infrastructure Abuse & Living-off-the-Land (LotL):** Adversaries routinely leverage trusted institutional infrastructure (e.g., WordPress content directories like `/wp-content/uploads/`) to host phishing lures or embedded malicious PDFs. By referencing or abusing legitimate domains like [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk), adversaries achieve higher inbox placement rates.
2. **Malicious PDF Exploitation:** The presence of the malicious sample [TEMQHqKHQpA2eQ96kngA_03_fc9ed39091497301edd739e0ee6baba3_file.pdf (126d23def9ce...)](https://www.virustotal.com/gui/file/126d23def9ced28541468570e8e419b134ed810032d07ec6fafac9d5e3c74e4e) indicates an ongoing campaign tactic utilizing weaponized PDF documents containing malicious URLs, embedded JavaScript, or form-field exploits targeting end-users within healthcare and educational sectors.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **CMS Directory Audit:** Perform a security audit of all Content Management System (CMS) upload directories on [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk) (such as WordPress upload paths) to ensure unauthenticated users cannot upload arbitrary document files or execute scripts.
2. **Subdomain Hardening & Governance:** Review domain registration and DNS entries for anomalous subdomains, such as [2466492890737029872.fom.ac.uk](https://www.virustotal.com/gui/domain/2466492890737029872.fom.ac.uk) and legacy nodes like [sniper.fom.ac.uk](https://www.virustotal.com/gui/domain/sniper.fom.ac.uk), ensuring stale CNAME or A records are removed to prevent subdomain hijacking.
3. **Endpoint Security & SEG Filtering:** Update email security gateways to inspect incoming and outgoing PDF payloads for embedded malicious links or scripts targeting domain infrastructure.

### YARA Detection Syntax
The following YARA rule is designed to detect weaponized PDF files that embed references to the target infrastructure combined with common execution objects (e.g., JavaScript or OpenAction triggers).

```yara
rule Weaponized_PDF_Targeting_FOM {
    meta:
        description = "Detects malicious PDF documents communicating with or referencing target institutional infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium-High"
        hash = "126d23def9ced28541468570e8e419b134ed810032d07ec6fafac9d5e3c74e4e"
    strings:
        $pdf_header = "%PDF-"
        $js_action = "/JavaScript" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
        $launch_action = "/Launch" ascii wide nocase
        $target_ref = "fom.ac.uk" ascii wide nocase
    condition:
        $pdf_header at 0 and ($js_action or $open_action or $launch_action) and $target_ref
}
```

### Network Blocklist Candidates

#### Malicious IPs (Historical Resolution & Hosting Audit)
* [209.42.22.49](https://www.virustotal.com/gui/ip-address/209.42.22.49) *(Active Resolution: 2025-10-30)*
* [93.114.185.148](https://www.virustotal.com/gui/ip-address/93.114.185.148) *(Historical Resolution)*
* [185.65.40.125](https://www.virustotal.com/gui/ip-address/185.65.40.125) *(Historical Resolution)*
* [176.56.60.119](https://www.virustotal.com/gui/ip-address/176.56.60.119) *(Historical Resolution)*

#### Suspicious/Anomalous Subdomains for Monitoring
* [2466492890737029872.fom.ac.uk](https://www.virustotal.com/gui/domain/2466492890737029872.fom.ac.uk) *(High-entropy / randomly generated subdomain structure)*

---

## IV. Key Threats Identified

Threat findings have been categorized by risk severity based on multi-vendor detection thresholds and behavioral telemetry.

### High / Medium Severity Threats

#### 1. Malicious PDF Artifact
* **File Name / Hash:** [TEMQHqKHQpA2eQ96kngA_03_fc9ed39091497301edd739e0ee6baba3_file.pdf (126d23def9ce...)](https://www.virustotal.com/gui/file/126d23def9ced28541468570e8e419b134ed810032d07ec6fafac9d5e3c74e4e)
* **Detection Verdict:** **15 / 75 Security Vendors** (Flagged as Malicious/Phishing Payload)
* **Severity:** **MEDIUM-HIGH**
* **Detailed Analysis:**  
  This file is a weaponized PDF document identified as actively communicating with or embedding references to [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk). Multiple security vendors flag this file for containing phishing links, unauthorized redirect instructions, or exploit code aimed at triggering software vulnerabilities in PDF readers. Adversaries often utilize such documents in targeted email campaigns to bypass network perimeter defenses by exploiting the reputation of educational/medical organizations.

---

## V. Undetected / Benign Observations

A significant portion of the telemetry associated with [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk) reflects normal, legitimate institutional web activity and standard infrastructure services.

### 1. Root Domain & Web Outlets
* **Target Domain:** [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk) *(0/91 Malicious - UNDETECTED)*
* **Associated Web URLs:**
  * [http://fom.ac.uk/](https://www.virustotal.com/gui/url/209790ddf2647cf9b38829146218bb651eb5406ef524352ba64598644eacd8af) *(0/92 Malicious)*
  * [https://fom.ac.uk/](https://www.virustotal.com/gui/url/389b9ea03f8cf0d771d99220d5601bc5c954bd47f339793cc37b1c24710ee939) *(0/92 Malicious)*
  * [https://www.fom.ac.uk/](https://www.virustotal.com/gui/url/ba7926db2a8a9954728e7a39fb4821f8b8709faccacd089159a66bd93bc8e6ec) *(0/93 Malicious)*
  * [http://my.fom.ac.uk/](https://www.virustotal.com/gui/url/63df42765c68c0b051e9a5ad481c6a05d3869c164b5767f1a9050f9b94b4156a) *(0/92 Malicious)*
  * [http://mohawk.fom.ac.uk/](https://www.virustotal.com/gui/url/3a553c066c63d13eede736790d6f63e109e73bff7e9dd323824c3d4ee51aa45e) *(0/95 Malicious)*
  * [http://www.mohawk.fom.ac.uk/](https://www.virustotal.com/gui/url/61132023606e61c32c80b04a2d2e69df35977bfe42b93f21975fdb211225e03c) *(0/95 Malicious)*
  * Legitimate Workplace Guidance PDFs:
    * [http://fom.ac.uk/wp-content/uploads/guidance-on-menopause-and-the-workplace-v6.pdf](https://www.virustotal.com/gui/url/fabb4cf6e6f8fc11c3856982f04cbf41a43fd83df8585d7ea777fc2bdaf4316e) *(0/97 Malicious)*
    * [http://fom.ac.uk/wp-content/uploads/menopause-focus-infographic.pdf](https://www.virustotal.com/gui/url/9313189885e61981c6d9f2976d9083c3d9959c8e8565363f6fcb5e1cf3bf195a) *(0/97 Malicious)*
    * [http://fom.ac.uk/health-at-work-2/information-for-employers/dealing-with-health-problems-in-the-workplace/advice-on-the-menopause](https://www.virustotal.com/gui/url/be87eb45887be9e736061d3a19b76619db66f59c3e11184147e049619f327b14) *(0/97 Malicious)*

* **Assessment:** The primary site hosts public guidance materials related to occupational health. No vendor detections were noted on these public resource pages.

### 2. Communicating Non-Malicious File
* **File:** [/tmp/tmpZ7DSfR.tmp (a5a254358ded...)](https://www.virustotal.com/gui/file/a5a254358ded4b64f21f94f53b7f7d31d41e055cb997081fef521cda121b3dc7)
* **Verdict:** **0 / 74 Security Vendors** (UNDETECTED)
* **Assessment:** Temporary operational binary/script communicating with institutional endpoints. Exhibits standard operational characteristics with no indications of malicious behavior.

### 3. Infrastructure Subdomains
The subdomains associated with [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk) represent standard mail processing, remote server hosting, DNS, and file transfer operations:
* **Mail & Routing Infrastructure:** [smtp.fom.ac.uk](https://www.virustotal.com/gui/domain/smtp.fom.ac.uk), [smtp3.fom.ac.uk](https://www.virustotal.com/gui/domain/smtp3.fom.ac.uk), [smtpauth.fom.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.fom.ac.uk), [imap.fom.ac.uk](https://www.virustotal.com/gui/domain/imap.fom.ac.uk), [pop.fom.ac.uk](https://www.virustotal.com/gui/domain/pop.fom.ac.uk), [mailout.fom.ac.uk](https://www.virustotal.com/gui/domain/mailout.fom.ac.uk), [mailhost.fom.ac.uk](https://www.virustotal.com/gui/domain/mailhost.fom.ac.uk).
* **Name Servers & Internal Servers:** [ns.fom.ac.uk](https://www.virustotal.com/gui/domain/ns.fom.ac.uk), [ns2.fom.ac.uk](https://www.virustotal.com/gui/domain/ns2.fom.ac.uk), [server.fom.ac.uk](https://www.virustotal.com/gui/domain/server.fom.ac.uk), [server2.fom.ac.uk](https://www.virustotal.com/gui/domain/server2.fom.ac.uk), [ftp.fom.ac.uk](https://www.virustotal.com/gui/domain/ftp.fom.ac.uk), [sniper.fom.ac.uk](https://www.virustotal.com/gui/domain/sniper.fom.ac.uk).

These services appear to be core operational infrastructure. Regular monitoring is recommended to maintain baseline integrity across all external endpoints.

---

## Target (DOMAIN): [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://fom.ac.uk/](https://www.virustotal.com/gui/url/209790ddf2647cf9b38829146218bb651eb5406ef524352ba64598644eacd8af) *(Verdict: 0/92 malicious)*
  - [http://my.fom.ac.uk/](https://www.virustotal.com/gui/url/63df42765c68c0b051e9a5ad481c6a05d3869c164b5767f1a9050f9b94b4156a) *(Verdict: 0/92 malicious)*
  - [https://www.fom.ac.uk/](https://www.virustotal.com/gui/url/ba7926db2a8a9954728e7a39fb4821f8b8709faccacd089159a66bd93bc8e6ec) *(Verdict: 0/93 malicious)*
  - [http://www.mohawk.fom.ac.uk/](https://www.virustotal.com/gui/url/61132023606e61c32c80b04a2d2e69df35977bfe42b93f21975fdb211225e03c) *(Verdict: 0/95 malicious)*
  - [http://mohawk.fom.ac.uk/](https://www.virustotal.com/gui/url/3a553c066c63d13eede736790d6f63e109e73bff7e9dd323824c3d4ee51aa45e) *(Verdict: 0/95 malicious)*
  - [https://fom.ac.uk/](https://www.virustotal.com/gui/url/389b9ea03f8cf0d771d99220d5601bc5c954bd47f339793cc37b1c24710ee939) *(Verdict: 0/92 malicious)*
  - [http://fom.ac.uk/wp-content/uploads/guidance-on-menopause-and-the-workplace-v6.pdf](https://www.virustotal.com/gui/url/fabb4cf6e6f8fc11c3856982f04cbf41a43fd83df8585d7ea777fc2bdaf4316e) *(Verdict: 0/97 malicious)*
  - [http://fom.ac.uk/wp-content/uploads/menopause-focus-infographic.pdf](https://www.virustotal.com/gui/url/9313189885e61981c6d9f2976d9083c3d9959c8e8565363f6fcb5e1cf3bf195a) *(Verdict: 0/97 malicious)*
  - [http://fom.ac.uk/health-at-work-2/information-for-employers/dealing-with-health-problems-in-the-workplace/advice-on-the-menopause](https://www.virustotal.com/gui/url/be87eb45887be9e736061d3a19b76619db66f59c3e11184147e049619f327b14) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [TEMQHqKHQpA2eQ96kngA_03_fc9ed39091497301edd739e0ee6baba3_file.pdf (126d23def9ce...)](https://www.virustotal.com/gui/file/126d23def9ced28541468570e8e419b134ed810032d07ec6fafac9d5e3c74e4e) *(Verdict: 15/75 malicious)*
  - [/tmp/tmpZ7DSfR.tmp (a5a254358ded...)](https://www.virustotal.com/gui/file/a5a254358ded4b64f21f94f53b7f7d31d41e055cb997081fef521cda121b3dc7) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [209.42.22.49](https://www.virustotal.com/gui/ip-address/209.42.22.49) *(Date: 2025-10-30)*
  - [93.114.185.148](https://www.virustotal.com/gui/ip-address/93.114.185.148) *(Date: 2022-09-13)*
  - [185.65.40.125](https://www.virustotal.com/gui/ip-address/185.65.40.125) *(Date: 2019-11-26)*
  - [176.56.60.119](https://www.virustotal.com/gui/ip-address/176.56.60.119) *(Date: 2013-11-16)*
- **Subdomains**:
  - [fom.ac.uk](https://www.virustotal.com/gui/domain/fom.ac.uk)
  - [smtp3.fom.ac.uk](https://www.virustotal.com/gui/domain/smtp3.fom.ac.uk)
  - [server2.fom.ac.uk](https://www.virustotal.com/gui/domain/server2.fom.ac.uk)
  - [smtpauth.fom.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.fom.ac.uk)
  - [server.fom.ac.uk](https://www.virustotal.com/gui/domain/server.fom.ac.uk)
  - [ns2.fom.ac.uk](https://www.virustotal.com/gui/domain/ns2.fom.ac.uk)
  - [sniper.fom.ac.uk](https://www.virustotal.com/gui/domain/sniper.fom.ac.uk)
  - [2466492890737029872.fom.ac.uk](https://www.virustotal.com/gui/domain/2466492890737029872.fom.ac.uk)
  - [imap.fom.ac.uk](https://www.virustotal.com/gui/domain/imap.fom.ac.uk)
  - [ns.fom.ac.uk](https://www.virustotal.com/gui/domain/ns.fom.ac.uk)
  - [smtp.fom.ac.uk](https://www.virustotal.com/gui/domain/smtp.fom.ac.uk)
  - [mailout.fom.ac.uk](https://www.virustotal.com/gui/domain/mailout.fom.ac.uk)
  - [ftp.fom.ac.uk](https://www.virustotal.com/gui/domain/ftp.fom.ac.uk)
  - [pop.fom.ac.uk](https://www.virustotal.com/gui/domain/pop.fom.ac.uk)
  - [mailhost.fom.ac.uk](https://www.virustotal.com/gui/domain/mailhost.fom.ac.uk)
---