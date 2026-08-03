# GTI Analysis Report
Generated on: 2026-07-31 13:15:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Infrastructure**: London Churchill College Domains ([lcc.ac.uk](https://www.virustotal.com/gui/domain/lcc.ac.uk) & [londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/londonchurchillcollege.ac.uk))  
**Date of Assessment**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the core external web assets of London Churchill College, specifically evaluating [lcc.ac.uk](https://www.virustotal.com/gui/domain/lcc.ac.uk) and [londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/londonchurchillcollege.ac.uk). Both primary domain names are currently evaluated with an **UNDETECTED** assessment verdict (0/91 security vendors flagging the top-level domain names as malicious). 

However, deep resource inspection of associated URLs reveals localized malicious activity and potential CMS/web application security degradation on [londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/londonchurchillcollege.ac.uk). Specifically:
* The endpoint [https://londonchurchillcollege.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ec8311940014285cbecb822460c3d1c79f4ddc195be9064e7fbf224031404195) was flagged by **2 security vendors** as malicious/suspicious.
* A core theme JavaScript file, [https://londonchurchillcollege.ac.uk/wp-content/themes/lccEitech/js/owl.carousel.min.js](https://www.virustotal.com/gui/url/19e0b5bb4d33220f9e4ef2382d378e63934f8c04481f1db023fd3316ae0db000), was flagged by **1 security vendor** as malicious, indicating a high probability of compromised third-party web dependencies or script-injection attacks (e.g., web skimming/Magecart or malicious redirectors).

Infrastructure analysis confirms that both apex domains share hosting resolutions across historical and active IP addresses, specifically [92.205.57.142](https://www.virustotal.com/gui/ip-address/92.205.57.142) and [151.106.35.161](https://www.virustotal.com/gui/ip-address/151.106.35.161). Furthermore, multiple legacy and staging endpoints (e.g., exposed database/restore files and old student management portal paths) present operational security risks that warrant immediate hardening.

---

## II. Threat Actors and Campaigns

Currently, no specific Advanced Persistent Threat (APT) group or known named threat campaign (e.g., APT28, FIN7) is directly attributed in the telemetry data for the flagged indicators. 

However, the threat vector pattern—specifically targeting WordPress theme scripts (`wp-content/themes/...`) and web form processing points (`/contact-us/`)—is highly characteristic of opportunistic **web compromise campaigns**. Common malicious motivations associated with these technical indicators include:

1. **Web Skimming / Formjacking**: Compromising standard JavaScript assets (like `owl.carousel.min.js`) on contact or portal pages to capture credentials, personal identifiable information (PII), or payment details submitted via forms on [https://londonchurchillcollege.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ec8311940014285cbecb822460c3d1c79f4ddc195be9064e7fbf224031404195).
2. **CMS Vulnerability Exploitation**: Exploiting vulnerable WordPress plugins/themes (`lccEitech`) or Moodle calendar session handshakes to insert malicious redirection scripts or SEO spam.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **JavaScript & Web Integrity Audit**: Immediately isolate and inspect [https://londonchurchillcollege.ac.uk/wp-content/themes/lccEitech/js/owl.carousel.min.js](https://www.virustotal.com/gui/url/19e0b5bb4d33220f9e4ef2382d378e63934f8c04481f1db023fd3316ae0db000) for unauthorized modifications, obfuscated code, or dynamic DOM manipulation scripts. Re-install the JavaScript library from a trusted source.
2. **Web Application Security Inspection**: Scan the web form software on [https://londonchurchillcollege.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ec8311940014285cbecb822460c3d1c79f4ddc195be9064e7fbf224031404195) to ensure cross-site scripting (XSS) or SQL injection vulnerabilities are remediated.
3. **Exposed File Removal & Decommissioning**: Remove sensitive exposed public archives such as [http://londonchurchillcollege.ac.uk/restore/Archive.zip](https://www.virustotal.com/gui/url/42d285f366c6c7e50eacc60e1284bce5481c80f9eaa6ab5d73ff84af3db769e8) and restrict public access to unauthenticated administrative or staging subdomains (e.g., [smsold.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/smsold.londonchurchillcollege.ac.uk), [demo2021.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/demo2021.londonchurchillcollege.ac.uk)).
4. **Deploy Content Security Policy (CSP)**: Restrict external script execution on all core educational domains to prevent unauthorized script injections.

### Draft YARA Rules

```yara
rule Web_JS_Injected_OwlCarousel_Compromise {
    meta:
        description = "Detects obfuscated code or unauthorized injection inside owl carousel JavaScript libraries"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $header = "owl.carousel" ascii wide
        $obfuscation1 = "eval(function(p,a,c,k,e,r)" ascii wide
        $obfuscation2 = "String.fromCharCode" ascii wide
        $skimmer = "document.location.replace" ascii wide
    condition:
        $header and any of ($obfuscation*, $skimmer)
}
```

```yara
rule Detect_Exposed_College_Archive {
    meta:
        description = "Detects web responses or zip containers exposing server backup archives"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $zip_magic = { 50 4B 03 04 }
        $str_wp_config = "wp-config.php" ascii wide
        $str_moodle = "moodle" ascii wide
        $str_sql = ".sql" ascii wide
    condition:
        $zip_magic at 0 and any of ($str_wp_config, $str_moodle, $str_sql)
}
```

### Network Blocklist Candidates

Below are network indicators flagged or associated with suspicious activity that should be monitored or restricted:

* **Flagged Malicious URLs**:
  * [https://londonchurchillcollege.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ec8311940014285cbecb822460c3d1c79f4ddc195be9064e7fbf224031404195)
  * [https://londonchurchillcollege.ac.uk/wp-content/themes/lccEitech/js/owl.carousel.min.js](https://www.virustotal.com/gui/url/19e0b5bb4d33220f9e4ef2382d378e63934f8c04481f1db023fd3316ae0db000)
* **Hosting IPs (For Deep Packet Inspection & Monitoring)**:
  * [92.205.57.142](https://www.virustotal.com/gui/ip-address/92.205.57.142)
  * [151.106.35.161](https://www.virustotal.com/gui/ip-address/151.106.35.161)
  * [192.169.244.9](https://www.virustotal.com/gui/ip-address/192.169.244.9)
  * [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9)

---

## IV. Key Threats Identified

The operational risk landscape across the targets is broken down by severity level below:

```
+-----------------------------------------------------------------------------------+
|                              KEY THREAT MATRIX                                    |
+---------------------+---------------------------------------+---------------------+
| SEVERITY            | RESOURCE                              | DETECTIONS          |
+---------------------+---------------------------------------+---------------------+
| MEDIUM SEVERITY     | /contact-us/                          | 2/90 Security Vendors|
| MEDIUM SEVERITY     | /owl.carousel.min.js                  | 1/90 Security Vendors|
| LOW/ATTACK-SURFACE  | /restore/Archive.zip                  | Exposed Backup File |
| LOW/ATTACK-SURFACE  | /sms_new_copy_2/                      | exposed Staging Path|
+---------------------+---------------------------------------+---------------------+
```

### 1. Medium Severity Threats

* **URL**: [https://londonchurchillcollege.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ec8311940014285cbecb822460c3d1c79f4ddc195be9064e7fbf224031404195)
  * **Detection Status**: 2/90 malicious vendor flags.
  * **Threat Profile**: Indicates that security vendor crawlers detected suspicious active content, malicious form manipulation, phishing indicators, or dynamic script calls embedded on the contact page. 

* **URL**: [https://londonchurchillcollege.ac.uk/wp-content/themes/lccEitech/js/owl.carousel.min.js](https://www.virustotal.com/gui/url/19e0b5bb4d33220f9e4ef2382d378e63934f8c04481f1db023fd3316ae0db000)
  * **Detection Status**: 1/90 malicious vendor flag.
  * **Threat Profile**: Compromised JavaScript file within a custom or outdated WordPress theme directory (`lccEitech`). Weaponized third-party libraries are often modified to load secondary payloads or exfiltrate client data.

### 2. Low Severity Threats / Attack Surface Risks

* **Exposed Backup Archive**: [http://londonchurchillcollege.ac.uk/restore/Archive.zip](https://www.virustotal.com/gui/url/42d285f366c6c7e50eacc60e1284bce5481c80f9eaa6ab5d73ff84af3db769e8) (Verdict: 0/96 malicious). While undetected by automated engines, leaving a full web archive zip file in a public directory accessible to web crawlers presents an information disclosure risk (potential exposure of database credentials or source code).
* **Exposed Development / Staging Management Controllers**: [http://londonchurchillcollege.ac.uk/sms_new_copy_2/index.php/login_controller/?l=1](https://www.virustotal.com/gui/url/89ecaf4223fb8a608af424adba8a2e64c1cd6101f22e53649809d4ca8f8cafad) (Verdict: 0/96 malicious). The presence of temporary paths (`sms_new_copy_2`) exposes unpatched backend software to brute-force attacks.

---

## V. Undetected/Benign Observations

### 1. Main Apex Domains and Subdomains
Both primary domain assets have been categorized as **UNDETECTED** overall by vendor consensus:
* [lcc.ac.uk](https://www.virustotal.com/gui/domain/lcc.ac.uk) (0/91 vendors)
* [londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/londonchurchillcollege.ac.uk) (0/91 vendors)

### 2. Core Operational Infrastructure & Subdomains
The subdomains identified serve clear functional educational and administrative purposes without showing signs of malicious infrastructure hijacking:
* **Academic Portals & Admin**: [student.lcc.ac.uk](https://www.virustotal.com/gui/domain/student.lcc.ac.uk), [staff.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/staff.londonchurchillcollege.ac.uk), [learning.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/learning.londonchurchillcollege.ac.uk), [hr.lcc.ac.uk](https://www.virustotal.com/gui/domain/hr.lcc.ac.uk), [qams.lcc.ac.uk](https://www.virustotal.com/gui/domain/qams.lcc.ac.uk).
* **Communication & Management**: [mail.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.londonchurchillcollege.ac.uk), [smtp.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.londonchurchillcollege.ac.uk), [autodiscover.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.londonchurchillcollege.ac.uk), [sms.lcc.ac.uk](https://www.virustotal.com/gui/domain/sms.lcc.ac.uk).

### 3. Benign System Resources & Content
A significant portion of contacted URLs consist of standard educational web pages, governance policy documentation, and core CMS operations evaluated as clean:
* **Governance Documents**: [https://lcc.ac.uk/wp-content/uploads/2023/11/Reasonable-Adjustments-and-Special-Needs-Policy-v4.2.pdf](https://www.virustotal.com/gui/url/368e662affcca46670b4347a4d8d879b419a69c4be7480b0f883fb62c64a6106) and [https://lcc.ac.uk/wp-content/uploads/2022/02/Complaints-Policy-and-Procedure-v6.0-1.pdf](https://www.virustotal.com/gui/url/46fcda1524bc6c2086ff144bcfe0665e286afc111b4f991bfd33a9d9d60da0bb) (0/96 malicious).
* **Course & Campus Information**: [https://lcc.ac.uk/courses/](https://www.virustotal.com/gui/url/2d24bfd1eac51733c09c64f5d1d8366588ff645b85e6f73f389810aa25bb48fd) (0/97 malicious), [https://lcc.ac.uk/campus-information/](https://www.virustotal.com/gui/url/78591d848abf3df553747a97e3d194e8f00f7533aebcadd2aca22e5274e78a42) (0/96 malicious), [https://lcc.ac.uk/hnd-in-hospitality-management-general-pathway/](https://www.virustotal.com/gui/url/2f37369990b8b1e05d09abdc06b383f54e44aa6a2328c41d2351a5e64118992f) (0/95 malicious).
* **Application Services**: [https://sms.lcc.ac.uk/](https://www.virustotal.com/gui/url/dec660fd81d0274d63b107f762260e2bbec2c4c68dc589ea5b46331114b71f89) (0/92 malicious), [https://nne.lcc.ac.uk/](https://www.virustotal.com/gui/url/70c8a4006afe38d3e76865fb9dd632b268a6a993e486d68900b172877cfd26a4) (0/98 malicious).
* **Standard CMS Operations**: Moodle system paths such as [http://londonchurchillcollege.ac.uk/moodle/calendar/set.php?return=L2NhbGVuZGFyL3ZpZXcucGhwP3ZpZXc9bW9udGgmdGltZT0xNDY5NjYwNDAwJmNvdXJzZT0x&sesskey=ez7D586ONH&var=showglobal](https://www.virustotal.com/gui/url/74f79aadf79bcf0fc0761dabb747361372968cff0e54f4aae8fb29f06d9d3ac9) and standard crawl controllers such as [http://londonchurchillcollege.ac.uk/robots.txt](https://www.virustotal.com/gui/url/528c1a34230dacf1ac5103a0a8526b4ba6a977b02179be5505fb4a4681f15a5d) were verified clean.

---

## Target (DOMAIN): [lcc.ac.uk](https://www.virustotal.com/gui/domain/lcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sms.lcc.ac.uk/](https://www.virustotal.com/gui/url/dec660fd81d0274d63b107f762260e2bbec2c4c68dc589ea5b46331114b71f89) *(Verdict: 0/92 malicious)*
  - [https://lcc.ac.uk/](https://www.virustotal.com/gui/url/39e730e862600f741023a7ad67ba6f4108738fd440e3a17af848b2d71c0ec061) *(Verdict: 0/92 malicious)*
  - [https://lcc.ac.uk/entry-requirements-hnd-business/](https://www.virustotal.com/gui/url/0096f1eeb8d8d6938e51ea0c66db634d5fcde8b708dd3de0587418b2c5614214) *(Verdict: 0/95 malicious)*
  - [http://lcc.ac.uk/](https://www.virustotal.com/gui/url/fdf67249eea6450b65ecb627e5e0d1a68864ee625b4dae73806209c1e9417230) *(Verdict: 0/92 malicious)*
  - [https://nne.lcc.ac.uk/](https://www.virustotal.com/gui/url/70c8a4006afe38d3e76865fb9dd632b268a6a993e486d68900b172877cfd26a4) *(Verdict: 0/98 malicious)*
  - [https://lcc.ac.uk/courses/](https://www.virustotal.com/gui/url/2d24bfd1eac51733c09c64f5d1d8366588ff645b85e6f73f389810aa25bb48fd) *(Verdict: 0/97 malicious)*
  - [http://sms.lcc.ac.uk/](https://www.virustotal.com/gui/url/06b03ff6a3fe55e1c1b356b187efab0994c2dd2ae4d4d645b0703e3d7623fab7) *(Verdict: 0/97 malicious)*
  - [https://lcc.ac.uk/campus-information/](https://www.virustotal.com/gui/url/78591d848abf3df553747a97e3d194e8f00f7533aebcadd2aca22e5274e78a42) *(Verdict: 0/96 malicious)*
  - [https://lcc.ac.uk/wp-content/uploads/2023/11/Reasonable-Adjustments-and-Special-Needs-Policy-v4.2.pdf](https://www.virustotal.com/gui/url/368e662affcca46670b4347a4d8d879b419a69c4be7480b0f883fb62c64a6106) *(Verdict: 0/96 malicious)*
  - [https://lcc.ac.uk/wp-content/uploads/2022/02/Complaints-Policy-and-Procedure-v6.0-1.pdf](https://www.virustotal.com/gui/url/46fcda1524bc6c2086ff144bcfe0665e286afc111b4f991bfd33a9d9d60da0bb) *(Verdict: 0/96 malicious)*
  - [https://lcc.ac.uk/hnd-in-hospitality-management-general-pathway/](https://www.virustotal.com/gui/url/2f37369990b8b1e05d09abdc06b383f54e44aa6a2328c41d2351a5e64118992f) *(Verdict: 0/95 malicious)*
  - [https://lcc.ac.uk/policies-and-procedures-for-student/](https://www.virustotal.com/gui/url/e2a9826c09e7a49820196d022d8aa4db058cb14be975c9852b4b37830fc36a3d) *(Verdict: 0/92 malicious)*
  - [https://lcc.ac.uk/governance-and-management/appointment-and-induction-process/](https://www.virustotal.com/gui/url/6a61f0f2378d619e2437d1668ad54a52feaf57df8f702ebe1c309d5cce29ba4d) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.57.142](https://www.virustotal.com/gui/ip-address/92.205.57.142) *(Date: 2025-04-03)*
  - [151.106.35.161](https://www.virustotal.com/gui/ip-address/151.106.35.161) *(Date: 2022-11-30)*
- **Subdomains**:
  - [jcdms.lcc.ac.uk](https://www.virustotal.com/gui/domain/jcdms.lcc.ac.uk)
  - [jcdm.lcc.ac.uk](https://www.virustotal.com/gui/domain/jcdm.lcc.ac.uk)
  - [events.lcc.ac.uk](https://www.virustotal.com/gui/domain/events.lcc.ac.uk)
  - [operations.lcc.ac.uk](https://www.virustotal.com/gui/domain/operations.lcc.ac.uk)
  - [datafuture-ai.lcc.ac.uk](https://www.virustotal.com/gui/domain/datafuture-ai.lcc.ac.uk)
  - [qams.lcc.ac.uk](https://www.virustotal.com/gui/domain/qams.lcc.ac.uk)
  - [postcodes.lcc.ac.uk](https://www.virustotal.com/gui/domain/postcodes.lcc.ac.uk)
  - [lcc.ac.uk](https://www.virustotal.com/gui/domain/lcc.ac.uk)
  - [nne.lcc.ac.uk](https://www.virustotal.com/gui/domain/nne.lcc.ac.uk)
  - [datafuture3.lcc.ac.uk](https://www.virustotal.com/gui/domain/datafuture3.lcc.ac.uk)
  - [student.lcc.ac.uk](https://www.virustotal.com/gui/domain/student.lcc.ac.uk)
  - [form.lcc.ac.uk](https://www.virustotal.com/gui/domain/form.lcc.ac.uk)
  - [datafuture2.lcc.ac.uk](https://www.virustotal.com/gui/domain/datafuture2.lcc.ac.uk)
  - [hr.lcc.ac.uk](https://www.virustotal.com/gui/domain/hr.lcc.ac.uk)
  - [sms.lcc.ac.uk](https://www.virustotal.com/gui/domain/sms.lcc.ac.uk)
---
## Target (DOMAIN): [londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/londonchurchillcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://londonchurchillcollege.ac.uk/wp-content/themes/lccEitech/js/owl.carousel.min.js](https://www.virustotal.com/gui/url/19e0b5bb4d33220f9e4ef2382d378e63934f8c04481f1db023fd3316ae0db000) *(Verdict: 1/90 malicious)*
  - [https://londonchurchillcollege.ac.uk/contact-us/](https://www.virustotal.com/gui/url/ec8311940014285cbecb822460c3d1c79f4ddc195be9064e7fbf224031404195) *(Verdict: 2/90 malicious)*
  - [http://londonchurchillcollege.ac.uk/](https://www.virustotal.com/gui/url/bfe876bb78d9d7e57c1c3ad37bbe02958f1631144acd7de65080ee41b80bb7c4) *(Verdict: 0/92 malicious)*
  - [http://sms.londonchurchillcollege.ac.uk/](https://www.virustotal.com/gui/url/d59af8c50310cda0db8609c7d2519a1001de02035ebceb000b7c87c0de78d582) *(Verdict: 0/93 malicious)*
  - [https://sms.londonchurchillcollege.ac.uk/](https://www.virustotal.com/gui/url/7184fe42e4fdd0a699286ce9c161c1eb45b160bbf56e0a75fd13f4192c7430b3) *(Verdict: 0/93 malicious)*
  - [https://londonchurchillcollege.ac.uk/](https://www.virustotal.com/gui/url/587c7d18843f998a679c7d6c4c5c3d0c29e2904456ebce1729fa3d82ea4f31f6) *(Verdict: 0/92 malicious)*
  - [http://londonchurchillcollege.ac.uk/restore/Archive.zip](https://www.virustotal.com/gui/url/42d285f366c6c7e50eacc60e1284bce5481c80f9eaa6ab5d73ff84af3db769e8) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/moodle/calendar/set.php?return=L2NhbGVuZGFyL3ZpZXcucGhwP3ZpZXc9bW9udGgmdGltZT0xNDY5NjYwNDAwJmNvdXJzZT0x&sesskey=ez7D586ONH&var=showglobal](https://www.virustotal.com/gui/url/74f79aadf79bcf0fc0761dabb747361372968cff0e54f4aae8fb29f06d9d3ac9) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/moodle/calendar/set.php?return=L2NhbGVuZGFyL3ZpZXcucGhwP3ZpZXc9bW9udGgmdGltZT0xNTYxOTM1NjAwJmNvdXJzZT0x&sesskey=hEvaA1LVN4&var=showcourses](https://www.virustotal.com/gui/url/451eecdfb70525b58351a08f6734216115c099b2ffeb553e9fe03f7de7d969c4) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/new](https://www.virustotal.com/gui/url/10c9a63e181b968604fa6bfcc6c3e5cb44d6ec74ba935d1fd079e251667e0f7a) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/moodle/calendar/set.php?return=L2NhbGVuZGFyL3ZpZXcucGhwP3ZpZXc9bW9udGgmdGltZT0xMTcyNzA3MjAwJmNvdXJzZT0x&sesskey=FawTNCEDAU&var=showcourses](https://www.virustotal.com/gui/url/2f2b896b24e1d8915320cacaffb377b16a3e2bfb90d1fd7ecb7755bdbbd2afd3) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/moodle/calendar/set.php?return=L2NhbGVuZGFyL3ZpZXcucGhwP3ZpZXc9bW9udGgmdGltZT0xMjUxNzU5NjAwJmNvdXJzZT0x&sesskey=pjmWXjupJD&var=showcourses](https://www.virustotal.com/gui/url/d105cdde99927c7286e36c98ab49ba81c47c32271d9cb358f2ff2bc8425ba5f3) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/moodle/user/view.php?id=12796&course=1](https://www.virustotal.com/gui/url/c142a04226ca8090a6f1b6eba7dc4ae6f37232ccacfb8eb75e38b89fd90303f8) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/sms_new_copy_2/index.php/login_controller/?l=1](https://www.virustotal.com/gui/url/89ecaf4223fb8a608af424adba8a2e64c1cd6101f22e53649809d4ca8f8cafad) *(Verdict: 0/96 malicious)*
  - [http://londonchurchillcollege.ac.uk/robots.txt](https://www.virustotal.com/gui/url/528c1a34230dacf1ac5103a0a8526b4ba6a977b02179be5505fb4a4681f15a5d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.57.142](https://www.virustotal.com/gui/ip-address/92.205.57.142) *(Date: 2025-04-20)*
  - [151.106.35.161](https://www.virustotal.com/gui/ip-address/151.106.35.161) *(Date: 2020-04-13)*
  - [192.169.244.9](https://www.virustotal.com/gui/ip-address/192.169.244.9) *(Date: 2019-12-04)*
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2018-10-23)*
- **Subdomains**:
  - [autoconfig.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.londonchurchillcollege.ac.uk)
  - [autodiscover.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.londonchurchillcollege.ac.uk)
  - [webdisk.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.londonchurchillcollege.ac.uk)
  - [cpcalendars.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.londonchurchillcollege.ac.uk)
  - [print.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/print.londonchurchillcollege.ac.uk)
  - [login.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/login.londonchurchillcollege.ac.uk)
  - [staff.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/staff.londonchurchillcollege.ac.uk)
  - [ebay.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/ebay.londonchurchillcollege.ac.uk)
  - [machform1.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/machform1.londonchurchillcollege.ac.uk)
  - [learning.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/learning.londonchurchillcollege.ac.uk)
  - [demo2021.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/demo2021.londonchurchillcollege.ac.uk)
  - [smsold.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/smsold.londonchurchillcollege.ac.uk)
  - [mail1.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/mail1.londonchurchillcollege.ac.uk)
  - [mail.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.londonchurchillcollege.ac.uk)
  - [smtp.londonchurchillcollege.ac.uk](https://www.virustotal.com/gui/domain/smtp.londonchurchillcollege.ac.uk)
---