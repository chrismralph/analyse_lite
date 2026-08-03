# GTI Analysis Report
Generated on: 2026-07-31 12:58:00


## Executive AI Risk Report (Gemini)
# EXECUTIVE RISK REPORT: INFRASTRUCTURE & THREAT ANALYSIS

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Analysis:** July 31, 2026  
**Target Entities Evaluated:** [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk), [ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/ilex-tutorial.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the infrastructure associated with the academic domains [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk) and [ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/ilex-tutorial.ac.uk). Based on aggregated security telemetry from VirusTotal and Global Threat Intelligence (GTI), both primary domains maintain a **Clean / Undetected** verdict with 0 out of 91 security vendors flagging active malicious activity, establishing a baseline **NONE** overall risk severity.

Despite the absence of active malware distribution or Command-and-Control (C2) activity, strategic analysis reveals minor operational anomalies regarding content management governance. Specific subdirectories on [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk) host out-of-scope academic literature (e.g., mathematics and plant physiology textbooks), which is characteristic of historical open upload directory abuse or SEO-poisoning staging, even though the hosted files themselves are benign. Historical resolution logs show DNS changes spanning multiple hosting environments between 2019 and 2023, including IPs such as [77.95.113.105](https://www.virustotal.com/gui/ip-address/77.95.113.105) and [178.62.111.168](https://www.virustotal.com/gui/ip-address/178.62.111.168). Continuous monitoring and upload directory hardening are recommended to prevent potential web-shell staging or abuse of domain reputation.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Cyber Campaigns** were identified directly linking to [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk) or [ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/ilex-tutorial.ac.uk). 

### Vulnerability / Exposure Analysis
While advanced persistent threat (APT) activity is absent, the presence of anomalous PDF resources (such as non-legal textbooks hosted under custom paths) indicates that opportunistic automated crawlers or content upload scripts may have interacted with legacy CMS endpoints on [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk). Threat actors frequently target academic `.ac.uk` domains to host SEO spam or staging payloads due to the inherently high trust score associated with educational top-level domains.

---

## III. Actionable Summary

### Priority Remediation Steps
1. **Content Management System (CMS) Audit**: Inspect uploaded directory trees—specifically `/uploaded-files/` and `/Resources/` on [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk)—to remove unauthorized third-party files and restrict directory indexing and unauthenticated file upload permissions.
2. **Subdomain Hardening & Governance**: Audit and reduce exposure on non-production or legacy subdomains including [test.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/test.cilexlawschool.ac.uk) and [satest.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/satest.cilexlawschool.ac.uk). Implement Strict Transport Security (HSTS) and remove dormant testing records.
3. **Email Infrastructure Verification**: Ensure robust SPF, DKIM, and DMARC enforcement across mail-handling endpoints such as [emails.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/emails.cilexlawschool.ac.uk), [email.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/email.cilexlawschool.ac.uk), and [mail.ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/mail.ilex-tutorial.ac.uk) to prevent domain spoofing.

### YARA Rule (Proactive Threat Detection)
The following YARA rule is drafted to detect suspicious non-educational PDF uploads or document staging patterns within web root directories:

```yara
rule Detect_Suspicious_Academic_PDF_Staging {
    meta:
        description = "Detects out-of-scope or potentially staged PDF documents in web host uploads"
        author = "Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
    strings:
        $pdf_magic = { 25 50 44 46 2D } // %PDF-
        $str_solution = "Student Solution Manual" ascii wide nocase
        $str_bot_ref = "utm_source=chatgpt.com" ascii wide
        $str_path_anomaly = "uploaded-files/" ascii wide
    condition:
        $pdf_magic at 0 and ($str_path_anomaly or ($str_solution and $str_bot_ref))
}
```

### Network Monitoring Indicators
The following historical IP resolutions and domains should be maintained in passive DNS / network threat hunting logs for monitoring context:

*   **Domains / Hostnames**:
    *   [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk)
    *   [ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/ilex-tutorial.ac.uk)
    *   [test.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/test.cilexlawschool.ac.uk)
    *   [satest.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/satest.cilexlawschool.ac.uk)
*   **Historical IP Resolutions**:
    *   [77.95.113.105](https://www.virustotal.com/gui/ip-address/77.95.113.105) (Last resolved: 2023-08-07)
    *   [178.62.111.168](https://www.virustotal.com/gui/ip-address/178.62.111.168) (Last resolved: 2021-05-25)
    *   [89.34.18.66](https://www.virustotal.com/gui/ip-address/89.34.18.66) (Last resolved: 2020-09-21)
    *   [89.34.18.28](https://www.virustotal.com/gui/ip-address/89.34.18.28) (Last resolved: 2020-07-13)
    *   [217.194.219.14](https://www.virustotal.com/gui/ip-address/217.194.219.14) (Last resolved: 2019-08-21)

---

## IV. Key Threats Identified

A critical review of all associated infrastructure shows zero confirmed malicious payloads or active threat detections.

| Category / Target | Threat Type | Vendor Score | Severity | Description / Impact |
| :--- | :--- | :--- | :--- | :--- |
| **High / Critical Threats** | None | 0/91 | **NONE** | No malicious executables, exploits, or malware links were found. |
| **Medium Severity** | None | 0/91 | **NONE** | No active phishing, C2, or credential-harvesting mechanisms flagged. |
| **Low / Informational Anomalies** | CMS Open Upload Anomaly | 0/98 | **INFORMATIONAL** | Hosted documents unrelated to legal curricula found on [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk). |

### Detailed Breakdown of Anomalous Resources
1. **Unrelated Academic Textbooks**:
   * [https://cilexlawschool.ac.uk/uploaded-files/ILGoh2/7S9136/Plant-Physiology-And__Development__7th-Edition.pdf?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/70647b5716639e76845ba575cfa6887d3b67da8caa56d7ad57a84211d5ba6480) *(0/98 vendors)*
   * [https://cilexlawschool.ac.uk/Resources/kdYoTt/4S9083/HersteinAbstractAlgebraStudentSolutionManual.pdf](https://www.virustotal.com/gui/url/f0019f1fcdb0abd3ca324bcf93889144170d940dda2839d2cbd404992bbb5def) *(0/98 vendors)*
   * *Risk Evaluation*: These assets are benign PDFs, but their location under customized file paths (`/uploaded-files/ILGoh2/7S9136/` and `/Resources/kdYoTt/4S9083/`) suggests past arbitrary file upload actions or unindexed PDF aggregation.

---

## V. Undetected/Benign Observations

All sampled endpoints across both core domains returned clean assessments across 90+ threat engines.

### Evaluated Infrastructure & Subdomains
Both target domains exhibit typical educational institution network profiles:

*   **[cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk)** (Verdict: 0/91, Clean)
    *   **Core Subdomains**: [www.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/www.cilexlawschool.ac.uk), [hub.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/hub.cilexlawschool.ac.uk), [sa.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/sa.cilexlawschool.ac.uk), [shop.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/shop.cilexlawschool.ac.uk).
    *   **Enterprise / Communication Services**: [autodiscover.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cilexlawschool.ac.uk), [sip.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/sip.cilexlawschool.ac.uk), [lyncdiscover.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cilexlawschool.ac.uk), [enterpriseenrollment.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cilexlawschool.ac.uk), [enterpriseregistration.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.cilexlawschool.ac.uk), [emails.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/emails.cilexlawschool.ac.uk), [email.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/email.cilexlawschool.ac.uk).
    *   **Test Environments**: [test.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/test.cilexlawschool.ac.uk), [satest.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/satest.cilexlawschool.ac.uk).

*   **[ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/ilex-tutorial.ac.uk)** (Verdict: 0/91, Clean)
    *   **Subdomains**: [www.ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/www.ilex-tutorial.ac.uk), [mail.ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/mail.ilex-tutorial.ac.uk).

### Verified Legitimate Educational Content & Functional URLs
The following legitimate academic resources and functional landing pages were evaluated and verified as clean:
*   [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/HQ03-Criminal-Law-Sample-2019.pdf](https://www.virustotal.com/gui/url/8642da0a27ad02b3db8f107a3b9b3272b70f42551c5887091eaefe0b3540f5fb) *(0/97 malicious)*
*   [https://cilexlawschool.ac.uk/wp-content/uploads/2018/10/HQ02-Law-of-Contract-Sample-2018.pdf](https://www.virustotal.com/gui/url/b294927b8d25b4c0d126e83b5488e5ce13bd9f961573a5c4cfcc46d679f1e771) *(0/96 malicious)*
*   [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/HQ16-The-Practice-of-Company-and-Partnership-Law-Sample-2019.pdf](https://www.virustotal.com/gui/url/8f58783a3b86080eb5720d98145c649c1b50e16f1143e25f2e6173fc5718667d) *(0/96 malicious)*
*   [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/UQ05-Law-of-Tort-Sample-2019.pdf](https://www.virustotal.com/gui/url/02ba99b2639d481e0c7472f797a2165ac60cd4a56cca64b274148fb3441b06ec) *(0/96 malicious)*
*   [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/HQ02-Law-of-Contract-Sample-2019.pdf](https://www.virustotal.com/gui/url/c12e20811e280eea091b2beee4b5312d1ffd19de3cf9d79e18c47f6d27aa7662) *(0/96 malicious)*
*   [https://cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/70dd2bdae4a6acab473979124e1505f4c65e09155eb7a74c5eb8c8dbe2803688) *(0/94 malicious)*
*   [https://www.cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/19209253b1292130a6ef3506aef275fcb17fed51575fe9856d9e1a4e35b9736a) *(0/98 malicious)*
*   [https://hub.cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/17a198a4440262d2a79c2fe30539e80397929f7bd49e968fead12424e3984074) *(0/98 malicious)*
*   [http://sa.cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/4c529c4ed8cc440f4d2d79ba85a6d79ea68002a146744fbd88b0b8965ff7a447) *(0/98 malicious)*
*   [https://cilexlawschool.ac.uk/study-with-cls/cpq-at-cilex-law-school-overview/cpq-framework/](https://www.virustotal.com/gui/url/073c60c4688ef2a4c21b8d171371df2d1f02bc27e6099f6cc0bad7ddf69fc6d7) *(0/95 malicious)*
*   [https://cilexlawschool.ac.uk/study-with-cls/how-to-apply/](https://www.virustotal.com/gui/url/e081962129e4e063944113f734f09f6260ffeddaf11949fdca3e7c90cc53b29e) *(0/95 malicious)*
*   [https://cilexlawschool.ac.uk/contact-us-as-a-student-about-apprenticeships/](https://www.virustotal.com/gui/url/9c99be2c30a81f5f89cdeb36fa50c76d5e6e9c67f93a69b84e33c1fefb3a794b) *(0/94 malicious)*
*   [https://cilexlawschool.ac.uk/employer-apprenticeship-guide-download/?__hstc=206131020.b4f8d4da0ae2dba58041a730e83572c6.1744017985989.1765466725837.1765535477427.223&__hssc=206131020.2.1765535477427&__hsfp=573894146&_gl=1*1949mri*_gcl_au*MTc2OTE5NjEyNi4xNzYwMzUzMDE2*_ga*MTI1Mzg1ODc5NC4xNzQ0MDE3OTkw*_ga_2XB2ELFVFH*czE3NjU1MzU0NzYkbzI3NSRnMSR0MTc2NTUzNTQ3OCRqNTgkbDAkaDA.*_ga_N0XMQLEMST*czE3NjU1MzU0NzYkbzI3NSRnMSR0MTc2NTUzNTQ3OCRqNTgkbDAkaDgzNDU4Nzk5OQ..](https://www.virustotal.com/gui/url/250bc80e3f4de725601d16d81bcbf968cd91659754c5ff5d0e0a3da0b44ea7c4) *(0/92 malicious)*

### Analyst Conclusion
The core domains represent clean institutional web infrastructure. Standard maintenance, routine CMS directory cleanup, and domain health monitoring will effectively mitigate future risk.

---

## Target (DOMAIN): [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cilexlawschool.ac.uk/employer-apprenticeship-guide-download/?__hstc=206131020.b4f8d4da0ae2dba58041a730e83572c6.1744017985989.1765466725837.1765535477427.223&__hssc=206131020.2.1765535477427&__hsfp=573894146&_gl=1*1949mri*_gcl_au*MTc2OTE5NjEyNi4xNzYwMzUzMDE2*_ga*MTI1Mzg1ODc5NC4xNzQ0MDE3OTkw*_ga_2XB2ELFVFH*czE3NjU1MzU0NzYkbzI3NSRnMSR0MTc2NTUzNTQ3OCRqNTgkbDAkaDA.*_ga_N0XMQLEMST*czE3NjU1MzU0NzYkbzI3NSRnMSR0MTc2NTUzNTQ3OCRqNTgkbDAkaDgzNDU4Nzk5OQ..](https://www.virustotal.com/gui/url/250bc80e3f4de725601d16d81bcbf968cd91659754c5ff5d0e0a3da0b44ea7c4) *(Verdict: 0/92 malicious)*
  - [https://cilexlawschool.ac.uk/study-with-cls/cpq-at-cilex-law-school-overview/cpq-framework/](https://www.virustotal.com/gui/url/073c60c4688ef2a4c21b8d171371df2d1f02bc27e6099f6cc0bad7ddf69fc6d7) *(Verdict: 0/95 malicious)*
  - [https://cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/70dd2bdae4a6acab473979124e1505f4c65e09155eb7a74c5eb8c8dbe2803688) *(Verdict: 0/94 malicious)*
  - [https://cilexlawschool.ac.uk/contact-us-as-a-student-about-apprenticeships/](https://www.virustotal.com/gui/url/9c99be2c30a81f5f89cdeb36fa50c76d5e6e9c67f93a69b84e33c1fefb3a794b) *(Verdict: 0/94 malicious)*
  - [http://sa.cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/4c529c4ed8cc440f4d2d79ba85a6d79ea68002a146744fbd88b0b8965ff7a447) *(Verdict: 0/98 malicious)*
  - [https://hub.cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/17a198a4440262d2a79c2fe30539e80397929f7bd49e968fead12424e3984074) *(Verdict: 0/98 malicious)*
  - [https://cilexlawschool.ac.uk/uploaded-files/ILGoh2/7S9136/Plant-Physiology-And__Development__7th-Edition.pdf?utm_source=chatgpt.com](https://www.virustotal.com/gui/url/70647b5716639e76845ba575cfa6887d3b67da8caa56d7ad57a84211d5ba6480) *(Verdict: 0/98 malicious)*
  - [https://www.cilexlawschool.ac.uk/](https://www.virustotal.com/gui/url/19209253b1292130a6ef3506aef275fcb17fed51575fe9856d9e1a4e35b9736a) *(Verdict: 0/98 malicious)*
  - [https://cilexlawschool.ac.uk/Resources/kdYoTt/4S9083/HersteinAbstractAlgebraStudentSolutionManual.pdf](https://www.virustotal.com/gui/url/f0019f1fcdb0abd3ca324bcf93889144170d940dda2839d2cbd404992bbb5def) *(Verdict: 0/98 malicious)*
  - [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/HQ03-Criminal-Law-Sample-2019.pdf](https://www.virustotal.com/gui/url/8642da0a27ad02b3db8f107a3b9b3272b70f42551c5887091eaefe0b3540f5fb) *(Verdict: 0/97 malicious)*
  - [https://cilexlawschool.ac.uk/wp-content/uploads/2018/10/HQ02-Law-of-Contract-Sample-2018.pdf](https://www.virustotal.com/gui/url/b294927b8d25b4c0d126e83b5488e5ce13bd9f961573a5c4cfcc46d679f1e771) *(Verdict: 0/96 malicious)*
  - [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/HQ16-The-Practice-of-Company-and-Partnership-Law-Sample-2019.pdf](https://www.virustotal.com/gui/url/8f58783a3b86080eb5720d98145c649c1b50e16f1143e25f2e6173fc5718667d) *(Verdict: 0/96 malicious)*
  - [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/UQ05-Law-of-Tort-Sample-2019.pdf](https://www.virustotal.com/gui/url/02ba99b2639d481e0c7472f797a2165ac60cd4a56cca64b274148fb3441b06ec) *(Verdict: 0/96 malicious)*
  - [https://cilexlawschool.ac.uk/wp-content/uploads/2019/09/HQ02-Law-of-Contract-Sample-2019.pdf](https://www.virustotal.com/gui/url/c12e20811e280eea091b2beee4b5312d1ffd19de3cf9d79e18c47f6d27aa7662) *(Verdict: 0/96 malicious)*
  - [https://cilexlawschool.ac.uk/study-with-cls/how-to-apply/](https://www.virustotal.com/gui/url/e081962129e4e063944113f734f09f6260ffeddaf11949fdca3e7c90cc53b29e) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [77.95.113.105](https://www.virustotal.com/gui/ip-address/77.95.113.105) *(Date: 2023-08-07)*
  - [178.62.111.168](https://www.virustotal.com/gui/ip-address/178.62.111.168) *(Date: 2021-05-25)*
  - [89.34.18.66](https://www.virustotal.com/gui/ip-address/89.34.18.66) *(Date: 2020-09-21)*
  - [89.34.18.28](https://www.virustotal.com/gui/ip-address/89.34.18.28) *(Date: 2020-07-13)*
  - [217.194.219.14](https://www.virustotal.com/gui/ip-address/217.194.219.14) *(Date: 2019-08-21)*
- **Subdomains**:
  - [cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/cilexlawschool.ac.uk)
  - [satest.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/satest.cilexlawschool.ac.uk)
  - [enterpriseregistration.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.cilexlawschool.ac.uk)
  - [enterpriseenrollment.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cilexlawschool.ac.uk)
  - [lyncdiscover.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.cilexlawschool.ac.uk)
  - [test.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/test.cilexlawschool.ac.uk)
  - [sip.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/sip.cilexlawschool.ac.uk)
  - [autodiscover.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cilexlawschool.ac.uk)
  - [shop.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/shop.cilexlawschool.ac.uk)
  - [emails.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/emails.cilexlawschool.ac.uk)
  - [hub.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/hub.cilexlawschool.ac.uk)
  - [email.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/email.cilexlawschool.ac.uk)
  - [sa.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/sa.cilexlawschool.ac.uk)
  - [www.cilexlawschool.ac.uk](https://www.virustotal.com/gui/domain/www.cilexlawschool.ac.uk)
---
## Target (DOMAIN): [ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/ilex-tutorial.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/mail.ilex-tutorial.ac.uk)
  - [www.ilex-tutorial.ac.uk](https://www.virustotal.com/gui/domain/www.ilex-tutorial.ac.uk)
---