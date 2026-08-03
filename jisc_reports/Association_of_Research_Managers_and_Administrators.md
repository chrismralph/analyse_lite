# GTI Analysis Report
Generated on: 2026-07-31 12:47:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk)

**Date of Analysis:** 2026-07-31  
**Target Domain:** [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk)  
**Overall Threat Level:** NONE / LOW RISK (Undetected)

---

## I. Executive Summary

An aggregated threat intelligence assessment of the domain [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk) was conducted using global threat intelligence (GTI) vendor telemetry. Out of **91 security vendors**, 0 have flagged the domain as malicious, suspicious, or compromised, yielding an assessment verdict of **UNDETECTED** and an overall risk severity rating of **NONE**.

The domain belongs to the Association of Research Managers and Administrators (UK). Historical IP resolution data shows stable infrastructure transitions across four distinct IPv4 addresses over the past decade, currently resting on [185.151.30.156](https://www.virustotal.com/gui/ip-address/185.151.30.156) and [185.151.28.156](https://www.virustotal.com/gui/ip-address/185.151.28.156). Associated subdomains reflect standard corporate, web portal, staging, and mail server operations. Associated URLs—including web portal pages and downloadable PDF assets—show no malicious activity, phishing campaigns, or active payload delivery. 

While no immediate active threats were identified, intelligence analysts highlight potential structural exposure points across administrative subdomains (e.g., [root.arma.ac.uk](https://www.virustotal.com/gui/domain/root.arma.ac.uk) and [staging.arma.ac.uk](https://www.virustotal.com/gui/domain/staging.arma.ac.uk)) that require continuous monitoring and access control enforcement.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
* **Identified Threat Actors:** None.
* **Analysis:** Current threat intelligence feeds do not associate [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk) with any known Advanced Persistent Threat (APT) groups, financially motivated cybercrime actors, or initial access brokers (IABs).

### Campaign Analysis
* **Active Campaigns:** None identified.
* **Historical/Contextual Assessment:** Academic and research associations in the UK `.ac.uk` TLD space are periodically targeted by spear-phishing campaigns aimed at credential theft or research exploitation. However, no malicious indicators or phishing telemetry link [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk) to active threat campaigns at this time.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Attack Surface Management (ASM):**
   * Review access controls and firewall policies for sensitive infrastructure subdomains such as [root.arma.ac.uk](https://www.virustotal.com/gui/domain/root.arma.ac.uk), [rack.arma.ac.uk](https://www.virustotal.com/gui/domain/rack.arma.ac.uk), and [server1.arma.ac.uk](https://www.virustotal.com/gui/domain/server1.arma.ac.uk).
   * Ensure that development/testing endpoints, specifically [staging.arma.ac.uk](https://www.virustotal.com/gui/domain/staging.arma.ac.uk), are isolated behind strict authentication or VPN restrictions to prevent exposure of staging databases or unpatched code.

2. **Email Security Infrastructure Hardening:**
   * Enforce SPF, DKIM, and DMARC policies across all identified mail-related subdomains, including [mx20.arma.ac.uk](https://www.virustotal.com/gui/domain/mx20.arma.ac.uk), [mta.arma.ac.uk](https://www.virustotal.com/gui/domain/mta.arma.ac.uk), [mail02.arma.ac.uk](https://www.virustotal.com/gui/domain/mail02.arma.ac.uk), [smtpseguro.arma.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.arma.ac.uk), [mailsrv.arma.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.arma.ac.uk), [mails.arma.ac.uk](https://www.virustotal.com/gui/domain/mails.arma.ac.uk), [smtp3.arma.ac.uk](https://www.virustotal.com/gui/domain/smtp3.arma.ac.uk), and [mx02.arma.ac.uk](https://www.virustotal.com/gui/domain/mx02.arma.ac.uk).

3. **Content Management System (CMS) Security:**
   * Implement strict web application firewall (WAF) filtering on WordPress upload routes (e.g., `/wp-content/uploads/`) to prevent weaponized PDF drops or web shell deployment.

### Draft YARA Rule

Although no malicious files were detected in the telemetry dataset, the following threat hunting YARA rule is provided to monitor web content uploads (such as PDF files hosted under WordPress directories) for malicious embedded execution scripts:

```yara
rule Web_PDF_Malicious_Script_Hunter {
    meta:
        description = "Proactive policy rule to detect suspicious PDF objects with auto-executing scripts or launch actions"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $pdf_magic = "%PDF-"
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $openaction = "/OpenAction" ascii
        $launch = "/Launch" ascii

    condition:
        $pdf_magic at 0 and ($js1 or $js2) and ($openaction or $launch)
}
```

### Network Monitoring & Watchlist Candidates

*Note: The following IP addresses and domains are associated with legitimate domain operations and should be added to operational watchlists for baseline anomaly monitoring rather than active blocklists:*

* **Monitored Domain Assets:**
  * [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk)
  * [staging.arma.ac.uk](https://www.virustotal.com/gui/domain/staging.arma.ac.uk)
  * [root.arma.ac.uk](https://www.virustotal.com/gui/domain/root.arma.ac.uk)
* **Historical Host IPs:**
  * [185.151.30.156](https://www.virustotal.com/gui/ip-address/185.151.30.156) (Active)
  * [185.151.28.156](https://www.virustotal.com/gui/ip-address/185.151.28.156) (Active)
  * [213.138.114.190](https://www.virustotal.com/gui/ip-address/213.138.114.190) (Historical: 2016)
  * [87.117.240.34](https://www.virustotal.com/gui/ip-address/87.117.240.34) (Historical: 2014)

---

## IV. Key Threats Identified

No malicious files, malware samples, or compromised URLs were found within the dataset.

* **Critical Severity Threats:** None identified.
* **High Severity Threats:** None identified.
* **Medium Severity Threats:** None identified.
* **Low / Informational Risk Exposure:**
  * **Exposed Administrative Naming Conventions:** Subdomains such as [root.arma.ac.uk](https://www.virustotal.com/gui/domain/root.arma.ac.uk), [server1.arma.ac.uk](https://www.virustotal.com/gui/domain/server1.arma.ac.uk), and [rack.arma.ac.uk](https://www.virustotal.com/gui/domain/rack.arma.ac.uk) represent informational exposure. Attackers frequently scan for conventional admin subdomains during the reconnaissance phase.

---

## V. Undetected/Benign Observations

Analysis of all associated infrastructure components, web endpoints, and hosted documents confirmed that all analyzed items returned clean security vendor evaluation scores.

### Analyzed Web Endpoints & Documents
1. **Domain Root & Entry Points:**
   * [http://www.arma.ac.uk/](https://www.virustotal.com/gui/url/2497d524998257df41ad8fad6e5f0c436b288c079ef588cc1e17c58108f21694) (0/92 malicious)
   * [https://arma.ac.uk/](https://www.virustotal.com/gui/url/57fbf64b5de7e69e48740c7c9d7941b7795155584c6eb06ba285277b1740b948) (0/92 malicious)
   * [http://arma.ac.uk/](https://www.virustotal.com/gui/url/79ca65e98039dc9c351fec8515b187c9e033644581f438f8fed8819560c0e76f) (0/92 malicious)

2. **Hosted Publications and Documents (WordPress Media Uploads):**
   * [https://arma.ac.uk/wp-content/uploads/2017/08/Framework-of-policies-and-procedures.pdf](https://www.virustotal.com/gui/url/bc1be4162957388716dbc0cb5d546f6f6e4fd5f1f7c0dd86a4902a52e7da7345) (0/97 malicious)
   * [https://arma.ac.uk/wp-content/uploads/2021/08/Snowball-Metrics-Recipe-Book.pdf](https://www.virustotal.com/gui/url/c8c22e0fdbbd2f3365304782bcc6d3522fca9d151630e9084bd10a44777f6ff6) (0/92 malicious)
   * [https://arma.ac.uk/wp-content/uploads/2021/03/ARMA-Research-Culture-Survey-2020.pdf](https://www.virustotal.com/gui/url/8bfcf4bfaad5feb3a799ed2b074a0123fd2c986d00b3f952f14606320b6a4fd2) (0/90 malicious)
   * *Assessment:* These PDF files represent standard organizational policy and research publications; no malicious obfuscation or embedded script payloads were detected.

3. **Application & Service Portal URLs:**
   * [https://arma.ac.uk/dashboard/my-account/](https://www.virustotal.com/gui/url/f20b71d1106fd26a291d82c9a6830932704f9874e3c6bc1fa05b3fec2f2fdc9e) (0/95 malicious)
   * [https://arma.ac.uk/product/arma-individual-membership-subscription/](https://www.virustotal.com/gui/url/053d3a9f76d7c9844b05a9d401e98124fcba16954c8e00d698ba0e1e94507d0a) (0/90 malicious)
   * [https://arma.ac.uk/product/arma-annual-general-meeting-2025-edinburgh/](https://www.virustotal.com/gui/url/6674adfdfc22e6bc8d054ddcffddc2b774685bcf216d50b099fea5807ae5662e) (0/98 malicious)
   * [https://arma.ac.uk/product/research-evaluation-sig-drop-in-session1/](https://www.virustotal.com/gui/url/b1733bab9614388cd87df5540a5865729ebf3196f6cb7e3638610bedd126a3cc) (0/92 malicious)
   * [https://arma.ac.uk/announcing-the-highly-commended-and-winners-of-arma-awards-2025/](https://www.virustotal.com/gui/url/11bf714e606cb803736d68c5002b84fe18d30e4b0ae3bc12948e97a13a8ef0a8) (0/91 malicious)
   * [https://arma.ac.uk/professional-development-framework-request-for-quote/](https://www.virustotal.com/gui/url/d6d859b22fcf9a989d62a15c4ff28590334267b12cb18028879e4222818fa3b6) (0/97 malicious)
   * [https://arma.ac.uk/registration-for-arma-2025-is-now-open/](https://www.virustotal.com/gui/url/87b285cfa676f0a5d22a14415367c0b7d8ed2ce5443ee9043db22de986a25eb5) (0/97 malicious)
   * [https://arma.ac.uk/the-crsf-terrible-name-but-vital-in-underpinning-charity-research-in-universities/](https://www.virustotal.com/gui/url/243c7624289b0342d85598b3f803e191c4e93d4cc7504899bb4e5810d93769de) (0/96 malicious)
   * [https://arma.ac.uk/arma-qualifications-are-now-open-for-registration/](https://www.virustotal.com/gui/url/197b66475fdba1aa7366ad6f043e1ff662200c44d1798ceed7a6600ec2bf6092) (0/91 malicious)

### Subdomain Infrastructure Breakdown
The following subdomains are associated with legitimate organizational services:
* **Development & Staging:** [staging.arma.ac.uk](https://www.virustotal.com/gui/domain/staging.arma.ac.uk)
* **SSL/TLS Services:** [ssl.arma.ac.uk](https://www.virustotal.com/gui/domain/ssl.arma.ac.uk)
* **Mail Transfer Agents (MTAs) and Mail Servers:** [mx20.arma.ac.uk](https://www.virustotal.com/gui/domain/mx20.arma.ac.uk), [mta.arma.ac.uk](https://www.virustotal.com/gui/domain/mta.arma.ac.uk), [mail02.arma.ac.uk](https://www.virustotal.com/gui/domain/mail02.arma.ac.uk), [smtpseguro.arma.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.arma.ac.uk), [mailsrv.arma.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.arma.ac.uk), [mails.arma.ac.uk](https://www.virustotal.com/gui/domain/mails.arma.ac.uk), [smtp3.arma.ac.uk](https://www.virustotal.com/gui/domain/smtp3.arma.ac.uk), [mx02.arma.ac.uk](https://www.virustotal.com/gui/domain/mx02.arma.ac.uk)
* **Internal / Support Nodes:** [server1.arma.ac.uk](https://www.virustotal.com/gui/domain/server1.arma.ac.uk), [home.arma.ac.uk](https://www.virustotal.com/gui/domain/home.arma.ac.uk), [support.arma.ac.uk](https://www.virustotal.com/gui/domain/support.arma.ac.uk), [root.arma.ac.uk](https://www.virustotal.com/gui/domain/root.arma.ac.uk), [rack.arma.ac.uk](https://www.virustotal.com/gui/domain/rack.arma.ac.uk)

---

## Target (DOMAIN): [arma.ac.uk](https://www.virustotal.com/gui/domain/arma.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.arma.ac.uk/](https://www.virustotal.com/gui/url/2497d524998257df41ad8fad6e5f0c436b288c079ef588cc1e17c58108f21694) *(Verdict: 0/92 malicious)*
  - [https://arma.ac.uk/](https://www.virustotal.com/gui/url/57fbf64b5de7e69e48740c7c9d7941b7795155584c6eb06ba285277b1740b948) *(Verdict: 0/92 malicious)*
  - [http://arma.ac.uk/](https://www.virustotal.com/gui/url/79ca65e98039dc9c351fec8515b187c9e033644581f438f8fed8819560c0e76f) *(Verdict: 0/92 malicious)*
  - [https://arma.ac.uk/announcing-the-highly-commended-and-winners-of-arma-awards-2025/](https://www.virustotal.com/gui/url/11bf714e606cb803736d68c5002b84fe18d30e4b0ae3bc12948e97a13a8ef0a8) *(Verdict: 0/91 malicious)*
  - [https://arma.ac.uk/product/arma-annual-general-meeting-2025-edinburgh/](https://www.virustotal.com/gui/url/6674adfdfc22e6bc8d054ddcffddc2b774685bcf216d50b099fea5807ae5662e) *(Verdict: 0/98 malicious)*
  - [https://arma.ac.uk/wp-content/uploads/2017/08/Framework-of-policies-and-procedures.pdf](https://www.virustotal.com/gui/url/bc1be4162957388716dbc0cb5d546f6f6e4fd5f1f7c0dd86a4902a52e7da7345) *(Verdict: 0/97 malicious)*
  - [https://arma.ac.uk/professional-development-framework-request-for-quote/](https://www.virustotal.com/gui/url/d6d859b22fcf9a989d62a15c4ff28590334267b12cb18028879e4222818fa3b6) *(Verdict: 0/97 malicious)*
  - [https://arma.ac.uk/registration-for-arma-2025-is-now-open/](https://www.virustotal.com/gui/url/87b285cfa676f0a5d22a14415367c0b7d8ed2ce5443ee9043db22de986a25eb5) *(Verdict: 0/97 malicious)*
  - [https://arma.ac.uk/the-crsf-terrible-name-but-vital-in-underpinning-charity-research-in-universities/](https://www.virustotal.com/gui/url/243c7624289b0342d85598b3f803e191c4e93d4cc7504899bb4e5810d93769de) *(Verdict: 0/96 malicious)*
  - [https://arma.ac.uk/dashboard/my-account/](https://www.virustotal.com/gui/url/f20b71d1106fd26a291d82c9a6830932704f9874e3c6bc1fa05b3fec2f2fdc9e) *(Verdict: 0/95 malicious)*
  - [https://arma.ac.uk/wp-content/uploads/2021/08/Snowball-Metrics-Recipe-Book.pdf](https://www.virustotal.com/gui/url/c8c22e0fdbbd2f3365304782bcc6d3522fca9d151630e9084bd10a44777f6ff6) *(Verdict: 0/92 malicious)*
  - [https://arma.ac.uk/product/research-evaluation-sig-drop-in-session1/](https://www.virustotal.com/gui/url/b1733bab9614388cd87df5540a5865729ebf3196f6cb7e3638610bedd126a3cc) *(Verdict: 0/92 malicious)*
  - [https://arma.ac.uk/arma-qualifications-are-now-open-for-registration/](https://www.virustotal.com/gui/url/197b66475fdba1aa7366ad6f043e1ff662200c44d1798ceed7a6600ec2bf6092) *(Verdict: 0/91 malicious)*
  - [https://arma.ac.uk/product/arma-individual-membership-subscription/](https://www.virustotal.com/gui/url/053d3a9f76d7c9844b05a9d401e98124fcba16954c8e00d698ba0e1e94507d0a) *(Verdict: 0/90 malicious)*
  - [https://arma.ac.uk/wp-content/uploads/2021/03/ARMA-Research-Culture-Survey-2020.pdf](https://www.virustotal.com/gui/url/8bfcf4bfaad5feb3a799ed2b074a0123fd2c986d00b3f952f14606320b6a4fd2) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.151.30.156](https://www.virustotal.com/gui/ip-address/185.151.30.156) *(Date: 2020-01-17)*
  - [185.151.28.156](https://www.virustotal.com/gui/ip-address/185.151.28.156) *(Date: 2019-11-28)*
  - [213.138.114.190](https://www.virustotal.com/gui/ip-address/213.138.114.190) *(Date: 2016-01-11)*
  - [87.117.240.34](https://www.virustotal.com/gui/ip-address/87.117.240.34) *(Date: 2014-09-23)*
- **Subdomains**:
  - [staging.arma.ac.uk](https://www.virustotal.com/gui/domain/staging.arma.ac.uk)
  - [ssl.arma.ac.uk](https://www.virustotal.com/gui/domain/ssl.arma.ac.uk)
  - [mx20.arma.ac.uk](https://www.virustotal.com/gui/domain/mx20.arma.ac.uk)
  - [mta.arma.ac.uk](https://www.virustotal.com/gui/domain/mta.arma.ac.uk)
  - [mail02.arma.ac.uk](https://www.virustotal.com/gui/domain/mail02.arma.ac.uk)
  - [smtpseguro.arma.ac.uk](https://www.virustotal.com/gui/domain/smtpseguro.arma.ac.uk)
  - [mailsrv.arma.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.arma.ac.uk)
  - [mails.arma.ac.uk](https://www.virustotal.com/gui/domain/mails.arma.ac.uk)
  - [server1.arma.ac.uk](https://www.virustotal.com/gui/domain/server1.arma.ac.uk)
  - [smtp3.arma.ac.uk](https://www.virustotal.com/gui/domain/smtp3.arma.ac.uk)
  - [home.arma.ac.uk](https://www.virustotal.com/gui/domain/home.arma.ac.uk)
  - [mx02.arma.ac.uk](https://www.virustotal.com/gui/domain/mx02.arma.ac.uk)
  - [support.arma.ac.uk](https://www.virustotal.com/gui/domain/support.arma.ac.uk)
  - [root.arma.ac.uk](https://www.virustotal.com/gui/domain/root.arma.ac.uk)
  - [rack.arma.ac.uk](https://www.virustotal.com/gui/domain/rack.arma.ac.uk)
---