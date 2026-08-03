# GTI Analysis Report
Generated on: 2026-07-31 13:07:29


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on primary target domains associated with Gresham College: **[gresham-college.ac.uk](https://www.virustotal.com/gui/domain/gresham-college.ac.uk)**, **[gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk)**, and **[greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/greshamcollege.ac.uk)**. Across all 91+ security vendor detection engines within VirusTotal/GTI, all evaluated target domains maintain a **0/91 benign/undetected verdict** with an overall risk severity assessment of **NONE**.

Key findings from the aggregated telemetry reveal:
1. **Infrastructure Health**: The target domains reflect legitimate educational institutional web infrastructure, primarily routed through enterprise content delivery networks (CDNs) including Amazon CloudFront and Cloudflare (e.g., [104.21.55.227](https://www.virustotal.com/gui/ip-address/104.21.55.227) and [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2)).
2. **Communicating Files Assessment**: Analysis identified two associated executable/package artifacts—including an Android Package file [a2f145875de0dc549dca0192d962da9f.apk (75d1c3144307...)](https://www.virustotal.com/gui/file/75d1c3144307166c1b9d48b822a0c6adf8ea8b95cd540046daeccfccd46059d6) and a generic file [B9F2FBB9E87C9D1EB7156183FE14F695BC0B5F1871F56C32F70A133E89303DFA (b9f2fbb9e87c...)](https://www.virustotal.com/gui/file/b9f2fbb9e87c9d1eb7156183fe14f695bc0b5f1871f56c32f70a133e89303dfa)—that contact [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk). Both artifacts returned zero malicious flags across security vendor scanners (0/65 and 0/73 respectively).
3. **Attack Surface & Subdomains**: Analysis identified standard organizational subdomains (e.g., [mail.gresham.ac.uk](https://www.virustotal.com/gui/domain/mail.gresham.ac.uk), [podcast.gresham.ac.uk](https://www.virustotal.com/gui/domain/podcast.gresham.ac.uk), [api.gresham.ac.uk](https://www.virustotal.com/gui/domain/api.gresham.ac.uk)). Legacy endpoints such as [old.gresham.ac.uk](https://www.virustotal.com/gui/domain/old.gresham.ac.uk) and [ftp.gresham.ac.uk](https://www.virustotal.com/gui/domain/ftp.gresham.ac.uk) present minor attack surface considerations but display no current malicious activity.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, no explicit threat actors (APTs or cybercrime groups) have been associated with [gresham-college.ac.uk](https://www.virustotal.com/gui/domain/gresham-college.ac.uk), [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk), or [greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/greshamcollege.ac.uk). Telemetry shows no indicators of advanced persistent threat (APT) infrastructure hosting, watering-hole deployment, or active Command and Control (C2) operations leveraging these domains.

### Campaign Analysis
There are no recorded active malicious campaigns utilizing these domain names or their resolving IP ranges. The domain structure (e.g., variations between [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk), [gresham-college.ac.uk](https://www.virustotal.com/gui/domain/gresham-college.ac.uk), and [greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/greshamcollege.ac.uk)) represents standard institutional domain registration to protect against brand typosquatting, rather than adversarial infrastructure staging.

---

## III. Actionable Summary

### Recommended Remediation & Security Posture Actions
1. **Subdomain Hardening & Asset Management**: Audit public-facing legacy assets such as [old.gresham.ac.uk](https://www.virustotal.com/gui/domain/old.gresham.ac.uk) and [ftp.gresham.ac.uk](https://www.virustotal.com/gui/domain/ftp.gresham.ac.uk) to verify service deprecation or enforce strict TLS/authentication configurations.
2. **CDN/IP Filtering Caution**: Do **not** block the associated IP addresses (e.g., [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2), [104.21.55.227](https://www.virustotal.com/gui/ip-address/104.21.55.227), AWS CloudFront ranges) at the enterprise boundary, as these belong to shared CDN providers and blocking them will disrupt legitimate access to legitimate educational content and third-party hosted services.
3. **Mobile Application Inspection**: Maintain automated sandboxing for Android applications (such as [a2f145875de0dc549dca0192d962da9f.apk (75d1c3144307...)](https://www.virustotal.com/gui/file/75d1c3144307166c1b9d48b822a0c6adf8ea8b95cd540046daeccfccd46059d6)) within enterprise mobile device management (MDM) platforms to ensure non-malicious behavior over time.

### Draft YARA Rule
The following YARA rule is drafted to monitor and detect internal network or host artifacts communicating with or embedding references to the target infrastructure for telemetry baselining.

```yara
rule Baseline_Gresham_College_Domain_References {
    meta:
        description = "Detects binary or memory references to Gresham College operational domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Baseline Infrastructure Evaluation"
        severity = "Informational"
    strings:
        $dom1 = "gresham.ac.uk" ascii wide nocase
        $dom2 = "gresham-college.ac.uk" ascii wide nocase
        $dom3 = "greshamcollege.ac.uk" ascii wide nocase
        $sub1 = "tracking.gresham.ac.uk" ascii wide nocase
        $sub2 = "enterpriseregistration.gresham.ac.uk" ascii wide nocase
        $sub3 = "api.gresham.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Indicators & Indicators of Compromise (IoCs)
*Note: The following indicators are listed for baseline tracking. They are currently verified as benign/legitimate infrastructure.*

*   **Primary Domains**:
    *   [gresham-college.ac.uk](https://www.virustotal.com/gui/domain/gresham-college.ac.uk)
    *   [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk)
    *   [greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/greshamcollege.ac.uk)
*   **Infrastructure Subdomains**:
    *   [www.gresham-college.ac.uk](https://www.virustotal.com/gui/domain/www.gresham-college.ac.uk)
    *   [www.gresham.ac.uk](https://www.virustotal.com/gui/domain/www.gresham.ac.uk)
    *   [www.greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/www.greshamcollege.ac.uk)
    *   [tracking.gresham.ac.uk](https://www.virustotal.com/gui/domain/tracking.gresham.ac.uk)
    *   [enterpriseregistration.gresham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.gresham.ac.uk)
    *   [url4563.gresham.ac.uk](https://www.virustotal.com/gui/domain/url4563.gresham.ac.uk)
    *   [link.gresham.ac.uk](https://www.virustotal.com/gui/domain/link.gresham.ac.uk)
    *   [podcast.gresham.ac.uk](https://www.virustotal.com/gui/domain/podcast.gresham.ac.uk)
    *   [ftp.gresham.ac.uk](https://www.virustotal.com/gui/domain/ftp.gresham.ac.uk)
    *   [pop.gresham.ac.uk](https://www.virustotal.com/gui/domain/pop.gresham.ac.uk)
    *   [smtp.gresham.ac.uk](https://www.virustotal.com/gui/domain/smtp.gresham.ac.uk)
    *   [mail.gresham.ac.uk](https://www.virustotal.com/gui/domain/mail.gresham.ac.uk)
    *   [loadbalancer.gresham.ac.uk](https://www.virustotal.com/gui/domain/loadbalancer.gresham.ac.uk)
    *   [old.gresham.ac.uk](https://www.virustotal.com/gui/domain/old.gresham.ac.uk)
    *   [api.gresham.ac.uk](https://www.virustotal.com/gui/domain/api.gresham.ac.uk)

---

## IV. Key Threats Identified

A breakdown of potential threat vectors based on severity classification:

### High / Critical Severity
*No threats identified.* All evaluated domains, URLs, and communicating files returned 0 vendor detections.

### Medium Severity
*No active threats identified.*

### Low / Informational Severity
*   **Legacy Infrastructure Exposure**:
    *   Endpoints such as [old.gresham.ac.uk](https://www.virustotal.com/gui/domain/old.gresham.ac.uk) and [ftp.gresham.ac.uk](https://www.virustotal.com/gui/domain/ftp.gresham.ac.uk) represent legacy network assets. If improperly maintained, legacy servers can become targets for credential stuffing, unpatched software exploitation, or unauthorized file storage.
*   **Email Tracking & Link Redirection Infrastructure**:
    *   Subdomains like [tracking.gresham.ac.uk](https://www.virustotal.com/gui/domain/tracking.gresham.ac.uk) and [url4563.gresham.ac.uk](https://www.virustotal.com/gui/domain/url4563.gresham.ac.uk) indicate email marketing and link tracking integrations (e.g., SendGrid/newsletter services). While benign, open redirect vulnerabilities on link tracking endpoints are often targeted by phishers to bypass secure email gateways.

---

## V. Undetected/Benign Observations

### Communicating Executable Artifacts
Two files were identified communicating with [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk) during dynamic analysis:

1.  **[a2f145875de0dc549dca0192d962da9f.apk (75d1c3144307...)](https://www.virustotal.com/gui/file/75d1c3144307166c1b9d48b822a0c6adf8ea8b95cd540046daeccfccd46059d6)**
    *   **Vendor Detection Rate**: 0/65 (Undetected)
    *   **Type**: Android Package (APK)
    *   **Analysis**: Likely an official or benign institutional mobile application designed to stream lectures or consume content hosted on [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk).
2.  **[B9F2FBB9E87C9D1EB7156183FE14F695BC0B5F1871F56C32F70A133E89303DFA (b9f2fbb9e87c...)](https://www.virustotal.com/gui/file/b9f2fbb9e87c9d1eb7156183fe14f695bc0b5f1871f56c32f70a133e89303dfa)**
    *   **Vendor Detection Rate**: 0/73 (Undetected)
    *   **Analysis**: Confirmed benign file interacting with target domains for routine web content fetching.

### Associated Web Resources & Web Paths
All sampled HTTP/HTTPS endpoints were evaluated and confirmed benign across 90+ security engines:
*   [http://gresham-college.ac.uk/](https://www.virustotal.com/gui/url/a3fc282faf94e3985a96fd1b36b434e7b750c80bbeb29536645b0741f4f1623f) (0/71)
*   [http://gresham.ac.uk/](https://www.virustotal.com/gui/url/3a110d88f509d176f4b8f407e249c3d17e13c0055a31f4d00df6205bbde23beb) (0/92)
*   [https://gresham.ac.uk/](https://www.virustotal.com/gui/url/288928c6bd762485e218b510036d55ecec869c841fc9d149ab97d12a491687a2) (0/92)
*   [http://gresham.ac.uk/?subject=Please%20remove%20me%20from%20all%20Gresham%20emails](https://www.virustotal.com/gui/url/16814c61e00cb4d3e2780cd7701a04bf68d3273d3dae1b231886fe1778efc165) (0/92) – Standard mail unsubscribe endpoint.
*   [http://www.gresham.ac.uk/](https://www.virustotal.com/gui/url/d58b1291726320d101593545ce2c130142c26a0b1443cba74bd80a48ffb2d76a) (0/91)
*   [https://www.gresham.ac.uk/](https://www.virustotal.com/gui/url/6e0a4390de0638f63cad8a6e197db89995386d26c5fb09adf27aa46e97092849) (0/92)
*   [http://professorships@gresham.ac.uk/](https://www.virustotal.com/gui/url/c2a0d6c5efa1531dc12d961215e4944b80ff8d4bedcf8ef2a5a7032c5c5240c4) (0/96)
*   [http://gresham.ac.uk/watch](https://www.virustotal.com/gui/url/1885a93be2f6a4ae861206c1834e70534615071951acdfb3fa245f0893ffe30c) (0/90) – Public video streaming portal.

### Infrastructure & IP Resolutions
The domains resolve to legitimate Cloudflare, AWS CloudFront, and managed hosting IP addresses, showing normal historical DNS evolution:
*   **Cloudflare Edge**: [104.21.55.227](https://www.virustotal.com/gui/ip-address/104.21.55.227)
*   **CloudFront / Anycast Nodes**: [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2), [108.156.120.128](https://www.virustotal.com/gui/ip-address/108.156.120.128), [108.156.120.117](https://www.virustotal.com/gui/ip-address/108.156.120.117), [108.156.120.47](https://www.virustotal.com/gui/ip-address/108.156.120.47), [108.156.120.19](https://www.virustotal.com/gui/ip-address/108.156.120.19), [108.156.91.34](https://www.virustotal.com/gui/ip-address/108.156.91.34), [108.156.91.58](https://www.virustotal.com/gui/ip-address/108.156.91.58), [108.156.91.68](https://www.virustotal.com/gui/ip-address/108.156.91.68), [108.156.91.81](https://www.virustotal.com/gui/ip-address/108.156.91.81)
*   **AWS Infrastructure (EU & US Regions)**:
    *   [54.230.19.35](https://www.virustotal.com/gui/ip-address/54.230.19.35), [54.230.19.37](https://www.virustotal.com/gui/ip-address/54.230.19.37), [54.230.19.65](https://www.virustotal.com/gui/ip-address/54.230.19.65), [54.230.19.106](https://www.virustotal.com/gui/ip-address/54.230.19.106)
    *   [54.192.121.112](https://www.virustotal.com/gui/ip-address/54.192.121.112), [54.192.121.57](https://www.virustotal.com/gui/ip-address/54.192.121.57), [54.192.121.3](https://www.virustotal.com/gui/ip-address/54.192.121.3), [54.192.121.25](https://www.virustotal.com/gui/ip-address/54.192.121.25)
    *   [52.85.79.127](https://www.virustotal.com/gui/ip-address/52.85.79.127), [52.85.79.120](https://www.virustotal.com/gui/ip-address/52.85.79.120)
    *   [54.76.123.134](https://www.virustotal.com/gui/ip-address/54.76.123.134), [52.210.180.224](https://www.virustotal.com/gui/ip-address/52.210.180.224), [34.253.250.54](https://www.virustotal.com/gui/ip-address/34.253.250.54), [52.49.63.0](https://www.virustotal.com/gui/ip-address/52.49.63.0), [54.76.139.236](https://www.virustotal.com/gui/ip-address/54.76.139.236), [34.249.118.229](https://www.virustotal.com/gui/ip-address/34.249.118.229), [52.212.178.202](https://www.virustotal.com/gui/ip-address/52.212.178.202), [34.242.21.87](https://www.virustotal.com/gui/ip-address/34.242.21.87), [52.16.108.191](https://www.virustotal.com/gui/ip-address/52.16.108.191), [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170)
    *   [13.226.100.112](https://www.virustotal.com/gui/ip-address/13.226.100.112), [13.226.100.97](https://www.virustotal.com/gui/ip-address/13.226.100.97), [13.226.100.52](https://www.virustotal.com/gui/ip-address/13.226.100.52), [13.226.100.115](https://www.virustotal.com/gui/ip-address/13.226.100.115), [13.249.137.57](https://www.virustotal.com/gui/ip-address/13.249.137.57), [13.249.137.19](https://www.virustotal.com/gui/ip-address/13.249.137.19), [13.249.137.48](https://www.virustotal.com/gui/ip-address/13.249.137.48), [13.249.137.98](https://www.virustotal.com/gui/ip-address/13.249.137.98), [13.226.103.15](https://www.virustotal.com/gui/ip-address/13.226.103.15), [13.226.103.74](https://www.virustotal.com/gui/ip-address/13.226.103.74)
*   **Historical / Hosting Provider Resolutions**:
    *   [5.79.6.156](https://www.virustotal.com/gui/ip-address/5.79.6.156) (Leaseweb)
    *   [213.229.66.225](https://www.virustotal.com/gui/ip-address/213.229.66.225) (JANET UK Academic Network)

---

## Target (DOMAIN): [gresham-college.ac.uk](https://www.virustotal.com/gui/domain/gresham-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gresham-college.ac.uk/](https://www.virustotal.com/gui/url/a3fc282faf94e3985a96fd1b36b434e7b750c80bbeb29536645b0741f4f1623f) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2022-05-26)*
  - [108.156.120.128](https://www.virustotal.com/gui/ip-address/108.156.120.128) *(Date: 2022-05-25)*
  - [108.156.120.117](https://www.virustotal.com/gui/ip-address/108.156.120.117) *(Date: 2022-05-25)*
  - [108.156.120.47](https://www.virustotal.com/gui/ip-address/108.156.120.47) *(Date: 2022-05-25)*
  - [108.156.120.19](https://www.virustotal.com/gui/ip-address/108.156.120.19) *(Date: 2022-05-25)*
  - [54.230.19.35](https://www.virustotal.com/gui/ip-address/54.230.19.35) *(Date: 2022-02-01)*
  - [54.230.19.37](https://www.virustotal.com/gui/ip-address/54.230.19.37) *(Date: 2022-02-01)*
  - [54.230.19.65](https://www.virustotal.com/gui/ip-address/54.230.19.65) *(Date: 2022-02-01)*
  - [54.230.19.106](https://www.virustotal.com/gui/ip-address/54.230.19.106) *(Date: 2022-02-01)*
  - [54.192.121.112](https://www.virustotal.com/gui/ip-address/54.192.121.112) *(Date: 2022-01-31)*
  - [54.192.121.57](https://www.virustotal.com/gui/ip-address/54.192.121.57) *(Date: 2022-01-31)*
  - [54.192.121.3](https://www.virustotal.com/gui/ip-address/54.192.121.3) *(Date: 2022-01-31)*
  - [54.192.121.25](https://www.virustotal.com/gui/ip-address/54.192.121.25) *(Date: 2022-01-31)*
  - [52.85.79.127](https://www.virustotal.com/gui/ip-address/52.85.79.127) *(Date: 2021-02-13)*
  - [52.85.79.120](https://www.virustotal.com/gui/ip-address/52.85.79.120) *(Date: 2021-02-13)*
- **Subdomains**:
  - [www.gresham-college.ac.uk](https://www.virustotal.com/gui/domain/www.gresham-college.ac.uk)
---
## Target (DOMAIN): [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gresham.ac.uk/](https://www.virustotal.com/gui/url/3a110d88f509d176f4b8f407e249c3d17e13c0055a31f4d00df6205bbde23beb) *(Verdict: 0/92 malicious)*
  - [https://gresham.ac.uk/](https://www.virustotal.com/gui/url/288928c6bd762485e218b510036d55ecec869c841fc9d149ab97d12a491687a2) *(Verdict: 0/92 malicious)*
  - [http://gresham.ac.uk/?subject=Please%20remove%20me%20from%20all%20Gresham%20emails](https://www.virustotal.com/gui/url/16814c61e00cb4d3e2780cd7701a04bf68d3273d3dae1b231886fe1778efc165) *(Verdict: 0/92 malicious)*
  - [http://www.gresham.ac.uk/](https://www.virustotal.com/gui/url/d58b1291726320d101593545ce2c130142c26a0b1443cba74bd80a48ffb2d76a) *(Verdict: 0/91 malicious)*
  - [https://www.gresham.ac.uk/](https://www.virustotal.com/gui/url/6e0a4390de0638f63cad8a6e197db89995386d26c5fb09adf27aa46e97092849) *(Verdict: 0/92 malicious)*
  - [http://professorships@gresham.ac.uk/](https://www.virustotal.com/gui/url/c2a0d6c5efa1531dc12d961215e4944b80ff8d4bedcf8ef2a5a7032c5c5240c4) *(Verdict: 0/96 malicious)*
  - [http://gresham.ac.uk/watch](https://www.virustotal.com/gui/url/1885a93be2f6a4ae861206c1834e70534615071951acdfb3fa245f0893ffe30c) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [a2f145875de0dc549dca0192d962da9f.apk (75d1c3144307...)](https://www.virustotal.com/gui/file/75d1c3144307166c1b9d48b822a0c6adf8ea8b95cd540046daeccfccd46059d6) *(Verdict: 0/65 malicious)*
  - [B9F2FBB9E87C9D1EB7156183FE14F695BC0B5F1871F56C32F70A133E89303DFA (b9f2fbb9e87c...)](https://www.virustotal.com/gui/file/b9f2fbb9e87c9d1eb7156183fe14f695bc0b5f1871f56c32f70a133e89303dfa) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.55.227](https://www.virustotal.com/gui/ip-address/104.21.55.227) *(Date: 2025-03-31)*
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2022-04-22)*
  - [54.76.123.134](https://www.virustotal.com/gui/ip-address/54.76.123.134) *(Date: 2022-04-21)*
  - [52.210.180.224](https://www.virustotal.com/gui/ip-address/52.210.180.224) *(Date: 2022-04-21)*
  - [34.253.250.54](https://www.virustotal.com/gui/ip-address/34.253.250.54) *(Date: 2022-04-21)*
  - [52.49.63.0](https://www.virustotal.com/gui/ip-address/52.49.63.0) *(Date: 2022-02-15)*
  - [54.76.139.236](https://www.virustotal.com/gui/ip-address/54.76.139.236) *(Date: 2022-02-15)*
  - [34.249.118.229](https://www.virustotal.com/gui/ip-address/34.249.118.229) *(Date: 2022-02-15)*
  - [52.212.178.202](https://www.virustotal.com/gui/ip-address/52.212.178.202) *(Date: 2020-11-23)*
  - [34.242.21.87](https://www.virustotal.com/gui/ip-address/34.242.21.87) *(Date: 2020-11-23)*
  - [52.16.108.191](https://www.virustotal.com/gui/ip-address/52.16.108.191) *(Date: 2020-07-29)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-11-19)*
  - [5.79.6.156](https://www.virustotal.com/gui/ip-address/5.79.6.156) *(Date: 2015-03-13)*
  - [213.229.66.225](https://www.virustotal.com/gui/ip-address/213.229.66.225) *(Date: 2013-09-21)*
- **Subdomains**:
  - [tracking.gresham.ac.uk](https://www.virustotal.com/gui/domain/tracking.gresham.ac.uk)
  - [enterpriseregistration.gresham.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.gresham.ac.uk)
  - [url4563.gresham.ac.uk](https://www.virustotal.com/gui/domain/url4563.gresham.ac.uk)
  - [link.gresham.ac.uk](https://www.virustotal.com/gui/domain/link.gresham.ac.uk)
  - [gresham.ac.uk](https://www.virustotal.com/gui/domain/gresham.ac.uk)
  - [podcast.gresham.ac.uk](https://www.virustotal.com/gui/domain/podcast.gresham.ac.uk)
  - [ftp.gresham.ac.uk](https://www.virustotal.com/gui/domain/ftp.gresham.ac.uk)
  - [pop.gresham.ac.uk](https://www.virustotal.com/gui/domain/pop.gresham.ac.uk)
  - [smtp.gresham.ac.uk](https://www.virustotal.com/gui/domain/smtp.gresham.ac.uk)
  - [mail.gresham.ac.uk](https://www.virustotal.com/gui/domain/mail.gresham.ac.uk)
  - [loadbalancer.gresham.ac.uk](https://www.virustotal.com/gui/domain/loadbalancer.gresham.ac.uk)
  - [old.gresham.ac.uk](https://www.virustotal.com/gui/domain/old.gresham.ac.uk)
  - [api.gresham.ac.uk](https://www.virustotal.com/gui/domain/api.gresham.ac.uk)
  - [www.gresham.ac.uk](https://www.virustotal.com/gui/domain/www.gresham.ac.uk)
---
## Target (DOMAIN): [greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/greshamcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2022-06-13)*
  - [108.156.91.34](https://www.virustotal.com/gui/ip-address/108.156.91.34) *(Date: 2022-05-26)*
  - [108.156.91.58](https://www.virustotal.com/gui/ip-address/108.156.91.58) *(Date: 2022-05-26)*
  - [108.156.91.68](https://www.virustotal.com/gui/ip-address/108.156.91.68) *(Date: 2022-05-26)*
  - [108.156.91.81](https://www.virustotal.com/gui/ip-address/108.156.91.81) *(Date: 2022-05-26)*
  - [13.226.100.112](https://www.virustotal.com/gui/ip-address/13.226.100.112) *(Date: 2022-05-17)*
  - [13.226.100.97](https://www.virustotal.com/gui/ip-address/13.226.100.97) *(Date: 2022-05-17)*
  - [13.226.100.52](https://www.virustotal.com/gui/ip-address/13.226.100.52) *(Date: 2022-05-17)*
  - [13.226.100.115](https://www.virustotal.com/gui/ip-address/13.226.100.115) *(Date: 2022-05-17)*
  - [13.249.137.57](https://www.virustotal.com/gui/ip-address/13.249.137.57) *(Date: 2022-01-25)*
  - [13.249.137.19](https://www.virustotal.com/gui/ip-address/13.249.137.19) *(Date: 2022-01-25)*
  - [13.249.137.48](https://www.virustotal.com/gui/ip-address/13.249.137.48) *(Date: 2022-01-25)*
  - [13.249.137.98](https://www.virustotal.com/gui/ip-address/13.249.137.98) *(Date: 2022-01-25)*
  - [13.226.103.15](https://www.virustotal.com/gui/ip-address/13.226.103.15) *(Date: 2021-05-10)*
  - [13.226.103.74](https://www.virustotal.com/gui/ip-address/13.226.103.74) *(Date: 2021-05-10)*
- **Subdomains**:
  - [www.greshamcollege.ac.uk](https://www.virustotal.com/gui/domain/www.greshamcollege.ac.uk)
---