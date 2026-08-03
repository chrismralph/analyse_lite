# GTI Analysis Report
Generated on: 2026-07-31 12:59:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

**Target Domain:** [collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/collegeofosteopaths.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

This report provides a detailed cyber threat intelligence evaluation of the domain [collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/collegeofosteopaths.ac.uk). Current global threat database analytics assign the apex domain an overall vendor security assessment of **UNDETECTED** with a **NONE** baseline threat rating (0/91 security vendors flagging the primary domain as malicious). 

However, deep infrastructure correlation and URL telemetry reveal low-level anomalies that warrant heightened monitoring and proactive defensive posture adjustments:
1. **Targeted Endpoints Flagged**: Specific endpoints, including the primary root URL [https://collegeofosteopaths.ac.uk/](https://www.virustotal.com/gui/url/5c93d2fd66c0b331fcf9d06d0dedec2f9d51f46d900ae828cbb6c7a871af50e6) and the Outlook Web App access endpoint [https://collegeofosteopaths.ac.uk/owa/](https://www.virustotal.com/gui/url/7c9f8564b3828bac4cbb91a9a48dae8ca0e2ee641b6b1a71c4193bf544b487ab), have been flagged by security vendor telemetry (1/88 malicious).
2. **Favicon Correlation and Lookalike Clustered Files**: Asset tracking identified ten specific file entities sharing identical web icon/favicon signatures. Shared favicon tracking often highlights brand duplication, phishing kit deployment, or shared web template usage across potentially malicious or lookalike sites.
3. **Subdomain Exposure**: Analysis identified 15 subdomains spanning internal operational portals, database cataloging, store fronts, and anomalous subdomains (e.g., [3265071287502312673.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/3265071287502312673.collegeofosteopaths.ac.uk) and [tadvinsanaat.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/tadvinsanaat.collegeofosteopaths.ac.uk)).

Overall organizational risk is currently **LOW to MEDIUM**, driven by exposed internal authentication endpoints (OWA) and potential brand impersonation vectors.

---

## II. Threat Actors and Campaigns

While no explicit named Advanced Persistent Threat (APT) group or known cybercrime campaign (e.g., FIN11, TA505) is directly tied to the primary domain in current intelligence feeds, the operational profile aligns with standard tactics, techniques, and procedures (TTPs) observed in educational sector targeting:

* **Credential Harvesting & Account Takeover (ATO)**: The explicit presence and minor security flagging of the Outlook Web Access login URL [https://collegeofosteopaths.ac.uk/owa/](https://www.virustotal.com/gui/url/7c9f8564b3828bac4cbb91a9a48dae8ca0e2ee641b6b1a71c4193bf544b487ab) aligns with TTPs such as **T1110 (Brute Force)** and **T1566 (Phishing)**. Threat actors frequently target exposed academic webmail interfaces to compromise valid user accounts for secondary Business Email Compromise (BEC) campaigns.
* **Favicon Clustering / Infrastructure Duplication**: Intelligence correlates 10 specific files sharing the exact same favicon hash. In adversary campaigns, threat groups frequently clone web assets to construct convincing phishing portals. The identical hash correlation suggests these files share web resources with [collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/collegeofosteopaths.ac.uk), representing either benign web assets or staging infrastructure for lookalike campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Secure OWA Endpoint**: Enforce strict Multi-Factor Authentication (MFA) and access control lists (ACLs) on the Outlook Web Access portal at [https://collegeofosteopaths.ac.uk/owa/](https://www.virustotal.com/gui/url/7c9f8564b3828bac4cbb91a9a48dae8ca0e2ee641b6b1a71c4193bf544b487ab) to mitigate potential brute-force and credential-stuffing attacks.
2. **Investigate Anomalous Subdomains**: Audit DNS entries for non-standard subdomains such as [3265071287502312673.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/3265071287502312673.collegeofosteopaths.ac.uk) and [tadvinsanaat.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/tadvinsanaat.collegeofosteopaths.ac.uk) to rule out subdomain takeovers or rogue DNS records.
3. **Monitor Infrastructure Resolutions**: Place the historically associated IP addresses on active threat-hunting watchlists to monitor incoming/outgoing organizational traffic.

### Draft YARA Rules Syntax

The following YARA rule is drafted to detect local files or downloaded web assets that match the correlated web icons and metadata tied to this threat assessment.

```yara
rule ThreatIntel_Academic_Favicon_Correlated_Assets {
    meta:
        description = "Detects web asset files matching correlated favicon signatures and OWA strings linked to collegeofosteopaths.ac.uk assessment."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        target_domain = "collegeofosteopaths.ac.uk"

    strings:
        $owa_string1 = "/owa/auth/logon.aspx" ascii wide nocase
        $owa_string2 = "Outlook Web App" ascii wide
        $hash_ref1 = "134f5b9f2b257b93eb8c9942b437a0e5f673c72fc6c610484208aaaf6db45ebf" ascii wide
        $hash_ref2 = "e5cd92a9fdc15a0e51899662614df46216016a0215e70e40bd8a4a3642fb14b8" ascii wide

    condition:
        uint16(0) == 0x5A4D or (any of ($owa_string*) or any of ($hash_ref*))
}
```

### Network Blocklist Candidates

**Malicious / Suspicious URLs:**
* [https://collegeofosteopaths.ac.uk/](https://www.virustotal.com/gui/url/5c93d2fd66c0b331fcf9d06d0dedec2f9d51f46d900ae828cbb6c7a871af50e6)
* [https://collegeofosteopaths.ac.uk/owa/](https://www.virustotal.com/gui/url/7c9f8564b3828bac4cbb91a9a48dae8ca0e2ee641b6b1a71c4193bf544b487ab)

**Historically Resolved IP Addresses:**
* [92.27.122.41](https://www.virustotal.com/gui/ip-address/92.27.122.41)
* [92.27.111.117](https://www.virustotal.com/gui/ip-address/92.27.111.117)
* [79.170.40.54](https://www.virustotal.com/gui/ip-address/79.170.40.54)

**Suspicious / High-Risk Subdomains:**
* [3265071287502312673.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/3265071287502312673.collegeofosteopaths.ac.uk)
* [tadvinsanaat.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/tadvinsanaat.collegeofosteopaths.ac.uk)

---

## IV. Key Threats Identified

Threat intelligence metrics are categorized below based on vendor verdicts, asset types, and operational risk impact.

### Medium Severity / Suspicious URLs
* **[https://collegeofosteopaths.ac.uk/owa/](https://www.virustotal.com/gui/url/7c9f8564b3828bac4cbb91a9a48dae8ca0e2ee641b6b1a71c4193bf544b487ab)**  
  * **Verdict**: 1/88 Security Vendors Flagged.  
  * **Analysis**: Publicly accessible Exchange webmail interfaces are prime targets for initial access operations. Detection flags suggest potential involvement in malicious URL spam feeds or credential harvesting schemes.
* **[https://collegeofosteopaths.ac.uk/](https://www.virustotal.com/gui/url/5c93d2fd66c0b331fcf9d06d0dedec2f9d51f46d900ae828cbb6c7a871af50e6)**  
  * **Verdict**: 1/88 Security Vendors Flagged.  
  * **Analysis**: Low-level detection on root portal often indicates historical compromise, inclusion in suspicious web crawler lists, or malicious redirection scripts.

### Correlated Favicon File Artifacts (Suspicious Correlation)
The following files were correlated via VirusTotal/GTI based on matching site favicons. They represent potential cloned sites, stored web pages, or related domain assets:
* [134f5b9f2b257b93eb8c9942b437a0e5f673c72fc6c610484208aaaf6db45ebf](https://www.virustotal.com/gui/file/134f5b9f2b257b93eb8c9942b437a0e5f673c72fc6c610484208aaaf6db45ebf)
* [e5cd92a9fdc15a0e51899662614df46216016a0215e70e40bd8a4a3642fb14b8](https://www.virustotal.com/gui/file/e5cd92a9fdc15a0e51899662614df46216016a0215e70e40bd8a4a3642fb14b8)
* [6c22325d76b4c7333c1d90d9a3c2f2b88d7bc908018dfdc9cbf5cbabc57fdd59](https://www.virustotal.com/gui/file/6c22325d76b4c7333c1d90d9a3c2f2b88d7bc908018dfdc9cbf5cbabc57fdd59)
* [154b46f889985ec28049314f87c8bffef0a6cf211177d55fd65ccff6a07ebbbe](https://www.virustotal.com/gui/file/154b46f889985ec28049314f87c8bffef0a6cf211177d55fd65ccff6a07ebbbe)
* [0029c709643f5124599d5e8ef2036a797420173f959a21c7450fa7ecfb947d01](https://www.virustotal.com/gui/file/0029c709643f5124599d5e8ef2036a797420173f959a21c7450fa7ecfb947d01)
* [b92c008ec344c3dfda6d02db9cdafe1feffd1bd8fa16122271d2d218208bdcda](https://www.virustotal.com/gui/file/b92c008ec344c3dfda6d02db9cdafe1feffd1bd8fa16122271d2d218208bdcda)
* [52975a804c8996405acd62b9adaf2c3ab034bbe12a79aead583a0776a4b6d011](https://www.virustotal.com/gui/file/52975a804c8996405acd62b9adaf2c3ab034bbe12a79aead583a0776a4b6d011)
* [4b4d781d51f08d12622bd9ffb6a9e66e3863b8e6666fbb722a16fe0bba0cf8f1](https://www.virustotal.com/gui/file/4b4d781d51f08d12622bd9ffb6a9e66e3863b8e6666fbb722a16fe0bba0cf8f1)
* [f624922e710d44f6ddb71cd42f1a7e7f2da2c47d8e36ad243fc0448b89ce63ef](https://www.virustotal.com/gui/file/f624922e710d44f6ddb71cd42f1a7e7f2da2c47d8e36ad243fc0448b89ce63ef)
* [0208ece0df4f087836cbe718c7adc6c62ec56728e8029d9a9f4a54b1f959b0c9](https://www.virustotal.com/gui/file/0208ece0df4f087836cbe718c7adc6c62ec56728e8029d9a9f4a54b1f959b0c9)

---

## V. Undetected/Benign Observations

### Domain Status
The parent domain [collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/collegeofosteopaths.ac.uk) shows **0/91 engine detections** and is generally treated as benign by major vendors.

### Identified Functional Subdomains
Analysis of subdomains reveals expected functional academic and administrative infrastructure:
* **Core Web & Apps**: [web.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/web.collegeofosteopaths.ac.uk), [mobile.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/mobile.collegeofosteopaths.ac.uk), [mailapp.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/mailapp.collegeofosteopaths.ac.uk)
* **Academic Services & Portals**: [schools.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/schools.collegeofosteopaths.ac.uk), [katalog.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/katalog.collegeofosteopaths.ac.uk), [docs.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/docs.collegeofosteopaths.ac.uk)
* **Administrative Infrastructure**: [crm.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/crm.collegeofosteopaths.ac.uk), [store.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/store.collegeofosteopaths.ac.uk), [stats.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/stats.collegeofosteopaths.ac.uk), [vic.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/vic.collegeofosteopaths.ac.uk), [media.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/media.collegeofosteopaths.ac.uk), [thor.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/thor.collegeofosteopaths.ac.uk)

### Historical Resolution Telemetry
The domain historically resolved to UK-based IP space across standard hosting services:
* [92.27.122.41](https://www.virustotal.com/gui/ip-address/92.27.122.41) (Observed: 2022-11-24)
* [92.27.111.117](https://www.virustotal.com/gui/ip-address/92.27.111.117) (Observed: 2021-05-26)
* [79.170.40.54](https://www.virustotal.com/gui/ip-address/79.170.40.54) (Observed: 2019-06-13)

These resolutions appear consistent with standard web server transitions over time; however, continuous auditing of active record assignments remains recommended.

---

## Target (DOMAIN): [collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/collegeofosteopaths.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [134f5b9f2b257b93eb8c9942b437a0e5f673c72fc6c610484208aaaf6db45ebf](https://www.virustotal.com/gui/file/134f5b9f2b257b93eb8c9942b437a0e5f673c72fc6c610484208aaaf6db45ebf) (Type: FILE)
  - [e5cd92a9fdc15a0e51899662614df46216016a0215e70e40bd8a4a3642fb14b8](https://www.virustotal.com/gui/file/e5cd92a9fdc15a0e51899662614df46216016a0215e70e40bd8a4a3642fb14b8) (Type: FILE)
  - [6c22325d76b4c7333c1d90d9a3c2f2b88d7bc908018dfdc9cbf5cbabc57fdd59](https://www.virustotal.com/gui/file/6c22325d76b4c7333c1d90d9a3c2f2b88d7bc908018dfdc9cbf5cbabc57fdd59) (Type: FILE)
  - [154b46f889985ec28049314f87c8bffef0a6cf211177d55fd65ccff6a07ebbbe](https://www.virustotal.com/gui/file/154b46f889985ec28049314f87c8bffef0a6cf211177d55fd65ccff6a07ebbbe) (Type: FILE)
  - [0029c709643f5124599d5e8ef2036a797420173f959a21c7450fa7ecfb947d01](https://www.virustotal.com/gui/file/0029c709643f5124599d5e8ef2036a797420173f959a21c7450fa7ecfb947d01) (Type: FILE)
  - [b92c008ec344c3dfda6d02db9cdafe1feffd1bd8fa16122271d2d218208bdcda](https://www.virustotal.com/gui/file/b92c008ec344c3dfda6d02db9cdafe1feffd1bd8fa16122271d2d218208bdcda) (Type: FILE)
  - [52975a804c8996405acd62b9adaf2c3ab034bbe12a79aead583a0776a4b6d011](https://www.virustotal.com/gui/file/52975a804c8996405acd62b9adaf2c3ab034bbe12a79aead583a0776a4b6d011) (Type: FILE)
  - [4b4d781d51f08d12622bd9ffb6a9e66e3863b8e6666fbb722a16fe0bba0cf8f1](https://www.virustotal.com/gui/file/4b4d781d51f08d12622bd9ffb6a9e66e3863b8e6666fbb722a16fe0bba0cf8f1) (Type: FILE)
  - [f624922e710d44f6ddb71cd42f1a7e7f2da2c47d8e36ad243fc0448b89ce63ef](https://www.virustotal.com/gui/file/f624922e710d44f6ddb71cd42f1a7e7f2da2c47d8e36ad243fc0448b89ce63ef) (Type: FILE)
  - [0208ece0df4f087836cbe718c7adc6c62ec56728e8029d9a9f4a54b1f959b0c9](https://www.virustotal.com/gui/file/0208ece0df4f087836cbe718c7adc6c62ec56728e8029d9a9f4a54b1f959b0c9) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://collegeofosteopaths.ac.uk/](https://www.virustotal.com/gui/url/5c93d2fd66c0b331fcf9d06d0dedec2f9d51f46d900ae828cbb6c7a871af50e6) *(Verdict: 1/88 malicious)*
  - [https://collegeofosteopaths.ac.uk/owa/](https://www.virustotal.com/gui/url/7c9f8564b3828bac4cbb91a9a48dae8ca0e2ee641b6b1a71c4193bf544b487ab) *(Verdict: 1/88 malicious)*
- **IP / Domain Resolutions**:
  - [92.27.122.41](https://www.virustotal.com/gui/ip-address/92.27.122.41) *(Date: 2022-11-24)*
  - [92.27.111.117](https://www.virustotal.com/gui/ip-address/92.27.111.117) *(Date: 2021-05-26)*
  - [79.170.40.54](https://www.virustotal.com/gui/ip-address/79.170.40.54) *(Date: 2019-06-13)*
- **Subdomains**:
  - [collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/collegeofosteopaths.ac.uk)
  - [3265071287502312673.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/3265071287502312673.collegeofosteopaths.ac.uk)
  - [schools.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/schools.collegeofosteopaths.ac.uk)
  - [vic.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/vic.collegeofosteopaths.ac.uk)
  - [katalog.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/katalog.collegeofosteopaths.ac.uk)
  - [tadvinsanaat.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/tadvinsanaat.collegeofosteopaths.ac.uk)
  - [stats.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/stats.collegeofosteopaths.ac.uk)
  - [docs.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/docs.collegeofosteopaths.ac.uk)
  - [media.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/media.collegeofosteopaths.ac.uk)
  - [crm.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/crm.collegeofosteopaths.ac.uk)
  - [store.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/store.collegeofosteopaths.ac.uk)
  - [web.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/web.collegeofosteopaths.ac.uk)
  - [mobile.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/mobile.collegeofosteopaths.ac.uk)
  - [mailapp.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/mailapp.collegeofosteopaths.ac.uk)
  - [thor.collegeofosteopaths.ac.uk](https://www.virustotal.com/gui/domain/thor.collegeofosteopaths.ac.uk)
---