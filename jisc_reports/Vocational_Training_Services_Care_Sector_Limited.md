# GTI Analysis Report
Generated on: 2026-07-31 13:48:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `vts.ac.uk`

---

## I. Executive Summary

This Threat Intelligence Executive Risk Report provides a comprehensive threat analysis for the domain **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)** based on aggregated telemetry and global threat intelligence (GTI) data collected as of **July 31, 2026**.

The primary domain **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)** currently yields an assessment verdict of **UNDETECTED** with **NONE** severity, backed by a **0/91** malicious verdict across security vendors. It represents an educational web presence (Vocational Training Services) leveraging WordPress as its Content Management System (CMS) and routed through Cloudflare's content delivery network (CDN).

Despite the benign status of the core domain, intelligence analysis reveals critical operational risk factors that require immediate remediation:
1. **Identified Lookalike/Correlated File Artifacts**: Three specific files—**[c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088](https://www.virustotal.com/gui/file/c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088)**, **[0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87](https://www.virustotal.com/gui/file/0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87)**, and **[8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57](https://www.virustotal.com/gui/file/8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57)**—share an identical web icon (favicon) hash with **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)**. These present risks related to brand impersonation, phishing site mirroring, or unauthorized site staging.
2. **Exposed Credential Reset Parameters**: Captured URL telemetry includes sensitive parameters containing active session or account creation keys (**[https://vts.ac.uk/my-account/lost-password/?action=newaccount&key=kWGnA4tEdD222Mk6JQQr&login=nbrubaker](https://www.virustotal.com/gui/url/7bdfbe6fe73e57df5f3d967ad4d7f067af6a174bd529eaf27c8f69c7c5f3dd93)**), indicating potential information exposure via HTTP referer headers, logging systems, or public indexing.
3. **Attack Surface & Infrastructure**: Exposed subdomains including **[staging.vts.ac.uk](https://www.virustotal.com/gui/domain/staging.vts.ac.uk)** and **[remote.vts.ac.uk](https://www.virustotal.com/gui/domain/remote.vts.ac.uk)** expand the perimeter risk, making them prone to unpatched staging vulnerabilities and brute-force remote access attempts.

---

## II. Threat Actors and Campaigns

Currently, no specific named Advanced Persistent Threat (APT) group or tracked malware campaign (e.g., LockBit, TA505) is explicitly linked to **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)** within this dataset. However, contextual intelligence analysis reveals adversary threat vectors typically aligned with educational sector targeting:

### 1. Phishing & Brand Impersonation Campaigns
The correlation of identical favicon hashes across disparate file hashes—**[c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088](https://www.virustotal.com/gui/file/c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088)**, **[0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87](https://www.virustotal.com/gui/file/0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87)**, and **[8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57](https://www.virustotal.com/gui/file/8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57)**—is a classic indicator of site cloning frameworks used in Adversary-in-the-Middle (AitM) phishing operations. Threat actors routinely clone web assets, including original favicons, to build believable credential harvesting pages targeting university/training portal credentials.

### 2. WordPress Exploitation & Account Harvesting
The presence of sensitive URL queries such as **[https://vts.ac.uk/my-account/lost-password/?action=newaccount&key=kWGnA4tEdD222Mk6JQQr&login=nbrubaker](https://www.virustotal.com/gui/url/7bdfbe6fe73e57df5f3d967ad4d7f067af6a174bd529eaf27c8f69c7c5f3dd93)** highlights automated user registration and password recovery workflow scraping. Cybercrime syndicates targeting academic institutions leverage automated tools to identify valid user accounts (e.g., `nbrubaker`), test for weak password-reset controls, and execute brute-force or credential stuffing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Invalidate Exposed Account Reset Keys**:
   - Immediately expire the password reset key and enforce a mandatory password update for user account `nbrubaker` associated with **[https://vts.ac.uk/my-account/lost-password/?action=newaccount&key=kWGnA4tEdD222Mk6JQQr&login=nbrubaker](https://www.virustotal.com/gui/url/7bdfbe6fe73e57df5f3d967ad4d7f067af6a174bd529eaf27c8f69c7c5f3dd93)**. Ensure reset tokens expire after single use or a short window (<15 minutes).

2. **Secure Exposed Subdomains & Staging Enclaves**:
   - Restrict public access to **[staging.vts.ac.uk](https://www.virustotal.com/gui/domain/staging.vts.ac.uk)** via IP whitelisting or HTTP authentication. Staging environments frequently contain unpatched vulnerabilities or debug scripts.
   - Enforce Multi-Factor Authentication (MFA) and zero-trust conditional access policies on **[remote.vts.ac.uk](https://www.virustotal.com/gui/domain/remote.vts.ac.uk)**.

3. **Investigate Correlated Lookalike Files**:
   - Perform an internal forensic review of files matching hashes **[c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088](https://www.virustotal.com/gui/file/c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088)**, **[0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87](https://www.virustotal.com/gui/file/0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87)**, and **[8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57](https://www.virustotal.com/gui/file/8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57)** to confirm whether they represent legitimate internally generated web packages or unauthorized external site copies.

4. **Implement Web Application Firewall (WAF) Protections**:
   - Configure WAF rules on Cloudflare to block sensitive path exposure, rate-limit access to `/my-account/` endpoints, and prevent indexing of URI query parameters containing access tokens.

---

### YARA Rule Syntax

The following YARA rule is designed to detect web artifacts, scraped HTML resources, or localized files referencing suspicious reset tokens or correlated asset signatures associated with the target domain:

```yara
rule Suspicious_VTS_Web_Artifact_And_Reset_Key {
    meta:
        description = "Detects web artifacts containing suspicious account reset parameters and correlated file asset signatures associated with VTS infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "https://www.virustotal.com/gui/domain/vts.ac.uk"

    strings:
        $reset_token = "action=newaccount&key=" ascii wide
        $wp_login_path = "/my-account/lost-password/" ascii wide
        $domain_ref = "vts.ac.uk" ascii wide
        $hash1 = "c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088" ascii wide
        $hash2 = "0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87" ascii wide
        $hash3 = "8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57" ascii wide

    condition:
        ($domain_ref and $reset_token and $wp_login_path) or
        any of ($hash*)
}
```

---

### Network Blocklist Candidates

#### Historical / Non-Cloudflare Direct Origin IP Addresses (For Monitoring/Inspection)
*   **[88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226)** (Historical server resolution)
*   **[213.171.219.158](https://www.virustotal.com/gui/ip-address/213.171.219.158)** (Historical server resolution)

#### Cloudflare Infrastructure IPs (Monitor for Traffic Anomalies)
*   **[104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)**
*   **[104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1)**
*   **[104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1)**
*   **[104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1)**
*   **[104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1)**
*   **[104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1)**
*   **[104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1)**
*   **[104.21.46.201](https://www.virustotal.com/gui/ip-address/104.21.46.201)**
*   **[172.67.141.173](https://www.virustotal.com/gui/ip-address/172.67.141.173)**
*   **[104.18.55.66](https://www.virustotal.com/gui/ip-address/104.18.55.66)**
*   **[104.18.54.66](https://www.virustotal.com/gui/ip-address/104.18.54.66)**

#### Subdomain Perimeter Audit Targets
*   **[staging.vts.ac.uk](https://www.virustotal.com/gui/domain/staging.vts.ac.uk)**
*   **[remote.vts.ac.uk](https://www.virustotal.com/gui/domain/remote.vts.ac.uk)**
*   **[www1.vts.ac.uk](https://www.virustotal.com/gui/domain/www1.vts.ac.uk)**
*   **[autodiscover.vts.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.vts.ac.uk)**

---

## IV. Key Threats Identified

### Malicious & Correlated File Analysis (Categorized by Severity)

```
+-------------------------------------------------------------------+--------------------+------------------------+
| Asset / Identifier                                                | Severity Level     | Threat Classification  |
+-------------------------------------------------------------------+--------------------+------------------------+
| c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088  | MEDIUM             | Favicon Correlation    |
| 0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87  | MEDIUM             | Favicon Correlation    |
| 8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57  | MEDIUM             | Favicon Correlation    |
| Exposed Token URI (nbrubaker account key)                         | HIGH (Operational) | Credential / Token Leak|
+-------------------------------------------------------------------+--------------------+------------------------+
```

#### Medium Severity: Correlated Lookalike Site Files
*   **File Hash**: **[c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088](https://www.virustotal.com/gui/file/c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088)**
*   **File Hash**: **[0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87](https://www.virustotal.com/gui/file/0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87)**
*   **File Hash**: **[8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57](https://www.virustotal.com/gui/file/8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57)**
*   **Analysis**: These file hashes represent web assets or HTML archives that share the exact favicon hash as **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)**. In threat intelligence analysis, shared favicons across distinct file objects often indicate:
    1. Scraped web templates used by threat actors in credential harvesting kits mimicking **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)** login forms.
    2. Stored offline web pages captured during reconnaissance phases.
    3. Alternate localized site builds that lack appropriate security controls.

#### High Operational Severity: Account Password Reset Key Leakage
*   **URL Artifact**: **[https://vts.ac.uk/my-account/lost-password/?action=newaccount&key=kWGnA4tEdD222Mk6JQQr&login=nbrubaker](https://www.virustotal.com/gui/url/7bdfbe6fe73e57df5f3d967ad4d7f067af6a174bd529eaf27c8f69c7c5f3dd93)**
*   **Analysis**: This URL contains explicit user parameters (`login=nbrubaker`) combined with an active secret reset key (`key=kWGnA4tEdD222Mk6JQQr`). Storing or transmitting unencrypted account management keys via GET parameter strings introduces significant exposure risk:
    - If ingested by web crawlers or threat intelligence submission systems, unauthorized third parties can consume the key to gain unauthorized access to the `nbrubaker` user account on **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)**.

---

## V. Undetected/Benign Observations

A significant portion of the submitted intelligence dataset consists of clean, legitimate academic assets and institutional infrastructure.

### Benign Web Endpoints & Resources
The following institutional URLs evaluated were confirmed **0-day benign (0/90+ vendor flags)**, representing legitimate WordPress content, public document uploads, and educational program information:
*   **Main Web Portals**: **[https://vts.ac.uk/](https://www.virustotal.com/gui/url/26ddd8a79d18493387fb80b98812bd176c0bd23e1988a1654b5e01b4af4d7fa5)** and **[https://www.vts.ac.uk/](https://www.virustotal.com/gui/url/7a03c4a2ee35bd59c0c9c1cd717a6c084f3ae65ef3d7ff37d7836a8bd3992029)** serving standard institutional landing pages.
*   **Account Management**: **[https://vts.ac.uk/my-account/](https://www.virustotal.com/gui/url/d11c8b9a30e0cdbe6b42f3a0ccb461f3a61bf00190ce5a906e65bb1f57f7609a)** functioning as the user portal.
*   **Institutional Assets & Documents**:
    - **[https://vts.ac.uk/wp-content/uploads/2019/04/VTS_Logo_2544x1037.png](https://www.virustotal.com/gui/url/a9c00ae485fffa939b61baa133b177af01efe0d48c7be812486479c860e9a172)** (Official branding graphic).
    - **[https://vts.ac.uk/wp-content/uploads/2025/10/Essex-200-Apprenticeship-Support-Fund-Digital-2025.pdf](https://www.virustotal.com/gui/url/acff19cfb00f00896316c98c08957230dc0f8be7e7fa8553f7e6ef3a6850ca5d)** (Apprenticeship grant documentation).
    - **[https://vts.ac.uk/wp-content/uploads/2024/08/Ultimate-Mental-Health-Worksheets-Pack.pdf](https://www.virustotal.com/gui/url/fe724e25de0bbc5e63478ca6b7808d5275be767db90c22a2f5c7389c8e898a82)** (Student support material).
    - **[https://vts.ac.uk/wp-content/uploads/2024/10/Employer-Handbook-Vocational-Training-Services.pdf](https://www.virustotal.com/gui/url/4549a3d95d1af467f9c0145d776e865a1b9974c4a7e64b7896093fe564dbc55b)** (Employer guidelines).
*   **Course Pages**:
    - **[https://vts.ac.uk/childcare-stand/](https://www.virustotal.com/gui/url/88f883cbb56473f52848bd067d78d8087fc917e6cc07f3a27560af9dc89093bd)**
    - **[https://vts.ac.uk/19-advanced-learning-loans/](https://www.virustotal.com/gui/url/9369d096c38bb80f132fdd64edd40f5d6b421814bb98da9b33f06633bc79b5b1)**
    - **[https://vts.ac.uk/teachingassistant/](https://www.virustotal.com/gui/url/6641c54212d46ba61ec57387ce11e8e7f881463a12a245d65213e71242eda442)**
    - **[https://vts.ac.uk/supporting-teaching-and-learning-stand/](https://www.virustotal.com/gui/url/d892034cdadb7386066d9ad61e4ee6ea8226ae18b23f77c869dea6673f3cba7a)**
    - **[https://vts.ac.uk/health-care-support/](https://www.virustotal.com/gui/url/624d91b4cfab44b9eb08a1ffe49b7243e1bf4b1f0f8a9f8c7a83d75caafde589)**

### Infrastructure Analysis
- **Domain**: **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)** and subdomains like **[images.vts.ac.uk](https://www.virustotal.com/gui/domain/images.vts.ac.uk)** resolve to Cloudflare CDN nodes (**[104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1)**, **[172.67.141.173](https://www.virustotal.com/gui/ip-address/172.67.141.173)**, etc.), providing DDoS mitigation and SSL termination.
- **Historical IP Addresses**: Historical entries such as **[88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226)** (2015) and **[213.171.219.158](https://www.virustotal.com/gui/ip-address/213.171.219.158)** (2014) reflect legacy UK web hosting providers prior to Cloudflare migration.

### Conclusion & Outlook
While **[vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)** is cleanly rated across security vendors, proactive security posture management requires tightening account reset token practices, monitoring favicon-correlated assets (**[c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088](https://www.virustotal.com/gui/file/c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088)**) for potential brand abuse, and securing peripheral subdomains like **[staging.vts.ac.uk](https://www.virustotal.com/gui/domain/staging.vts.ac.uk)**.

---

## Target (DOMAIN): [vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088](https://www.virustotal.com/gui/file/c0e20230da13882fc727ceb5e01bf91f242f9309dd11da0b98e1e547f0748088) (Type: FILE)
  - [0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87](https://www.virustotal.com/gui/file/0b79dd7f274ac7d0ad4eb0f3455ec531bb0124bcf3ff026f07425420646f2f87) (Type: FILE)
  - [8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57](https://www.virustotal.com/gui/file/8a1a9408f7238c233b62546c3e4e658c7cc1a2dde9d83f2c4809db65f5423a57) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://vts.ac.uk/my-account/](https://www.virustotal.com/gui/url/d11c8b9a30e0cdbe6b42f3a0ccb461f3a61bf00190ce5a906e65bb1f57f7609a) *(Verdict: 0/92 malicious)*
  - [https://vts.ac.uk/wp-content/uploads/2025/10/Essex-200-Apprenticeship-Support-Fund-Digital-2025.pdf](https://www.virustotal.com/gui/url/acff19cfb00f00896316c98c08957230dc0f8be7e7fa8553f7e6ef3a6850ca5d) *(Verdict: 0/92 malicious)*
  - [https://www.vts.ac.uk/](https://www.virustotal.com/gui/url/7a03c4a2ee35bd59c0c9c1cd717a6c084f3ae65ef3d7ff37d7836a8bd3992029) *(Verdict: 0/93 malicious)*
  - [https://vts.ac.uk/wp-content/uploads/2019/04/VTS_Logo_2544x1037.png](https://www.virustotal.com/gui/url/a9c00ae485fffa939b61baa133b177af01efe0d48c7be812486479c860e9a172) *(Verdict: 0/94 malicious)*
  - [https://vts.ac.uk/my-account/lost-password/?action=newaccount&key=kWGnA4tEdD222Mk6JQQr&login=nbrubaker](https://www.virustotal.com/gui/url/7bdfbe6fe73e57df5f3d967ad4d7f067af6a174bd529eaf27c8f69c7c5f3dd93) *(Verdict: 0/97 malicious)*
  - [https://vts.ac.uk/](https://www.virustotal.com/gui/url/26ddd8a79d18493387fb80b98812bd176c0bd23e1988a1654b5e01b4af4d7fa5) *(Verdict: 0/98 malicious)*
  - [https://vts.ac.uk/wp-content/uploads/2024/08/Ultimate-Mental-Health-Worksheets-Pack.pdf](https://www.virustotal.com/gui/url/fe724e25de0bbc5e63478ca6b7808d5275be767db90c22a2f5c7389c8e898a82) *(Verdict: 0/97 malicious)*
  - [https://vts.ac.uk/wp-content/uploads/2024/10/Employer-Handbook-Vocational-Training-Services.pdf](https://www.virustotal.com/gui/url/4549a3d95d1af467f9c0145d776e865a1b9974c4a7e64b7896093fe564dbc55b) *(Verdict: 0/96 malicious)*
  - [https://vts.ac.uk/childcare-stand/](https://www.virustotal.com/gui/url/88f883cbb56473f52848bd067d78d8087fc917e6cc07f3a27560af9dc89093bd) *(Verdict: 0/96 malicious)*
  - [https://vts.ac.uk/19-advanced-learning-loans/](https://www.virustotal.com/gui/url/9369d096c38bb80f132fdd64edd40f5d6b421814bb98da9b33f06633bc79b5b1) *(Verdict: 0/94 malicious)*
  - [https://vts.ac.uk/teachingassistant/](https://www.virustotal.com/gui/url/6641c54212d46ba61ec57387ce11e8e7f881463a12a245d65213e71242eda442) *(Verdict: 0/90 malicious)*
  - [https://vts.ac.uk/supporting-teaching-and-learning-stand/](https://www.virustotal.com/gui/url/d892034cdadb7386066d9ad61e4ee6ea8226ae18b23f77c869dea6673f3cba7a) *(Verdict: 0/90 malicious)*
  - [https://vts.ac.uk/health-care-support/](https://www.virustotal.com/gui/url/624d91b4cfab44b9eb08a1ffe49b7243e1bf4b1f0f8a9f8c7a83d75caafde589) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-02-22)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-02-22)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-02-22)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-02-22)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-02-22)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-02-22)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-02-22)*
  - [104.21.46.201](https://www.virustotal.com/gui/ip-address/104.21.46.201) *(Date: 2021-02-23)*
  - [172.67.141.173](https://www.virustotal.com/gui/ip-address/172.67.141.173) *(Date: 2020-06-07)*
  - [104.18.55.66](https://www.virustotal.com/gui/ip-address/104.18.55.66) *(Date: 2019-12-01)*
  - [104.18.54.66](https://www.virustotal.com/gui/ip-address/104.18.54.66) *(Date: 2019-12-01)*
  - [88.208.252.226](https://www.virustotal.com/gui/ip-address/88.208.252.226) *(Date: 2015-08-08)*
  - [213.171.219.158](https://www.virustotal.com/gui/ip-address/213.171.219.158) *(Date: 2014-12-16)*
- **Subdomains**:
  - [vts.ac.uk](https://www.virustotal.com/gui/domain/vts.ac.uk)
  - [autodiscover.vts.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.vts.ac.uk)
  - [images.vts.ac.uk](https://www.virustotal.com/gui/domain/images.vts.ac.uk)
  - [remote.vts.ac.uk](https://www.virustotal.com/gui/domain/remote.vts.ac.uk)
  - [staging.vts.ac.uk](https://www.virustotal.com/gui/domain/staging.vts.ac.uk)
  - [www1.vts.ac.uk](https://www.virustotal.com/gui/domain/www1.vts.ac.uk)
  - [www.vts.ac.uk](https://www.virustotal.com/gui/domain/www.vts.ac.uk)
---