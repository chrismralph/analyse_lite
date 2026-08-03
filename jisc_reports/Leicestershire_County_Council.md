# GTI Analysis Report
Generated on: 2026-07-31 13:14:20


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across three target organizational domains representing educational and adult learning services in the United Kingdom: [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk), [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk), and [leics-als.ac.uk](https://www.virustotal.com/gui/domain/leics-als.ac.uk). Aggregate telemetry compiled on July 31, 2026, indicates an overall security posture of **UNDETECTED** across all primary assets, with 0 out of over 90 security vendors flagging any of the domains, endpoints, or associated communication infrastructure as malicious.

Despite the baseline **NONE** severity assessment across these targets, detailed infrastructure and correlate mapping reveals peripheral exposures. Specifically, [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk) maintains several exposed operational subdomains—including development ([dev.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/dev.highfieldscentre.ac.uk)) and file transfer services ([ftp.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ftp.highfieldscentre.ac.uk))—alongside a cluster of lookalike site file correlates identified via shared favicon hashes ([de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d](https://www.virustotal.com/gui/file/de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d), [2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d](https://www.virustotal.com/gui/file/2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d), [e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce](https://www.virustotal.com/gui/file/e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce), and [6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a](https://www.virustotal.com/gui/file/6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a)). 

While no active malware infections or malicious command-and-control (C2) operations were identified in this telemetry window, ongoing attack surface management (ASM) and continuous monitoring of public-facing endpoints are strongly recommended to mitigate potential brand cloning or staging attacks against these academic institutions.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal/GTI intelligence data, **no active Threat Actors or structured cyber threat Campaigns** have been directly associated with [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk), [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk), or [leics-als.ac.uk](https://www.virustotal.com/gui/domain/leics-als.ac.uk).

### Contextual Risk & Threat Analysis
Educational and local municipal learning portals (`.ac.uk`) are primary targets for opportunistic adversaries, including initial access brokers (IABs) and credential-harvesting campaign operators. Key exposure vectors derived from the target landscape include:

1. **Content Management System (CMS) Exposure**: The domain [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk) serves content from a WordPress installation, evidenced by public uploads like [https://highfieldscentre.ac.uk/wp-content/uploads/2022/08/Annual-Report-2019.pdf](https://www.virustotal.com/gui/url/cfef19a5d2aea8531bf1cde838e22f4ed99ea217a492f3765745ade22a828210). Outdated WordPress plugins are frequently exploited in automated drive-by compromise campaigns.
2. **Infrastructure Lookalike / Clone Risks**: The correlation of four distinct files—[de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d](https://www.virustotal.com/gui/file/de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d), [2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d](https://www.virustotal.com/gui/file/2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d), [e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce](https://www.virustotal.com/gui/file/e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce), and [6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a](https://www.virustotal.com/gui/file/6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a)—via identical favicon hashes suggests external mirroring or shared web infrastructure, which threat actors frequently leverage when crafting phishing templates to impersonate educational portals.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Audit Exposed Subdomains**: Conduct access control and firewall reviews for non-production subdomains associated with [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk), specifically [dev.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/dev.highfieldscentre.ac.uk) and [ftp.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ftp.highfieldscentre.ac.uk). Ensure FTP protocols enforce SSL/TLS or migrate entirely to SSH File Transfer Protocol (SFTP).
2. **CMS Hardening**: Restrict administrative endpoints (`/wp-admin`, `/wp-login.php`) on [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk), apply multi-factor authentication (MFA), and verify that all underlying plugins and CMS core files are updated to the latest security patch releases.
3. **Favicon and Brand Impersonation Monitoring**: Regularly monitor domain registrations and web assets utilizing the same favicon hashes as [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk) to prevent credential theft attacks targeting students and staff.
4. **Historical IP Clean-up**: Verify DNS records to ensure outdated IP addresses, such as historical resolutions [37.122.210.168](https://www.virustotal.com/gui/ip-address/37.122.210.168), [37.122.211.78](https://www.virustotal.com/gui/ip-address/37.122.211.78), and [46.32.235.134](https://www.virustotal.com/gui/ip-address/46.32.235.134), are no longer linked to active operational zones.

### Draft YARA Rules

The following YARA rule can be deployed within endpoint detection and response (EDR) or network inspection engines to detect potential web assets, scripts, or local artifacts referencing these monitored academic web properties and endpoints:

```yara
rule Educational_Domain_Asset_Monitoring
{
    meta:
        description = "Detects references to targeted educational domains and subdomains in suspicious web artifacts or scripts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $dom1 = "golearnleicestershire.ac.uk" ascii wide nocase
        $dom2 = "highfieldscentre.ac.uk" ascii wide nocase
        $dom3 = "leics-als.ac.uk" ascii wide nocase
        $sub1 = "dev.highfieldscentre.ac.uk" ascii wide nocase
        $sub2 = "ftp.highfieldscentre.ac.uk" ascii wide nocase
    condition:
        any of ($dom*) or any of ($sub*)
}
```

### Network Monitoring Candidates

The following network indicators, domains, and IP addresses should be monitored within network telemetry (SIEM/NSM) for abnormal traffic patterns:

* **Monitored Domains & Subdomains**:
  * [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk)
  * [www.golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/www.golearnleicestershire.ac.uk)
  * [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk)
  * [www.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/www.highfieldscentre.ac.uk)
  * [dev.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/dev.highfieldscentre.ac.uk)
  * [ftp.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ftp.highfieldscentre.ac.uk)
  * [ns1.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ns1.highfieldscentre.ac.uk)
  * [ns2.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ns2.highfieldscentre.ac.uk)
  * [leics-als.ac.uk](https://www.virustotal.com/gui/domain/leics-als.ac.uk)
  * [www.leics-als.ac.uk](https://www.virustotal.com/gui/domain/www.leics-als.ac.uk)

* **Associated Host IP Addresses**:
  * [213.205.148.125](https://www.virustotal.com/gui/ip-address/213.205.148.125) (Associated with [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk))
  * [92.205.179.137](https://www.virustotal.com/gui/ip-address/92.205.179.137) (Active IP for [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk))
  * [37.122.210.168](https://www.virustotal.com/gui/ip-address/37.122.210.168) (Historical resolution)
  * [37.122.211.78](https://www.virustotal.com/gui/ip-address/37.122.211.78) (Historical resolution)
  * [46.32.235.134](https://www.virustotal.com/gui/ip-address/46.32.235.134) (Historical resolution)

---

## IV. Key Threats Identified

### Severity Categorization

#### Critical / High Severity Threats
* *No threats matching Critical or High severity thresholds were identified in the telemetry data.*

#### Medium Severity Threats
* *No threats matching Medium severity thresholds were identified in the telemetry data.*

#### Low / Informational Severity Risks

1. **Subdomain Exposure & Infrastructure Surface**:
   * Domain: [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk)
   * Exposed Subdomains: [dev.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/dev.highfieldscentre.ac.uk), [ftp.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ftp.highfieldscentre.ac.uk), [ns1.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ns1.highfieldscentre.ac.uk), and [ns2.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ns2.highfieldscentre.ac.uk).
   * **Impact**: Exposing development and legacy file transfer endpoints increases the available attack surface, potentially leaking staging data or presenting unpatched protocols to scanning entities.

2. **Correlated Favicon Lookalike Assets**:
   * Associated Domain: [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk)
   * File Correlates:
     * [de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d](https://www.virustotal.com/gui/file/de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d)
     * [2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d](https://www.virustotal.com/gui/file/2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d)
     * [e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce](https://www.virustotal.com/gui/file/e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce)
     * [6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a](https://www.virustotal.com/gui/file/6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a)
   * **Impact**: Shared web favicons across external file objects can indicate third-party domain hosting alignment, backup copies, or lookalike site templates created for social engineering purposes.

---

## V. Undetected/Benign Observations

All target domains and associated HTTP endpoints present clean detection profiles across major threat detection platforms. Below is an analytical review of these legitimate organizational resources:

### 1. GoLearn Leicestershire ([golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk))
* **Status**: 0/91 Malicious Detections.
* **Network Infrastructure**: Resolves to IP [213.205.148.125](https://www.virustotal.com/gui/ip-address/213.205.148.125). Includes subdomains [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk) and [www.golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/www.golearnleicestershire.ac.uk).
* **Associated Endpoints**:
  * Root endpoints: [https://golearnleicestershire.ac.uk/](https://www.virustotal.com/gui/url/c47bc64711d150d87f6c3ba0fcba69ddbaefa06d6c4bdacecb4657a3723027b0) and [http://golearnleicestershire.ac.uk/](https://www.virustotal.com/gui/url/96451d0bfd571f3aa23f72de73510f71dd38ed088a812ffcb051f9e42e6ac530) (0/94 to 0/95 malicious).
  * Educational/course directories: [https://golearnleicestershire.ac.uk/courses/languages/](https://www.virustotal.com/gui/url/eca9d9bac54da794da735f6bbd446d34d06b718a7072f68bba489d1527189354) and [https://golearnleicestershire.ac.uk/online-courses/](https://www.virustotal.com/gui/url/c915ae59c7bf7918e9fa69779057a64c3a39fc2673b1e15ab1e2263201a935ea).
  * Learning centre location pages:
    * [https://golearnleicestershire.ac.uk/learning-centres/](https://www.virustotal.com/gui/url/a9d2eaf15960918009f3fa8ff62415db7c2bdc3993d7ab68e3b78e85252849af)
    * [https://golearnleicestershire.ac.uk/learning-centres/enderby-adult-learning-centre/](https://www.virustotal.com/gui/url/f05e7c879d0561cee633963b1070f05f8650b8898b7084348668c1b10a548e5c)
    * [https://golearnleicestershire.ac.uk/learning-centres/melton-library/](https://www.virustotal.com/gui/url/828a8a9b3a6f511bf8b283394de394946d6c8749ce6013a1a1a56221899f5b58)
    * [https://golearnleicestershire.ac.uk/learning-centres/hinckley-library/](https://www.virustotal.com/gui/url/6bc5f9ed9f85f70e318d79830a332bc6340b4cf8d0a64e20fa28cec0263e128b)
    * [https://golearnleicestershire.ac.uk/learning-centres/brookvale-groby-learning-campus/](https://www.virustotal.com/gui/url/88265e0ecc4cb0a3b7d011ac249c731299a8b7f4794826695aee73d9c489312e)
  * System URL resource: [690976abe49ae896b6b7d16ebeac2bec0ecd64a0149ea70991dd3aa7a1589a10](https://www.virustotal.com/gui/url/690976abe49ae896b6b7d16ebeac2bec0ecd64a0149ea70991dd3aa7a1589a10) (Undetected).

### 2. Highfields Centre ([highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk))
* **Status**: 0/91 Malicious Detections.
* **Network Infrastructure**: Currently points to IP [92.205.179.137](https://www.virustotal.com/gui/ip-address/92.205.179.137) (resolution recorded 2024-01-07), with legacy resolutions at [37.122.210.168](https://www.virustotal.com/gui/ip-address/37.122.210.168), [37.122.211.78](https://www.virustotal.com/gui/ip-address/37.122.211.78), and [46.32.235.134](https://www.virustotal.com/gui/ip-address/46.32.235.134).
* **Associated Endpoints**:
  * Main site links: [https://highfieldscentre.ac.uk/](https://www.virustotal.com/gui/url/188fa32a6d40db83f07a399841b8a0bc23ab94c87ce022773354cf1a3ccfa075) and [http://highfieldscentre.ac.uk/](https://www.virustotal.com/gui/url/ff3e0143224b5178e72825b26da99acdee33bb864a1a463740e88e0bd5091b62) (0/96 to 0/97 malicious).
  * Public community portals:
    * [https://highfieldscentre.ac.uk/news/](https://www.virustotal.com/gui/url/551a302ac0aa152e1300afdd9e5c838e70bb76976244081e380d6f2e14bfde95)
    * [https://highfieldscentre.ac.uk/youth/](https://www.virustotal.com/gui/url/9a8fbc8ac8f3c2d07bd3889b3c0f0bdd1b737569ce8960f79c9300c1ca031f78)
    * [https://highfieldscentre.ac.uk/about-us/](https://www.virustotal.com/gui/url/c0291eaa87af0f9f345540d718b4f1b1d031cdf9b0c2ec2e044aab91060015ad)
    * [https://highfieldscentre.ac.uk/contact-us/](https://www.virustotal.com/gui/url/6d113eb4a3eb3a61aa0bd9ab991edfaf1522072b569419a0c96f839099456939)
    * [https://highfieldscentre.ac.uk/sports/fitness-suite/](https://www.virustotal.com/gui/url/41c93444ddffaf8335c35a305ff9ee1efd3f1ddc599a6fe66e8cd9991be681ca)
    * [https://highfieldscentre.ac.uk/community-venue-hire/gardner-lounge/](https://www.virustotal.com/gui/url/024a5cafc0d9f68a9f91cf010b095917f635d7487b952a0b3134602ca054c1ff)
  * Public PDF Document: [https://highfieldscentre.ac.uk/wp-content/uploads/2022/08/Annual-Report-2019.pdf](https://www.virustotal.com/gui/url/cfef19a5d2aea8531bf1cde838e22f4ed99ea217a492f3765745ade22a828210) (Verdict: 0/96 malicious).
  * Resource URL artifact: [6a6e5e44d7f524d7e2388772173de587a05f7cd64fe3f6d474ae5b6cad36c390](https://www.virustotal.com/gui/url/6a6e5e44d7f524d7e2388772173de587a05f7cd64fe3f6d474ae5b6cad36c390) (Undetected).

### 3. Leicestershire Adult Learning Service ([leics-als.ac.uk](https://www.virustotal.com/gui/domain/leics-als.ac.uk))
* **Status**: 0/91 Malicious Detections.
* **Subdomain**: [www.leics-als.ac.uk](https://www.virustotal.com/gui/domain/www.leics-als.ac.uk).
* **Associated Endpoints**:
  * HTTP/HTTPS Web entry points:
    * [https://leics-als.ac.uk/](https://www.virustotal.com/gui/url/02b9d6477cd723a52fbcac92eb0fc1bfc2542d0512207653db7263e921b5bb0d)
    * [http://leics-als.ac.uk/](https://www.virustotal.com/gui/url/ad196307734c497314537a1ca7b7127137f30e1f9118cb2854006e8fca150aac)
    * [https://www.leics-als.ac.uk/](https://www.virustotal.com/gui/url/f8f788fe7ea59b69ba9e4dbab32fd4e8653be6a70a03bdc75df6b87a91aff799)
    * [http://www.leics-als.ac.uk/](https://www.virustotal.com/gui/url/caa164afa63c9a554507b7ffe9928cdfc26ca9881aeb6e2a47d518647d6d0be4)
  * All URL queries consistently returned 0/92 to 0/97 malicious verdicts across vendors.

---

## Target (DOMAIN): [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://golearnleicestershire.ac.uk/learning-centres/](https://www.virustotal.com/gui/url/a9d2eaf15960918009f3fa8ff62415db7c2bdc3993d7ab68e3b78e85252849af) *(Verdict: 0/93 malicious)*
  - [https://golearnleicestershire.ac.uk/learning-centres/enderby-adult-learning-centre/](https://www.virustotal.com/gui/url/f05e7c879d0561cee633963b1070f05f8650b8898b7084348668c1b10a548e5c) *(Verdict: 0/94 malicious)*
  - [http://golearnleicestershire.ac.uk/](https://www.virustotal.com/gui/url/96451d0bfd571f3aa23f72de73510f71dd38ed088a812ffcb051f9e42e6ac530) *(Verdict: 0/94 malicious)*
  - [690976abe49ae896b6b7d16ebeac2bec0ecd64a0149ea70991dd3aa7a1589a10](https://www.virustotal.com/gui/url/690976abe49ae896b6b7d16ebeac2bec0ecd64a0149ea70991dd3aa7a1589a10) *(Verdict: Undetected)*
  - [https://golearnleicestershire.ac.uk/](https://www.virustotal.com/gui/url/c47bc64711d150d87f6c3ba0fcba69ddbaefa06d6c4bdacecb4657a3723027b0) *(Verdict: 0/95 malicious)*
  - [https://golearnleicestershire.ac.uk/courses/languages/](https://www.virustotal.com/gui/url/eca9d9bac54da794da735f6bbd446d34d06b718a7072f68bba489d1527189354) *(Verdict: 0/96 malicious)*
  - [https://golearnleicestershire.ac.uk/learning-centres/melton-library/](https://www.virustotal.com/gui/url/828a8a9b3a6f511bf8b283394de394946d6c8749ce6013a1a1a56221899f5b58) *(Verdict: 0/96 malicious)*
  - [https://golearnleicestershire.ac.uk/learning-centres/hinckley-library/](https://www.virustotal.com/gui/url/6bc5f9ed9f85f70e318d79830a332bc6340b4cf8d0a64e20fa28cec0263e128b) *(Verdict: 0/95 malicious)*
  - [https://golearnleicestershire.ac.uk/online-courses/](https://www.virustotal.com/gui/url/c915ae59c7bf7918e9fa69779057a64c3a39fc2673b1e15ab1e2263201a935ea) *(Verdict: 0/90 malicious)*
  - [https://golearnleicestershire.ac.uk/learning-centres/brookvale-groby-learning-campus/](https://www.virustotal.com/gui/url/88265e0ecc4cb0a3b7d011ac249c731299a8b7f4794826695aee73d9c489312e) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [213.205.148.125](https://www.virustotal.com/gui/ip-address/213.205.148.125) *(Date: 2023-07-03)*
- **Subdomains**:
  - [golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/golearnleicestershire.ac.uk)
  - [www.golearnleicestershire.ac.uk](https://www.virustotal.com/gui/domain/www.golearnleicestershire.ac.uk)
---
## Target (DOMAIN): [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d](https://www.virustotal.com/gui/file/de7b8b4167cb6872199f3527988badf3236c4f5345f416de3b6f1ddf8e913c1d) (Type: FILE)
  - [2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d](https://www.virustotal.com/gui/file/2b6319aeea95cb36de2dac3e545416b95965929697aeb8972c9d839cdbb4132d) (Type: FILE)
  - [e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce](https://www.virustotal.com/gui/file/e396cc391d37f8666b6d92a65a4a34b84f34e584db2c2357ec5ba832624ff5ce) (Type: FILE)
  - [6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a](https://www.virustotal.com/gui/file/6891c08b293643d5782bc773fc606eafb080fc33eb216051a41f8845032a628a) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://highfieldscentre.ac.uk/news/](https://www.virustotal.com/gui/url/551a302ac0aa152e1300afdd9e5c838e70bb76976244081e380d6f2e14bfde95) *(Verdict: 0/97 malicious)*
  - [http://highfieldscentre.ac.uk/](https://www.virustotal.com/gui/url/ff3e0143224b5178e72825b26da99acdee33bb864a1a463740e88e0bd5091b62) *(Verdict: 0/97 malicious)*
  - [https://highfieldscentre.ac.uk/youth/](https://www.virustotal.com/gui/url/9a8fbc8ac8f3c2d07bd3889b3c0f0bdd1b737569ce8960f79c9300c1ca031f78) *(Verdict: 0/96 malicious)*
  - [https://highfieldscentre.ac.uk/wp-content/uploads/2022/08/Annual-Report-2019.pdf](https://www.virustotal.com/gui/url/cfef19a5d2aea8531bf1cde838e22f4ed99ea217a492f3765745ade22a828210) *(Verdict: 0/96 malicious)*
  - [https://highfieldscentre.ac.uk/](https://www.virustotal.com/gui/url/188fa32a6d40db83f07a399841b8a0bc23ab94c87ce022773354cf1a3ccfa075) *(Verdict: 0/96 malicious)*
  - [https://highfieldscentre.ac.uk/community-venue-hire/gardner-lounge/](https://www.virustotal.com/gui/url/024a5cafc0d9f68a9f91cf010b095917f635d7487b952a0b3134602ca054c1ff) *(Verdict: 0/91 malicious)*
  - [6a6e5e44d7f524d7e2388772173de587a05f7cd64fe3f6d474ae5b6cad36c390](https://www.virustotal.com/gui/url/6a6e5e44d7f524d7e2388772173de587a05f7cd64fe3f6d474ae5b6cad36c390) *(Verdict: Undetected)*
  - [https://highfieldscentre.ac.uk/contact-us/](https://www.virustotal.com/gui/url/6d113eb4a3eb3a61aa0bd9ab991edfaf1522072b569419a0c96f839099456939) *(Verdict: 0/93 malicious)*
  - [https://highfieldscentre.ac.uk/sports/fitness-suite/](https://www.virustotal.com/gui/url/41c93444ddffaf8335c35a305ff9ee1efd3f1ddc599a6fe66e8cd9991be681ca) *(Verdict: 0/93 malicious)*
  - [https://highfieldscentre.ac.uk/about-us/](https://www.virustotal.com/gui/url/c0291eaa87af0f9f345540d718b4f1b1d031cdf9b0c2ec2e044aab91060015ad) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [92.205.179.137](https://www.virustotal.com/gui/ip-address/92.205.179.137) *(Date: 2024-01-07)*
  - [37.122.210.168](https://www.virustotal.com/gui/ip-address/37.122.210.168) *(Date: 2022-05-12)*
  - [37.122.211.78](https://www.virustotal.com/gui/ip-address/37.122.211.78) *(Date: 2019-11-05)*
  - [46.32.235.134](https://www.virustotal.com/gui/ip-address/46.32.235.134) *(Date: 2015-02-19)*
- **Subdomains**:
  - [dev.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/dev.highfieldscentre.ac.uk)
  - [ftp.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ftp.highfieldscentre.ac.uk)
  - [ns1.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ns1.highfieldscentre.ac.uk)
  - [ns2.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/ns2.highfieldscentre.ac.uk)
  - [www.highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/www.highfieldscentre.ac.uk)
  - [highfieldscentre.ac.uk](https://www.virustotal.com/gui/domain/highfieldscentre.ac.uk)
---
## Target (DOMAIN): [leics-als.ac.uk](https://www.virustotal.com/gui/domain/leics-als.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://leics-als.ac.uk/](https://www.virustotal.com/gui/url/02b9d6477cd723a52fbcac92eb0fc1bfc2542d0512207653db7263e921b5bb0d) *(Verdict: 0/92 malicious)*
  - [http://www.leics-als.ac.uk/](https://www.virustotal.com/gui/url/caa164afa63c9a554507b7ffe9928cdfc26ca9881aeb6e2a47d518647d6d0be4) *(Verdict: 0/92 malicious)*
  - [http://leics-als.ac.uk/](https://www.virustotal.com/gui/url/ad196307734c497314537a1ca7b7127137f30e1f9118cb2854006e8fca150aac) *(Verdict: 0/92 malicious)*
  - [https://www.leics-als.ac.uk/](https://www.virustotal.com/gui/url/f8f788fe7ea59b69ba9e4dbab32fd4e8653be6a70a03bdc75df6b87a91aff799) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [www.leics-als.ac.uk](https://www.virustotal.com/gui/domain/www.leics-als.ac.uk)
---