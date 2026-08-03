# GTI Analysis Report
Generated on: 2026-07-31 12:57:44


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Assessment:** July 31, 2026  
**Data Source:** Global Threat Intelligence (GTI) / VirusTotal Intelligence  

---

## I. Executive Summary

A comprehensive threat intelligence review was performed on the aggregated telemetry associated with targeted educational web infrastructure related to Chesterfield College. The target assets evaluated in this dataset include the domains [cfldcol.ac.uk](https://www.virustotal.com/gui/domain/cfldcol.ac.uk), [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk), [chesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chesterfieldcollegegroup.ac.uk), and [thechesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/thechesterfieldcollegegroup.ac.uk).

Across all target domains, communicating infrastructure, resolved IP addresses, and associated binary files, security vendor consensus is unanimously **UNDETECTED** (0 flagged vendor verdicts out of up to 97 security vendors per endpoint). The assessment severity across all evaluated nodes is determined to be **NONE**.

Key structural observations from the dataset reveal legitimate organizational operations, including subdomains for internal educational platforms (e.g., [ebis.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/ebis.chesterfield.ac.uk), [powerbi.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/powerbi.chesterfield.ac.uk)), identity and authentication infrastructure ([eduroam-radius-prod-1.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/eduroam-radius-prod-1.chesterfield.ac.uk)), and official mobile application packages ([com.cc.ENM.college.apk (cc2fa21c19c0...)](https://www.virustotal.com/gui/file/cc2fa21c19c0fd77b0f9336e14a3329d81b98b1fe7ebc1e7c2986f013cc52baa) and [com.iconicmobile.chesterfield.apk (d4c7b929cd05...)](https://www.virustotal.com/gui/file/d4c7b929cd0589285da9de4b4433bf9092318a7a522fdd8e78aea97c18ea0c28)). Currently, there are no active threat vectors, domain hijacking indicators, or malicious payloads associated with these assets.

---

## II. Threat Actors and Campaigns

A deep-dive analysis of the provided threat telemetry indicates **no linked Threat Actors or active Threat Campaigns** associated with [cfldcol.ac.uk](https://www.virustotal.com/gui/domain/cfldcol.ac.uk), [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk), [chesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chesterfieldcollegegroup.ac.uk), or [thechesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/thechesterfieldcollegegroup.ac.uk).

- **Advanced Persistent Threat (APT) Analysis:** No malicious command-and-control (C2) activity, waterholing, or infrastructure overlap with known APT groups has been identified.
- **Campaign Mapping:** Telemetry shows standard educational and administrative services without suspicious domain registration patterns, typosquatting clusters, or phishing kit hosting signatures.

---

## III. Actionable Summary

Although no active threats were identified, organizations must maintain proactive security hygiene and monitoring posture for legitimate web assets and associated infrastructure.

### Prioritized Remediation & Defense Steps

1. **Continuous Infrastructure Monitoring:** Maintain automated domain name monitoring for [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk) and related subdomains to detect unauthorized subdomains or DNS modifications.
2. **Mobile Application Integrity:** Implement software code signing checks and distribution store verification for mobile packages like [com.cc.ENM.college.apk (cc2fa21c19c0...)](https://www.virustotal.com/gui/file/cc2fa21c19c0fd77b0f9336e14a3329d81b98b1fe7ebc1e7c2986f013cc52baa) and [com.iconicmobile.chesterfield.apk (d4c7b929cd05...)](https://www.virustotal.com/gui/file/d4c7b929cd0589285da9de4b4433bf9092318a7a522fdd8e78aea97c18ea0c28) to prevent third-party tampering or impersonation.
3. **Internal Subdomain Hardening:** Ensure internal management subdomains such as [crdrasmgmt.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/crdrasmgmt.chesterfield.ac.uk) and [sbc1-dc1-prod.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sbc1-dc1-prod.chesterfield.ac.uk) are protected via strict IP access control lists (ACLs) and administrative Multi-Factor Authentication (MFA).

### Proactive YARA Detection Rule

Since no malicious binaries were present in the analysis, the following proactive YARA rule is provided to monitor and verify binaries or Android APK packages purporting to belong to Chesterfield College infrastructure.

```yara
rule Proactive_Chesterfield_Mobile_Package_Audit {
    meta:
        description = "Proactive detection rule for Android APK packages and binaries associated with Chesterfield College infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $pkg_1 = "com.cc.ENM.college" ascii wide
        $pkg_2 = "com.iconicmobile.chesterfield" ascii wide
        $domain_1 = "chesterfield.ac.uk" ascii wide
        $domain_2 = "chesterfieldcollegegroup.ac.uk" ascii wide
    condition:
        uint32(0) == 0x04034b50 and (any of ($pkg_*) or any of ($domain_*))
}
```

### Network Blocklist Candidates

> **Note:** Zero IPs or domains evaluated in this report were flagged as malicious. Blocklisting these infrastructure elements is **NOT RECOMMENDED** as it would disrupt legitimate operations. However, these IPs are cataloged here for organizational allowlisting and monitoring.

* **Target Domains (Allowlist Candidates):**
  - [cfldcol.ac.uk](https://www.virustotal.com/gui/domain/cfldcol.ac.uk)
  - [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk)
  - [chesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chesterfieldcollegegroup.ac.uk)
  - [thechesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/thechesterfieldcollegegroup.ac.uk)

* **Associated IP Addresses:**
  - [104.21.30.32](https://www.virustotal.com/gui/ip-address/104.21.30.32) (Cloudflare Infra)
  - [172.67.150.117](https://www.virustotal.com/gui/ip-address/172.67.150.117) (Cloudflare Infra)
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) (Cloudflare Infra)
  - [194.82.143.141](https://www.virustotal.com/gui/ip-address/194.82.143.141) (JANET Academic Network)

---

## IV. Key Threats Identified

A structured categorization of threats based on severity analysis:

### 1. Critical Severity Threats
* **None Identified:** No critical vulnerabilities, exploit payloads, or automated execution mechanisms were detected.

### 2. High Severity Threats
* **None Identified:** No ransomware, remote access trojans (RATs), credential harvesters, or active C2 communications were detected across the dataset.

### 3. Medium Severity Threats
* **None Identified:** No suspicious scripts, potentially unwanted applications (PUAs), or unverified redirectors were present.

### 4. Low Severity Threats
* **None Identified:** All vendor detection ratios across files, URLs, and network entities yielded 0 positive detections.

---

## V. Undetected/Benign Observations

This section details all evaluated files, network infrastructure, and subdomains confirmed to be undetected/benign within the threat intelligence telemetry.

### 1. Communicating Files and Applications

All evaluated files communicating with [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk) show zero security vendor detections:

- [com.cc.ENM.college.apk (cc2fa21c19c0...)](https://www.virustotal.com/gui/file/cc2fa21c19c0fd77b0f9336e14a3329d81b98b1fe7ebc1e7c2986f013cc52baa) *(Verdict: 0/66 malicious)*: Official Android application package for college management/services.
- [com.iconicmobile.chesterfield.apk (d4c7b929cd05...)](https://www.virustotal.com/gui/file/d4c7b929cd0589285da9de4b4433bf9092318a7a522fdd8e78aea97c18ea0c28) *(Verdict: 0/75 malicious)*: Mobile application for Chesterfield College students/staff.
- [130080fcfe25 (130080fcfe25...)](https://www.virustotal.com/gui/file/130080fcfe2563c222d75579806fc7deeeb3b6fc18acbca219dd2a7fd33c68c0) *(Verdict: 0/72 malicious)*: Undetected binary asset.
- [b09c25539f5f (b09c25539f5f...)](https://www.virustotal.com/gui/file/b09c25539f5f5cfc38aad1dcfd23f6e8b12258907697c7436c2075e43c63ee8e) *(Verdict: 0/70 malicious)*: Undetected binary asset.
- [b3a3b508768b (b3a3b508768b...)](https://www.virustotal.com/gui/file/b3a3b508768be0e25198937902b9fac783c10a759f1530d709a355325d8f9b79) *(Verdict: 0/72 malicious)*: Undetected binary asset.
- [d630473721df (d630473721df...)](https://www.virustotal.com/gui/file/d630473721dfae6a8ee681c539bcab263c2f6f49b7c450424d8a04878d6ad983) *(Verdict: 0/72 malicious)*: Undetected binary asset.
- [e5ed92e98d12 (e5ed92e98d12...)](https://www.virustotal.com/gui/file/e5ed92e98d120c33366e2b118da1a26a1df4926f503124af6e7b4859d18779e3) *(Verdict: 0/75 malicious)*: Undetected binary asset.

### 2. Communicating URLs and Web Endpoints

The following URLs were analyzed and confirmed clean across security engines:

- [https://chesterfield.ac.uk/](https://www.virustotal.com/gui/url/8feb067e9da4dd1d8a5987970f6dabe57868e9cbca04b154c2ec6a04c7f7acba) *(Verdict: 0/92)*
- [http://www.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/5609df4e01d1debc7ff983d167fdb4bcdb690bd6101327b8fd3aac8d2c6f573b) *(Verdict: 0/92)*
- [http://chesterfield.ac.uk/](https://www.virustotal.com/gui/url/87d8557d0886558224f27423599a3700df209c8b8f5f687b36d3b4931439fbd1) *(Verdict: 0/92)*
- [https://www.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/0cde1afc6873bb9e2c5198088b1b47265f9f343d5fa1dd97a658e90fc5a2753e) *(Verdict: 0/91)*
- [https://ebsontrackprospect.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/14af744c78b3f356cffe238131a397efee2dca97c6f5c3ee91aed8dfbd7b0200) *(Verdict: 0/91)*
- [https://sprs.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/9f1c61a42e4df5a7cc788e038667371c30aa3f78e915dd9a809dc063dd824832) *(Verdict: 0/97)*
- [https://intranet.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/e48a5469f38136ecffa870f7cf6e503c28fa92984fc7d663bc06a8251cc777e9) *(Verdict: 0/97)*
- [380fe852d90dcb81d99d6591554582017d074e8ec8f60eb49e96fbf4f7234796](https://www.virustotal.com/gui/url/380fe852d90dcb81d99d6591554582017d074e8ec8f60eb49e96fbf4f7234796) *(Verdict: Undetected)*
- [http://chesterfieldcollegegroup.ac.uk/](https://www.virustotal.com/gui/url/4a8a8e6b77a0ca4538d6df844695cfbbb72014b6ae126b1f2838f6fe3ac90c7a) *(Verdict: 0/93)*

### 3. Identified Infrastructure and Subdomains

The domain structure maps cleanly to legitimate UK higher education operations:

- **Authentication & Network Services:** [eduroam-radius-prod-1.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/eduroam-radius-prod-1.chesterfield.ac.uk), [eduroam-radius-prod-2.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/eduroam-radius-prod-2.chesterfield.ac.uk), [dns3.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/dns3.chesterfield.ac.uk)
- **Administrative & Business Intelligence:** [ebis.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/ebis.chesterfield.ac.uk), [people.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/people.chesterfield.ac.uk), [powerbi.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/powerbi.chesterfield.ac.uk), [noticeboard.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/noticeboard.chesterfield.ac.uk)
- **Infrastructure & Monitoring:** [sbc1-dc1-prod.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sbc1-dc1-prod.chesterfield.ac.uk), [sbc2-dc2-prod.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sbc2-dc2-prod.chesterfield.ac.uk), [web-app-svr1.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/web-app-svr1.chesterfield.ac.uk), [crdrasmgmt.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/crdrasmgmt.chesterfield.ac.uk), [sentry.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sentry.chesterfield.ac.uk), [dyn.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/dyn.chesterfield.ac.uk), [mbg.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/mbg.chesterfield.ac.uk)

---

## Target (DOMAIN): [cfldcol.ac.uk](https://www.virustotal.com/gui/domain/cfldcol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://chesterfield.ac.uk/](https://www.virustotal.com/gui/url/8feb067e9da4dd1d8a5987970f6dabe57868e9cbca04b154c2ec6a04c7f7acba) *(Verdict: 0/92 malicious)*
  - [http://www.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/5609df4e01d1debc7ff983d167fdb4bcdb690bd6101327b8fd3aac8d2c6f573b) *(Verdict: 0/92 malicious)*
  - [http://chesterfield.ac.uk/](https://www.virustotal.com/gui/url/87d8557d0886558224f27423599a3700df209c8b8f5f687b36d3b4931439fbd1) *(Verdict: 0/92 malicious)*
  - [https://www.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/0cde1afc6873bb9e2c5198088b1b47265f9f343d5fa1dd97a658e90fc5a2753e) *(Verdict: 0/91 malicious)*
  - [https://ebsontrackprospect.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/14af744c78b3f356cffe238131a397efee2dca97c6f5c3ee91aed8dfbd7b0200) *(Verdict: 0/91 malicious)*
  - [https://sprs.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/9f1c61a42e4df5a7cc788e038667371c30aa3f78e915dd9a809dc063dd824832) *(Verdict: 0/97 malicious)*
  - [https://intranet.chesterfield.ac.uk/](https://www.virustotal.com/gui/url/e48a5469f38136ecffa870f7cf6e503c28fa92984fc7d663bc06a8251cc777e9) *(Verdict: 0/97 malicious)*
  - [380fe852d90dcb81d99d6591554582017d074e8ec8f60eb49e96fbf4f7234796](https://www.virustotal.com/gui/url/380fe852d90dcb81d99d6591554582017d074e8ec8f60eb49e96fbf4f7234796) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [130080fcfe25 (130080fcfe25...)](https://www.virustotal.com/gui/file/130080fcfe2563c222d75579806fc7deeeb3b6fc18acbca219dd2a7fd33c68c0) *(Verdict: 0/72 malicious)*
  - [b09c25539f5f (b09c25539f5f...)](https://www.virustotal.com/gui/file/b09c25539f5f5cfc38aad1dcfd23f6e8b12258907697c7436c2075e43c63ee8e) *(Verdict: 0/70 malicious)*
  - [b3a3b508768b (b3a3b508768b...)](https://www.virustotal.com/gui/file/b3a3b508768be0e25198937902b9fac783c10a759f1530d709a355325d8f9b79) *(Verdict: 0/72 malicious)*
  - [com.cc.ENM.college.apk (cc2fa21c19c0...)](https://www.virustotal.com/gui/file/cc2fa21c19c0fd77b0f9336e14a3329d81b98b1fe7ebc1e7c2986f013cc52baa) *(Verdict: 0/66 malicious)*
  - [com.iconicmobile.chesterfield.apk (d4c7b929cd05...)](https://www.virustotal.com/gui/file/d4c7b929cd0589285da9de4b4433bf9092318a7a522fdd8e78aea97c18ea0c28) *(Verdict: 0/75 malicious)*
  - [d630473721df (d630473721df...)](https://www.virustotal.com/gui/file/d630473721dfae6a8ee681c539bcab263c2f6f49b7c450424d8a04878d6ad983) *(Verdict: 0/72 malicious)*
  - [e5ed92e98d12 (e5ed92e98d12...)](https://www.virustotal.com/gui/file/e5ed92e98d120c33366e2b118da1a26a1df4926f503124af6e7b4859d18779e3) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.30.32](https://www.virustotal.com/gui/ip-address/104.21.30.32) *(Date: 2026-03-20)*
  - [172.67.150.117](https://www.virustotal.com/gui/ip-address/172.67.150.117) *(Date: 2026-03-04)*
  - [162.159.134.42](https://www.virustotal.com/gui/ip-address/162.159.134.42) *(Date: 2024-09-09)*
- **Subdomains**:
  - [ebis.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/ebis.chesterfield.ac.uk)
  - [eduroam-radius-prod-1.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/eduroam-radius-prod-1.chesterfield.ac.uk)
  - [people.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/people.chesterfield.ac.uk)
  - [eduroam-radius-prod-2.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/eduroam-radius-prod-2.chesterfield.ac.uk)
  - [chesterfield.ac.uk](https://www.virustotal.com/gui/domain/chesterfield.ac.uk)
  - [sbc2-dc2-prod.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sbc2-dc2-prod.chesterfield.ac.uk)
  - [sbc1-dc1-prod.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sbc1-dc1-prod.chesterfield.ac.uk)
  - [dyn.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/dyn.chesterfield.ac.uk)
  - [web-app-svr1.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/web-app-svr1.chesterfield.ac.uk)
  - [dns3.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/dns3.chesterfield.ac.uk)
  - [noticeboard.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/noticeboard.chesterfield.ac.uk)
  - [mbg.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/mbg.chesterfield.ac.uk)
  - [crdrasmgmt.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/crdrasmgmt.chesterfield.ac.uk)
  - [powerbi.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/powerbi.chesterfield.ac.uk)
  - [sentry.chesterfield.ac.uk](https://www.virustotal.com/gui/domain/sentry.chesterfield.ac.uk)
---
## Target (DOMAIN): [chesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/chesterfieldcollegegroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://chesterfieldcollegegroup.ac.uk/](https://www.virustotal.com/gui/url/4a8a8e6b77a0ca4538d6df844695cfbbb72014b6ae126b1f2838f6fe3ac90c7a) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [194.82.143.141](https://www.virustotal.com/gui/ip-address/194.82.143.141) *(Date: 2022-01-23)*
---
## Target (DOMAIN): [thechesterfieldcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/thechesterfieldcollegegroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.82.143.141](https://www.virustotal.com/gui/ip-address/194.82.143.141) *(Date: 2020-09-30)*
---