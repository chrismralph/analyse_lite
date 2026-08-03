# GTI Analysis Report
Generated on: 2026-07-31 13:20:35


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Analysis

## I. Executive Summary

A thorough threat intelligence review was conducted on aggregated Global Threat Intelligence (GTI) data targeting 16 UK higher education and scientific research domain assets (`.ac.uk`). Overall, the examined infrastructure displays a clean security posture, with all 16 target domains returning an assessment verdict of **UNDETECTED** (0/91 security vendor flags). 

Key findings from the aggregated telemetry include:
* **Minimal Malicious Presence**: None of the primary domains evaluated currently resolve as malicious or host active command-and-control (C2) infrastructure according to global vendor consensus.
* **Low-Severity Mobile Artifact**: A single Android package file, `/media/froike/My Passport/ben_train/com.nursing.news.uk.apk` ([f09c809fdfa8...](https://www.virustotal.com/gui/file/f09c809fdfa8a82ac1a66ec1b67c880ecadf2861479b12727c80b49ec61d839d)), demonstrated communication with [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk) and flagged on 1/75 security engines (Low/Suspicious).
* **Correlated Favicon Assets**: Infrastructure correlated with [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk) shares identical favicon hashes with three specific file objects ([b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)), which represent potential targets for identity tracking or lookalike benchmarking.

The overall risk profile for these academic entities is low. However, continuous monitoring of communicating third-party endpoints and mobile applications interacting with enterprise networks is recommended.

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed, **no specific Threat Actors or named cyber espionage/crime campaigns** have been identified or explicitly attributed to these targets.

While academic and medical research institutions (such as the Medical Research Council network via [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk) and [mrclmb.ac.uk](https://www.virustotal.com/gui/domain/mrclmb.ac.uk)) are historically high-value targets for intellectual property theft and credential harvesting by state-sponsored actors, current telemetry reflects clean infrastructure without indicators of targeted persistent intrusion or active compromise.

---

## III. Actionable Summary

### Prioritized Remediation & Mitigation Steps
1. **Endpoint & Mobile Fleet Monitoring**: Audit enterprise-managed mobile devices for unapproved application packages, specifically focusing on unauthorized news or niche portal APKs like [f09c809fdfa8...](https://www.virustotal.com/gui/file/f09c809fdfa8a82ac1a66ec1b67c880ecadf2861479b12727c80b49ec61d839d). Enforce Mobile Device Management (MDM) policies restricting third-party APK installations.
2. **Favicon & Brand Impersonation Tracking**: Monitor for external domains sharing identical web assets or favicons linked to [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk) (hashes [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7), [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1), and [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)) to prevent phishing or credential harvesting campaigns targeting academic personnel.
3. **Subdomain Infrastructure hygiene**: Regularly review exposed subdomains across multi-tenant environments such as [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk) (e.g., [testportal.mrc.ac.uk](https://www.virustotal.com/gui/domain/testportal.mrc.ac.uk), [stage.mrc.ac.uk](https://www.virustotal.com/gui/domain/stage.mrc.ac.uk)) to ensure staging and development portals do not expose sensitive internal data.

### Draft YARA Detection Rules

```yara
rule Android_Nursing_News_APK_Detection {
    meta:
        description = "Detects suspicious Android application package com.nursing.news.uk observed contacting academic domain assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
        reference_hash = "f09c809fdfa8a82ac1a66ec1b67c880ecadf2861479b12727c80b49ec61d839d"
    strings:
        $zip_header = { 50 4B 03 04 }
        $pkg_id = "com.nursing.news.uk" ascii wide
        $manifest = "AndroidManifest.xml" ascii wide
    condition:
        $zip_header at 0 and $pkg_id and $manifest
}
```

### Network Blocklist / Monitoring Candidates
Although primary domains are clean, security operations centers (SOC) should log and monitor the following associated infrastructure elements for potential anomalous activity:
* **Suspicious File Contact Endpoint**: Network traffic referencing [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk) originated from third-party mobile context [f09c809fdfa8...](https://www.virustotal.com/gui/file/f09c809fdfa8a82ac1a66ec1b67c880ecadf2861479b12727c80b49ec61d839d).
* **Monitoring Ranges**: Historical resolutions such as [78.136.15.58](https://www.virustotal.com/gui/ip-address/78.136.15.58) (associated with [dna-network.ac.uk](https://www.virustotal.com/gui/domain/dna-network.ac.uk)), [129.215.10.97](https://www.virustotal.com/gui/ip-address/129.215.10.97) (associated with [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk)), and [131.111.85.1](https://www.virustotal.com/gui/ip-address/131.111.85.1) (associated with [mrclmb.ac.uk](https://www.virustotal.com/gui/domain/mrclmb.ac.uk)) should be verified against enterprise routing tables.

---

## IV. Key Threats Identified

### High / Critical Severity
* *No critical or high-severity threat files, malicious payloads, or C2 domains were identified in the telemetry provided.*

### Medium Severity
* *No medium-severity threat files or malicious infrastructure observed.*

### Low / Suspicious Severity

* **Mobile Application File**:
  * **File Name / Path**: `/media/froike/My Passport/ben_train/com.nursing.news.uk.apk`
  * **File Hash**: [f09c809fdfa8...](https://www.virustotal.com/gui/file/f09c809fdfa8a82ac1a66ec1b67c880ecadf2861479b12727c80b49ec61d839d)
  * **Verdict**: 1/75 vendor flags (SUSPICIOUS)
  * **Communicating Infrastructure**: [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk)
  * **Analysis**: This file is an Android application package (`com.nursing.news.uk`). The single detection ratio indicates a likely false positive or low-risk unwanted application (PUA). However, its association with local training repositories (`ben_train`) and active network requests to academic medical research infrastructure indicates potential telemetry collected during security research or dataset gathering.

---

## V. Undetected/Benign Observations

### 1. Primary Academic Domains Analyzed (Verdict: UNDETECTED - 0/91)
The following domains were analyzed and confirmed clean with zero vendor flags across global security providers:
* [agenet.ac.uk](https://www.virustotal.com/gui/domain/agenet.ac.uk)
* [bioinf.ac.uk](https://www.virustotal.com/gui/domain/bioinf.ac.uk)
* [bioinfo.ac.uk](https://www.virustotal.com/gui/domain/bioinfo.ac.uk)
* [bioinformatics.ac.uk](https://www.virustotal.com/gui/domain/bioinformatics.ac.uk)
* [cbpar.ac.uk](https://www.virustotal.com/gui/domain/cbpar.ac.uk)
* [ccp11.ac.uk](https://www.virustotal.com/gui/domain/ccp11.ac.uk)
* [chipscohort.ac.uk](https://www.virustotal.com/gui/domain/chipscohort.ac.uk) (Subdomain: [www.chipscohort.ac.uk](https://www.virustotal.com/gui/domain/www.chipscohort.ac.uk))
* [ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/ct-toolkit.ac.uk) (Subdomain: [www.ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/www.ct-toolkit.ac.uk))
* [cttoolkit.ac.uk](https://www.virustotal.com/gui/domain/cttoolkit.ac.uk) (Subdomain: [www.cttoolkit.ac.uk](https://www.virustotal.com/gui/domain/www.cttoolkit.ac.uk))
* [dna-network.ac.uk](https://www.virustotal.com/gui/domain/dna-network.ac.uk)
* [dt-toolkit.ac.uk](https://www.virustotal.com/gui/domain/dt-toolkit.ac.uk) (Subdomain: [www.dt-toolkit.ac.uk](https://www.virustotal.com/gui/domain/www.dt-toolkit.ac.uk))
* [igmm.ac.uk](https://www.virustotal.com/gui/domain/igmm.ac.uk) (Subdomains: [ftp.igmm.ac.uk](https://www.virustotal.com/gui/domain/ftp.igmm.ac.uk), [wikilocal.igmm.ac.uk](https://www.virustotal.com/gui/domain/wikilocal.igmm.ac.uk), [dns1.igmm.ac.uk](https://www.virustotal.com/gui/domain/dns1.igmm.ac.uk), [www.igmm.ac.uk](https://www.virustotal.com/gui/domain/www.igmm.ac.uk))
* [lmb.ac.uk](https://www.virustotal.com/gui/domain/lmb.ac.uk)
* [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk)
* [mrclmb.ac.uk](https://www.virustotal.com/gui/domain/mrclmb.ac.uk)
* [nc3rs.ac.uk](https://www.virustotal.com/gui/domain/nc3rs.ac.uk)
* [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk)
* [ukcmri.ac.uk](https://www.virustotal.com/gui/domain/ukcmri.ac.uk) (Subdomain: [www.ukcmri.ac.uk](https://www.virustotal.com/gui/domain/www.ukcmri.ac.uk))

### 2. Benign File Objects
* **Policy Document**: `MRCpolicyguidanceDataSharingPopPatientStudies_01-00.pdf` ([6a630ba9e51a...](https://www.virustotal.com/gui/file/6a630ba9e51acf9f9f82f86ab60d5c5e5d1c9526d05271344a6a55e1feebf6e9))
  * **Verdict**: 0/71 malicious (BENIGN).
  * **Purpose**: Official Medical Research Council policy guidance document concerning data sharing in population and patient studies. Communicates directly with legitimate infrastructure under [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk).

### 3. Lookalike / Favicon Correlation Objects
The following files share identical site favicon properties with [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk):
* [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
* [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
* [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)
  * **Purpose**: Image/icon assets associated with web layout rendering. No malicious indicators found.

### 4. Communicating Cloud Infrastructure & Resolving IPs
Resolutions associated with these academic domains link directly to standard web hosting and Content Delivery Networks (CDNs), such as AWS CloudFront/EC2 and legitimate JANET (UK academic network) IP blocks:
* **[ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/ct-toolkit.ac.uk)** AWS infrastructure endpoints:
  * [13.35.78.18](https://www.virustotal.com/gui/ip-address/13.35.78.18)
  * [3.168.122.90](https://www.virustotal.com/gui/ip-address/3.168.122.90), [3.168.122.47](https://www.virustotal.com/gui/ip-address/3.168.122.47), [3.168.122.42](https://www.virustotal.com/gui/ip-address/3.168.122.42), [3.168.122.62](https://www.virustotal.com/gui/ip-address/3.168.122.62)
  * [108.138.64.38](https://www.virustotal.com/gui/ip-address/108.138.64.38)
  * [3.162.3.13](https://www.virustotal.com/gui/ip-address/3.162.3.13), [3.162.3.56](https://www.virustotal.com/gui/ip-address/3.162.3.56), [3.162.3.77](https://www.virustotal.com/gui/ip-address/3.162.3.77), [3.162.3.113](https://www.virustotal.com/gui/ip-address/3.162.3.113)
  * [52.84.18.97](https://www.virustotal.com/gui/ip-address/52.84.18.97), [52.84.18.20](https://www.virustotal.com/gui/ip-address/52.84.18.20), [52.84.18.91](https://www.virustotal.com/gui/ip-address/52.84.18.91), [52.84.18.22](https://www.virustotal.com/gui/ip-address/52.84.18.22)
  * [65.8.248.72](https://www.virustotal.com/gui/ip-address/65.8.248.72)
* **[mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk)** institutional network endpoints:
  * [149.155.63.57](https://www.virustotal.com/gui/ip-address/149.155.63.57)
  * [149.155.59.247](https://www.virustotal.com/gui/ip-address/149.155.59.247)
  * [149.155.61.12](https://www.virustotal.com/gui/ip-address/149.155.61.12)
* **Associated Clean URLs**:
  * [ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/ct-toolkit.ac.uk) URLs: [https://www.ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/95e6b0e9105ffbdf8c261f98fc833079b87ed305d680e4d8fcf76dd33a77251c), [https://ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/4254c707b31d0513c90295b6485853117db03eda52018c97cad52a555ae87ae2), [http://www.ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/368c14fd1a265163309362d40760ce02759395a1fb4893717dcbf54cad2b86b3), [http://ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/60658eb8ceb8a82e0ede4986a38ee30944c162db0317220d4a153dcbe317fa08) (0/92 malicious)
  * [lmb.ac.uk](https://www.virustotal.com/gui/domain/lmb.ac.uk) URL: [http://lmb.ac.uk/](https://www.virustotal.com/gui/url/aae2ce4044c64fad0a1ff6b4a85cb0ef48c9ed1c2ef7bcd3d271c240da050110) (0/97 malicious)
  * [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk) URLs: [http://genomics.nimr.mrc.ac.uk/](https://www.virustotal.com/gui/url/4f10919205d9f17370196d43bd1bc9e77db0244af5fe8165e26313530aebad2b), [https://genomics.nimr.mrc.ac.uk/](https://www.virustotal.com/gui/url/cb7f6545dfc7ebb8e6c30aa8a114a35a5125e653c729ff0c56b62c4708db7ae1), [https://insight.mrc.ac.uk/](https://www.virustotal.com/gui/url/da035519cf6f34eba956fbb58f27a76b35cd6a364e321dde17130504d0e0c323), [https://mrc.ac.uk/](https://www.virustotal.com/gui/url/3264020dfa9be633a3b285d1d476e35ce88d074cccf2c7c2a875be4b6c8aa48b), [https://har.mrc.ac.uk/](https://www.virustotal.com/gui/url/bac96640852d236338e04b3c0a5d69a3bd412d6486c0d49a31360b49912402cc), [http://empress.har.mrc.ac.uk/](https://www.virustotal.com/gui/url/6bc7d7a57e6d5b5e8ca3251d58859047c85d9eda71ed5b580a3a03f9b25af462), [http://www.csc.mrc.ac.uk/](https://www.virustotal.com/gui/url/46e028a421be5e13b5c6cdc279394268b8e28415b9e75bb3e5d878436282f82b), [http://www.nshd.mrc.ac.uk/](https://www.virustotal.com/gui/url/75292d085a33554528bc906f498d05a0331d4607418cfd0beeae2908c7dc64b4), [http://europhenome.har.mrc.ac.uk/](https://www.virustotal.com/gui/url/20bfaf8cb6d25760fdec0e05759267244ff37f5311d44290fc24d1391a42cdae), [http://www.bpod.mrc.ac.uk/](https://www.virustotal.com/gui/url/bcaa5411283e743f1e15dd7cd465b7c551bee4cffeeac9e60fb3ef9edd42e211), [http://branding.mrc.ac.uk/](https://www.virustotal.com/gui/url/df6084875a6d1c59ca289a850bd043f5707d96eb9e2c5ef115424d39dc616fe9), [http://www.mrc.ac.uk/](https://www.virustotal.com/gui/url/0680bdf57f834980ae1cff9009c2dfd7470a9f88d22ca12ee1527e123e6c2dca), [http://lms.mrc.ac.uk/](https://www.virustotal.com/gui/url/c9e80a588bb9d69568e81e1efbf37916680339ab5d92c3d847f32e2ba4a6a09d), [http://www.ppu.mrc.ac.uk/](https://www.virustotal.com/gui/url/445ace2d5c9cfe4f26cad230523cb5fd342c0b932cd243b1012cae309af99969), [http://www.ctu.mrc.ac.uk/](https://www.virustotal.com/gui/url/9c13015766c6268976778a64b3665cf60c7b4c3f1b1e74c7ebb0625c8290c1b3) (0/92 malicious)
  * [mrclmb.ac.uk](https://www.virustotal.com/gui/domain/mrclmb.ac.uk) URLs: [https://mrclmb.ac.uk/research-leaders/venki-ramakrishnan/](https://www.virustotal.com/gui/url/4bcf225d653ec3fc65c0d22bd35d51cfacd84dc3c7221e9e1f5fea06fb33f51d), [https://mrclmb.ac.uk/](https://www.virustotal.com/gui/url/2ce9061f887d4d10e7771222b1eecc3aaab5785968d614c20c0214ca00c66fdc), [https://mrclmb.ac.uk/research-leaders/molecular-immunity-unit/](https://www.virustotal.com/gui/url/6eb593344b916d35bebbdfd2fb4fcc7c7e78815ebc590335bae437c2e61268ff) (0/92 or 0/95 malicious), [https://mrclmb.ac.uk/research-leaders/felix-randow/](https://www.virustotal.com/gui/url/3d358956e8e6e46b6fd555b07b71df51d6730a04b0cbeba72375364393717700), [http://mrclmb.ac.uk/](https://www.virustotal.com/gui/url/2727a16b75a7b0f4f1b1a782de3c74ffc5eb63c725cd6cad938abbb824267a83) (0/97 malicious)
  * [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk) URLs: [http://scphrp.ac.uk/](https://www.virustotal.com/gui/url/d8bc87cfdf0627eed2c1048cd195f813db6b9e347bf2176a881a72b77a4753df), [https://scphrp.ac.uk/](https://www.virustotal.com/gui/url/9dcd93f1decda648165ef82a0e0093629676be60a88fb586b6a2001f2416fde7) (0/92 malicious)
  * [ukcmri.ac.uk](https://www.virustotal.com/gui/domain/ukcmri.ac.uk) URLs: [http://ukcmri.ac.uk/](https://www.virustotal.com/gui/url/453511abcba88112eef27b54259d72e19492b13d84c98011c254a72b2f966341), [https://ukcmri.ac.uk/](https://www.virustotal.com/gui/url/8d17c97bcebbbc818b937c3d692c68e1c45275c55cfb3007ed0bc943396c6c7d) (0/92 malicious)

---

## Target (DOMAIN): [agenet.ac.uk](https://www.virustotal.com/gui/domain/agenet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bioinf.ac.uk](https://www.virustotal.com/gui/domain/bioinf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bioinfo.ac.uk](https://www.virustotal.com/gui/domain/bioinfo.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bioinformatics.ac.uk](https://www.virustotal.com/gui/domain/bioinformatics.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cbpar.ac.uk](https://www.virustotal.com/gui/domain/cbpar.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ccp11.ac.uk](https://www.virustotal.com/gui/domain/ccp11.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [chipscohort.ac.uk](https://www.virustotal.com/gui/domain/chipscohort.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.chipscohort.ac.uk](https://www.virustotal.com/gui/domain/www.chipscohort.ac.uk)
---
## Target (DOMAIN): [ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/ct-toolkit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/95e6b0e9105ffbdf8c261f98fc833079b87ed305d680e4d8fcf76dd33a77251c) *(Verdict: 0/92 malicious)*
  - [https://ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/4254c707b31d0513c90295b6485853117db03eda52018c97cad52a555ae87ae2) *(Verdict: 0/92 malicious)*
  - [http://www.ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/368c14fd1a265163309362d40760ce02759395a1fb4893717dcbf54cad2b86b3) *(Verdict: 0/92 malicious)*
  - [http://ct-toolkit.ac.uk/](https://www.virustotal.com/gui/url/60658eb8ceb8a82e0ede4986a38ee30944c162db0317220d4a153dcbe317fa08) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [13.35.78.18](https://www.virustotal.com/gui/ip-address/13.35.78.18) *(Date: 2026-06-22)*
  - [3.168.122.90](https://www.virustotal.com/gui/ip-address/3.168.122.90) *(Date: 2025-12-22)*
  - [3.168.122.47](https://www.virustotal.com/gui/ip-address/3.168.122.47) *(Date: 2025-12-22)*
  - [3.168.122.42](https://www.virustotal.com/gui/ip-address/3.168.122.42) *(Date: 2025-12-22)*
  - [108.138.64.38](https://www.virustotal.com/gui/ip-address/108.138.64.38) *(Date: 2025-11-12)*
  - [3.168.122.62](https://www.virustotal.com/gui/ip-address/3.168.122.62) *(Date: 2025-11-12)*
  - [3.162.3.13](https://www.virustotal.com/gui/ip-address/3.162.3.13) *(Date: 2025-03-10)*
  - [3.162.3.56](https://www.virustotal.com/gui/ip-address/3.162.3.56) *(Date: 2025-03-10)*
  - [3.162.3.77](https://www.virustotal.com/gui/ip-address/3.162.3.77) *(Date: 2025-03-10)*
  - [3.162.3.113](https://www.virustotal.com/gui/ip-address/3.162.3.113) *(Date: 2025-03-10)*
  - [52.84.18.97](https://www.virustotal.com/gui/ip-address/52.84.18.97) *(Date: 2024-12-10)*
  - [52.84.18.20](https://www.virustotal.com/gui/ip-address/52.84.18.20) *(Date: 2024-12-10)*
  - [52.84.18.91](https://www.virustotal.com/gui/ip-address/52.84.18.91) *(Date: 2024-12-10)*
  - [52.84.18.22](https://www.virustotal.com/gui/ip-address/52.84.18.22) *(Date: 2024-12-10)*
  - [65.8.248.72](https://www.virustotal.com/gui/ip-address/65.8.248.72) *(Date: 2024-11-27)*
- **Subdomains**:
  - [ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/ct-toolkit.ac.uk)
  - [www.ct-toolkit.ac.uk](https://www.virustotal.com/gui/domain/www.ct-toolkit.ac.uk)
---
## Target (DOMAIN): [cttoolkit.ac.uk](https://www.virustotal.com/gui/domain/cttoolkit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.cttoolkit.ac.uk](https://www.virustotal.com/gui/domain/www.cttoolkit.ac.uk)
---
## Target (DOMAIN): [dna-network.ac.uk](https://www.virustotal.com/gui/domain/dna-network.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [78.136.15.58](https://www.virustotal.com/gui/ip-address/78.136.15.58) *(Date: 2019-09-16)*
---
## Target (DOMAIN): [dt-toolkit.ac.uk](https://www.virustotal.com/gui/domain/dt-toolkit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.dt-toolkit.ac.uk](https://www.virustotal.com/gui/domain/www.dt-toolkit.ac.uk)
---
## Target (DOMAIN): [igmm.ac.uk](https://www.virustotal.com/gui/domain/igmm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [ftp.igmm.ac.uk](https://www.virustotal.com/gui/domain/ftp.igmm.ac.uk)
  - [wikilocal.igmm.ac.uk](https://www.virustotal.com/gui/domain/wikilocal.igmm.ac.uk)
  - [dns1.igmm.ac.uk](https://www.virustotal.com/gui/domain/dns1.igmm.ac.uk)
  - [www.igmm.ac.uk](https://www.virustotal.com/gui/domain/www.igmm.ac.uk)
---
## Target (DOMAIN): [lmb.ac.uk](https://www.virustotal.com/gui/domain/lmb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lmb.ac.uk/](https://www.virustotal.com/gui/url/aae2ce4044c64fad0a1ff6b4a85cb0ef48c9ed1c2ef7bcd3d271c240da050110) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://genomics.nimr.mrc.ac.uk/](https://www.virustotal.com/gui/url/4f10919205d9f17370196d43bd1bc9e77db0244af5fe8165e26313530aebad2b) *(Verdict: 0/92 malicious)*
  - [https://genomics.nimr.mrc.ac.uk/](https://www.virustotal.com/gui/url/cb7f6545dfc7ebb8e6c30aa8a114a35a5125e653c729ff0c56b62c4708db7ae1) *(Verdict: 0/92 malicious)*
  - [https://insight.mrc.ac.uk/](https://www.virustotal.com/gui/url/da035519cf6f34eba956fbb58f27a76b35cd6a364e321dde17130504d0e0c323) *(Verdict: 0/92 malicious)*
  - [https://mrc.ac.uk/](https://www.virustotal.com/gui/url/3264020dfa9be633a3b285d1d476e35ce88d074cccf2c7c2a875be4b6c8aa48b) *(Verdict: 0/92 malicious)*
  - [https://har.mrc.ac.uk/](https://www.virustotal.com/gui/url/bac96640852d236338e04b3c0a5d69a3bd412d6486c0d49a31360b49912402cc) *(Verdict: 0/92 malicious)*
  - [http://empress.har.mrc.ac.uk/](https://www.virustotal.com/gui/url/6bc7d7a57e6d5b5e8ca3251d58859047c85d9eda71ed5b580a3a03f9b25af462) *(Verdict: 0/92 malicious)*
  - [http://www.csc.mrc.ac.uk/](https://www.virustotal.com/gui/url/46e028a421be5e13b5c6cdc279394268b8e28415b9e75bb3e5d878436282f82b) *(Verdict: 0/92 malicious)*
  - [http://www.nshd.mrc.ac.uk/](https://www.virustotal.com/gui/url/75292d085a33554528bc906f498d05a0331d4607418cfd0beeae2908c7dc64b4) *(Verdict: 0/92 malicious)*
  - [http://europhenome.har.mrc.ac.uk/](https://www.virustotal.com/gui/url/20bfaf8cb6d25760fdec0e05759267244ff37f5311d44290fc24d1391a42cdae) *(Verdict: 0/92 malicious)*
  - [http://www.bpod.mrc.ac.uk/](https://www.virustotal.com/gui/url/bcaa5411283e743f1e15dd7cd465b7c551bee4cffeeac9e60fb3ef9edd42e211) *(Verdict: 0/92 malicious)*
  - [http://branding.mrc.ac.uk/](https://www.virustotal.com/gui/url/df6084875a6d1c59ca289a850bd043f5707d96eb9e2c5ef115424d39dc616fe9) *(Verdict: 0/92 malicious)*
  - [http://www.mrc.ac.uk/](https://www.virustotal.com/gui/url/0680bdf57f834980ae1cff9009c2dfd7470a9f88d22ca12ee1527e123e6c2dca) *(Verdict: 0/92 malicious)*
  - [http://lms.mrc.ac.uk/](https://www.virustotal.com/gui/url/c9e80a588bb9d69568e81e1efbf37916680339ab5d92c3d847f32e2ba4a6a09d) *(Verdict: 0/92 malicious)*
  - [http://www.ppu.mrc.ac.uk/](https://www.virustotal.com/gui/url/445ace2d5c9cfe4f26cad230523cb5fd342c0b932cd243b1012cae309af99969) *(Verdict: 0/92 malicious)*
  - [http://www.ctu.mrc.ac.uk/](https://www.virustotal.com/gui/url/9c13015766c6268976778a64b3665cf60c7b4c3f1b1e74c7ebb0625c8290c1b3) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [MRCpolicyguidanceDataSharingPopPatientStudies_01-00.pdf (6a630ba9e51a...)](https://www.virustotal.com/gui/file/6a630ba9e51acf9f9f82f86ab60d5c5e5d1c9526d05271344a6a55e1feebf6e9) *(Verdict: 0/71 malicious)*
  - [/media/froike/My Passport/ben_train/com.nursing.news.uk.apk (f09c809fdfa8...)](https://www.virustotal.com/gui/file/f09c809fdfa8a82ac1a66ec1b67c880ecadf2861479b12727c80b49ec61d839d) *(Verdict: 1/75 malicious)*
- **IP / Domain Resolutions**:
  - [149.155.63.57](https://www.virustotal.com/gui/ip-address/149.155.63.57) *(Date: 2026-07-02)*
  - [149.155.59.247](https://www.virustotal.com/gui/ip-address/149.155.59.247) *(Date: 2021-05-11)*
  - [149.155.61.12](https://www.virustotal.com/gui/ip-address/149.155.61.12) *(Date: 2019-08-21)*
- **Subdomains**:
  - [branding.mrc.ac.uk](https://www.virustotal.com/gui/domain/branding.mrc.ac.uk)
  - [hgmp.mrc.ac.uk](https://www.virustotal.com/gui/domain/hgmp.mrc.ac.uk)
  - [mrc.ac.uk](https://www.virustotal.com/gui/domain/mrc.ac.uk)
  - [testportal.mrc.ac.uk](https://www.virustotal.com/gui/domain/testportal.mrc.ac.uk)
  - [images.mrc.ac.uk](https://www.virustotal.com/gui/domain/images.mrc.ac.uk)
  - [beta.mrc.ac.uk](https://www.virustotal.com/gui/domain/beta.mrc.ac.uk)
  - [proud.mrc.ac.uk](https://www.virustotal.com/gui/domain/proud.mrc.ac.uk)
  - [sip.mrc.ac.uk](https://www.virustotal.com/gui/domain/sip.mrc.ac.uk)
  - [blogs.mrc.ac.uk](https://www.virustotal.com/gui/domain/blogs.mrc.ac.uk)
  - [perspectives.mrc.ac.uk](https://www.virustotal.com/gui/domain/perspectives.mrc.ac.uk)
  - [idp.mrc.ac.uk](https://www.virustotal.com/gui/domain/idp.mrc.ac.uk)
  - [centre-scotland.mrc.ac.uk](https://www.virustotal.com/gui/domain/centre-scotland.mrc.ac.uk)
  - [datasupport.mrc.ac.uk](https://www.virustotal.com/gui/domain/datasupport.mrc.ac.uk)
  - [iswiki.mrc.ac.uk](https://www.virustotal.com/gui/domain/iswiki.mrc.ac.uk)
  - [stage.mrc.ac.uk](https://www.virustotal.com/gui/domain/stage.mrc.ac.uk)
---
## Target (DOMAIN): [mrclmb.ac.uk](https://www.virustotal.com/gui/domain/mrclmb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mrclmb.ac.uk/research-leaders/venki-ramakrishnan/](https://www.virustotal.com/gui/url/4bcf225d653ec3fc65c0d22bd35d51cfacd84dc3c7221e9e1f5fea06fb33f51d) *(Verdict: 0/92 malicious)*
  - [https://mrclmb.ac.uk/](https://www.virustotal.com/gui/url/2ce9061f887d4d10e7771222b1eecc3aaab5785968d614c20c0214ca00c66fdc) *(Verdict: 0/92 malicious)*
  - [https://mrclmb.ac.uk/research-leaders/molecular-immunity-unit/](https://www.virustotal.com/gui/url/6eb593344b916d35bebbdfd2fb4fcc7c7e78815ebc590335bae437c2e61268ff) *(Verdict: 0/95 malicious)*
  - [https://mrclmb.ac.uk/research-leaders/felix-randow/](https://www.virustotal.com/gui/url/3d358956e8e6e46b6fd555b07b71df51d6730a04b0cbeba72375364393717700) *(Verdict: 0/95 malicious)*
  - [http://mrclmb.ac.uk/](https://www.virustotal.com/gui/url/2727a16b75a7b0f4f1b1a782de3c74ffc5eb63c725cd6cad938abbb824267a83) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [131.111.85.1](https://www.virustotal.com/gui/ip-address/131.111.85.1) *(Date: 2026-01-08)*
- **Subdomains**:
  - [bullock.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/bullock.mrclmb.ac.uk)
  - [murshudov.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/murshudov.mrclmb.ac.uk)
  - [roeper.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/roeper.mrclmb.ac.uk)
  - [bharat.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/bharat.mrclmb.ac.uk)
  - [schafer.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/schafer.mrclmb.ac.uk)
  - [carter.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/carter.mrclmb.ac.uk)
  - [baum.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/baum.mrclmb.ac.uk)
  - [ryskeldi-falcon.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/ryskeldi-falcon.mrclmb.ac.uk)
  - [lowe.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/lowe.mrclmb.ac.uk)
  - [tripodi.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/tripodi.mrclmb.ac.uk)
  - [briggs.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/briggs.mrclmb.ac.uk)
  - [nextgen.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/nextgen.mrclmb.ac.uk)
  - [worms.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/worms.mrclmb.ac.uk)
  - [shahbazi.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/shahbazi.mrclmb.ac.uk)
  - [debono.mrclmb.ac.uk](https://www.virustotal.com/gui/domain/debono.mrclmb.ac.uk)
---
## Target (DOMAIN): [nc3rs.ac.uk](https://www.virustotal.com/gui/domain/nc3rs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://scphrp.ac.uk/](https://www.virustotal.com/gui/url/d8bc87cfdf0627eed2c1048cd195f813db6b9e347bf2176a881a72b77a4753df) *(Verdict: 0/92 malicious)*
  - [https://scphrp.ac.uk/](https://www.virustotal.com/gui/url/9dcd93f1decda648165ef82a0e0093629676be60a88fb586b6a2001f2416fde7) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [129.215.10.97](https://www.virustotal.com/gui/ip-address/129.215.10.97) *(Date: 2019-12-07)*
- **Subdomains**:
  - [dns0.scphrp.ac.uk](https://www.virustotal.com/gui/domain/dns0.scphrp.ac.uk)
  - [dns1.scphrp.ac.uk](https://www.virustotal.com/gui/domain/dns1.scphrp.ac.uk)
  - [scphrp.ac.uk](https://www.virustotal.com/gui/domain/scphrp.ac.uk)
  - [www.scphrp.ac.uk](https://www.virustotal.com/gui/domain/www.scphrp.ac.uk)
---
## Target (DOMAIN): [ukcmri.ac.uk](https://www.virustotal.com/gui/domain/ukcmri.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ukcmri.ac.uk/](https://www.virustotal.com/gui/url/453511abcba88112eef27b54259d72e19492b13d84c98011c254a72b2f966341) *(Verdict: 0/92 malicious)*
  - [https://ukcmri.ac.uk/](https://www.virustotal.com/gui/url/8d17c97bcebbbc818b937c3d692c68e1c45275c55cfb3007ed0bc943396c6c7d) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.ukcmri.ac.uk](https://www.virustotal.com/gui/domain/www.ukcmri.ac.uk)
---