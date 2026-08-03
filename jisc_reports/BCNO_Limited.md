# GTI Analysis Report
Generated on: 2026-07-31 12:50:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Institutional Domains

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on aggregated telemetry for four UK higher education/medical domain assets:
* [bcno.ac.uk](https://www.virustotal.com/gui/domain/bcno.ac.uk)
* [bcnogroup-students.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup-students.ac.uk)
* [bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup.ac.uk)
* [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk)

### Key Findings
1. **Overall Security Posture**: All core domain targets received an overall verdict of **UNDETECTED (0/91 security vendor flags)** with an assigned threat severity of **NONE**.
2. **Minor Anomaly**: A single URL endpoint, [https://bcno.ac.uk/](https://www.virustotal.com/gui/url/70f14b35f10732749157d8148c2ac7785458b0ccbbca7e611c7fe604cd980562), triggered a low-level flag (**1/88 security vendors**). This single engine detection represents a low-confidence flag or potential false positive, though it warrants routine administrative verification.
3. **Correlated Brand Telemetry**: A cluster of **20 file hashes** sharing identical favicon visual elements was identified under [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk). Favicon hash correlation is frequently used in threat intelligence tracking to map web infrastructure, identify lookalike phishing sites, or track template reuse across staging environments.
4. **Infrastructure Exposure**: Active and historical IP resolutions reveal hosting transitions across multiple providers (e.g., [85.92.70.189](https://www.virustotal.com/gui/ip-address/85.92.70.189), [62.182.21.2](https://www.virustotal.com/gui/ip-address/62.182.21.2), [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)). Subdomains providing Remote Desktop / Terminal Services ([rds.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/rds.bcnogroup.ac.uk), [ts.bcom.ac.uk](https://www.virustotal.com/gui/domain/ts.bcom.ac.uk)) represent sensitive access vectors that require robust access controls.

---

## II. Threat Actors and Campaigns

An in-depth review of the VirusTotal/GTI telemetry associated with [bcno.ac.uk](https://www.virustotal.com/gui/domain/bcno.ac.uk), [bcnogroup-students.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup-students.ac.uk), [bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup.ac.uk), and [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk) **revealed no direct links to named Threat Actors or coordinated cyber campaigns**.

While no APT or cybercrime group signatures were detected, the presence of correlated favicon file hashes associated with [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk) indicates that threat hunting platforms are tracking web assets with matching visual identity attributes. Organizations should maintain continuous monitoring against domain squatted or lookalike domains leveraging these brand assets in potential phishing operations targeting students or staff.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Verify Web Engine Flag**: Conduct an internal review of the web application hosting [https://bcno.ac.uk/](https://www.virustotal.com/gui/url/70f14b35f10732749157d8148c2ac7785458b0ccbbca7e611c7fe604cd980562) to ensure no malicious scripts, unauthorized redirects, or misconfigured headers prompted the 1/88 vendor flag. Request a vendor re-index if confirmed false positive.
2. **Secure Remote Access Endpoints**: Audit authentication protocols on exposed terminal and remote services, specifically subdomains [rds.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/rds.bcnogroup.ac.uk) and [ts.bcom.ac.uk](https://www.virustotal.com/gui/domain/ts.bcom.ac.uk). Ensure Multi-Factor Authentication (MFA) and IP restriction policies are actively enforced.
3. **Monitor Domain Lookalikes**: Implement continuous web telemetry monitoring for domains utilizing the favicon hash associated with [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk) to prevent credential harvest campaigns targeting institutional users.
4. **Audit Mail and Intranet Infrastructure**: Verify SPF, DKIM, and DMARC policies for email subdomains including [mail.bcom.ac.uk](https://www.virustotal.com/gui/domain/mail.bcom.ac.uk) and [autodiscover.bcom.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bcom.ac.uk).

### Draft YARA Rule

The following YARA rule is designed to inspect and identify web image/favicon assets associated with brand monitoring telemetry:

```yara
rule Correlated_Favicon_Asset_Detection {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects ICO and PNG web brand assets associated with institutional favicon tracking telemetry"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $ico_header = { 00 00 01 00 }
        $png_header = { 89 50 4E 47 0D 0A 1A 0A }
    condition:
        ($ico_header at 0 or $png_header at 0) and filesize < 256KB
}
```

### Network Blocklist Candidates

#### Suspicious / Flagged URLs
* [https://bcno.ac.uk/](https://www.virustotal.com/gui/url/70f14b35f10732749157d8148c2ac7785458b0ccbbca7e611c7fe604cd980562) *(1/88 Vendor Detection)*

#### Resolved IP Addresses (For Infrastructure Auditing & Monitoring)
* [85.92.70.189](https://www.virustotal.com/gui/ip-address/85.92.70.189)
* [62.182.21.2](https://www.virustotal.com/gui/ip-address/62.182.21.2)
* [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)
* [46.29.89.246](https://www.virustotal.com/gui/ip-address/46.29.89.246)
* [5.134.13.154](https://www.virustotal.com/gui/ip-address/5.134.13.154)
* [178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42)
* [146.177.16.171](https://www.virustotal.com/gui/ip-address/146.177.16.171)
* [185.119.174.141](https://www.virustotal.com/gui/ip-address/185.119.174.141)
* [195.62.28.54](https://www.virustotal.com/gui/ip-address/195.62.28.54)

---

## IV. Key Threats Identified

### Low Severity / Suspicious Findings

* **[https://bcno.ac.uk/](https://www.virustotal.com/gui/url/70f14b35f10732749157d8148c2ac7785458b0ccbbca7e611c7fe604cd980562)**
  * **Verdict**: 1/88 security vendors flagged as malicious.
  * **Analysis**: Root URL endpoint for [bcno.ac.uk](https://www.virustotal.com/gui/domain/bcno.ac.uk). Given the lack of broader detections across other security engines and clean results on associated subpages, this flag represents a low-confidence detection or isolated vendor anomaly.

### Informational / Correlated Lookalike Site Favicon Files
The target [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk) presents a cluster of **20 correlated file hashes** identified through common favicon signature matching. These represent web assets, site icons, or potential lookalike landing page telemetry:

1. [9f44788da8ef43cb733d037b1febf8b4c45ece36ca9dd3522ff98ac95ef8655e](https://www.virustotal.com/gui/file/9f44788da8ef43cb733d037b1febf8b4c45ece36ca9dd3522ff98ac95ef8655e)
2. [993c075067f2fbafa9f68f502931abc564e0c07ba023f29e26e803108223c546](https://www.virustotal.com/gui/file/993c075067f2fbafa9f68f502931abc564e0c07ba023f29e26e803108223c546)
3. [9ee985e0865785fbd9f16f60e3315c853d61e3f02ae50256c3607ca64f50519c](https://www.virustotal.com/gui/file/9ee985e0865785fbd9f16f60e3315c853d61e3f02ae50256c3607ca64f50519c)
4. [507a3cb8501068436e771192b66f754adad9c3cfc02e6a515ded97419cf51353](https://www.virustotal.com/gui/file/507a3cb8501068436e771192b66f754adad9c3cfc02e6a515ded97419cf51353)
5. [be9e25af6840ff34b5a711974592b407186f8cda90372880aab25be4bd4d48db](https://www.virustotal.com/gui/file/be9e25af6840ff34b5a711974592b407186f8cda90372880aab25be4bd4d48db)
6. [4d49c61cb9ba561e9e0d7f58966e17b57c80817f1ef2ad6c3d19c8986c758015](https://www.virustotal.com/gui/file/4d49c61cb9ba561e9e0d7f58966e17b57c80817f1ef2ad6c3d19c8986c758015)
7. [4f8c9fba5f5f30ff728a44401208bd2235cbe62bfa488cacb6db09a6b9bdfc8a](https://www.virustotal.com/gui/file/4f8c9fba5f5f30ff728a44401208bd2235cbe62bfa488cacb6db09a6b9bdfc8a)
8. [047f9360a65c0bc97a0f3e0cf9fe863c3865bd691e87efaecece8c7e5cc6407d](https://www.virustotal.com/gui/file/047f9360a65c0bc97a0f3e0cf9fe863c3865bd691e87efaecece8c7e5cc6407d)
9. [d91caa7b71a88fbe4727081576674b2b316164757da9d611f2ef0a920f24f472](https://www.virustotal.com/gui/file/d91caa7b71a88fbe4727081576674b2b316164757da9d611f2ef0a920f24f472)
10. [ba519717302ff6e70bd89c9ad7353d2f784f17dc748227016e162553fa99e388](https://www.virustotal.com/gui/file/ba519717302ff6e70bd89c9ad7353d2f784f17dc748227016e162553fa99e388)
11. [0f21d959b94f51350a2a73f1821c45c1512f12df05365cd94690606330da6f73](https://www.virustotal.com/gui/file/0f21d959b94f51350a2a73f1821c45c1512f12df05365cd94690606330da6f73)
12. [d3c2c2d8e66fe7bd1de8e9ff556a5e22788762ae6012f35d1882615f55dba94d](https://www.virustotal.com/gui/file/d3c2c2d8e66fe7bd1de8e9ff556a5e22788762ae6012f35d1882615f55dba94d)
13. [83365ba21c5f0bd9d7b16fc1850e2ba4ff86f09e9e2debbea3714bd883ac2565](https://www.virustotal.com/gui/file/83365ba21c5f0bd9d7b16fc1850e2ba4ff86f09e9e2debbea3714bd883ac2565)
14. [1a699cedcaaf5e2b5648a3b14d54677f6e7f114f7b8544a7320a817a85bf6ad8](https://www.virustotal.com/gui/file/1a699cedcaaf5e2b5648a3b14d54677f6e7f114f7b8544a7320a817a85bf6ad8)
15. [e361bfc4fca81009c525c45365c8d192dd8869ab8133fa610b6063b9bc88e0b5](https://www.virustotal.com/gui/file/e361bfc4fca81009c525c45365c8d192dd8869ab8133fa610b6063b9bc88e0b5)
16. [ec6384a669f6a2159528198d89d2aeee703232953dec1915498fa33fae430485](https://www.virustotal.com/gui/file/ec6384a669f6a2159528198d89d2aeee703232953dec1915498fa33fae430485)
17. [e511dcedf28e54ec6b38f97b669677d0dabd2d956e43e02704201d4a40943058](https://www.virustotal.com/gui/file/e511dcedf28e54ec6b38f97b669677d0dabd2d956e43e02704201d4a40943058)
18. [8f57b5b67b4f3859077650b450cc47c57047408e97a82313b7c2e3f30f725f45](https://www.virustotal.com/gui/file/8f57b5b67b4f3859077650b450cc47c57047408e97a82313b7c2e3f30f725f45)
19. [023ca46caead8c406ddac43bcb54becc2e2e2bd03d9b9bb22187237a73fdf274](https://www.virustotal.com/gui/file/023ca46caead8c406ddac43bcb54becc2e2e2bd03d9b9bb22187237a73fdf274)
20. [6699c2ba88eec7cedab7ac672a7a2c1e331aeabbe10241a946da35c43a7692dd](https://www.virustotal.com/gui/file/6699c2ba88eec7cedab7ac672a7a2c1e331aeabbe10241a946da35c43a7692dd)

---

## V. Undetected/Benign Observations

### Core Academic Domains
All primary domain assets exhibit standard educational web footprints without malicious detections:
* **[bcno.ac.uk](https://www.virustotal.com/gui/domain/bcno.ac.uk)** (0/91 security vendors)
* **[bcnogroup-students.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup-students.ac.uk)** (0/91 security vendors)
* **[bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup.ac.uk)** (0/91 security vendors)
* **[bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk)** (0/91 security vendors)

### Benign Associated URLs
The associated web endpoints analyzed returned clean verdicts across all major vendor engines. These URLs represent standard institutional content (WordPress uploads, course material, policy PDFs, and public pages):
* [https://bcnogroup.ac.uk/wp-content/uploads/2022/12/Academic-Regulations-2022-2023.pdf](https://www.virustotal.com/gui/url/8d2934585da4727fc52ce7ffbd59793d40c9b045a38cc511922aff2cf3b6aee2) *(0/98 malicious)*
* [https://bcnogroup.ac.uk/caroline-easter-presents-research-at-io-convention/](https://www.virustotal.com/gui/url/8a0be25ec180a8c44341ed9fb2d86b7ac279cc2cd5367e672f51d8702be4a079) *(0/97 malicious)*
* [https://bcnogroup.ac.uk/](https://www.virustotal.com/gui/url/52895510e4af98a4a5ee4b70a8970c3b31d946916ccb1ff6340a0c7f8d4d4ace) *(0/97 malicious)*
* [https://bcnogroup.ac.uk/about-osteopathy/what-is-osteopathy/](https://www.virustotal.com/gui/url/5bf726bfb78b956a74dd8b5e6ca38ae559cefcb3f52db8bc2875bff0e3928449) *(0/96 malicious)*
* [https://bcnogroup.ac.uk/about-us/the-bcno-group/](https://www.virustotal.com/gui/url/8590a7d95a14731e03c4d0e0024d1bab614a8615b9fd3f8db47fd5c2bba502e0) *(0/96 malicious)*
* [https://bcnogroup.ac.uk/about-osteopathy/careers-information/](https://www.virustotal.com/gui/url/341b739b4c298dccf63b6d46971cd2c684fe11ce747848c258fcd209089b15c7) *(0/96 malicious)*
* [https://bcnogroup.ac.uk/courses/undergraduate/bsc-hons/](https://www.virustotal.com/gui/url/b36bee6fd7e4b49bf2b9b7b5cd6c8f1083196986a2c51319c31af52ae5a656f2) *(0/96 malicious)*
* [https://bcnogroup.ac.uk/courses/undergraduate/most/](https://www.virustotal.com/gui/url/17ec1b60db793fd2f74684946ac269c447e44914308a9d58f47814d1f3b6b529) *(0/91 malicious)*
* [https://bcnogroup.ac.uk/clinics/eso-kent/about-our-clinics/](https://www.virustotal.com/gui/url/c681e291082a5246f6196a0c9d19dbc5c107f43e59d59301432037cd11e98c0b) *(0/91 malicious)*
* [https://bcnogroup.ac.uk/clearing/](https://www.virustotal.com/gui/url/e8902b1374b5857094ed2f143c2769ffbf5f00f29ad3579d61659f89b9d4452d) *(0/90 malicious)*
* [https://bcnogroup.ac.uk/clinics/eso-kent/prices/](https://www.virustotal.com/gui/url/d5f9ded9bfbc21b9d1ecfe2d5c3b37ca0e5c745c878e9820c84e478f4ff40f41) *(0/90 malicious)*
* [https://bcnogroup.ac.uk/student-life/bcom-london/](https://www.virustotal.com/gui/url/cb474c1b06205b1f33636af4377c0cf4ccfcf27b4c74d86a725205398eae9126) *(0/90 malicious)*
* [https://bcnogroup.ac.uk/clinics/eso-kent/our-clinics/sports-clinic/](https://www.virustotal.com/gui/url/7428f516b7f7c7950b98807ad4a7d0150586ab3a5278b4857c0ecf307613c07a) *(0/89 malicious)*
* [https://bcnogroup.ac.uk/courses/](https://www.virustotal.com/gui/url/735d9d32447addee214ae9143e49ca611db638de8847a6ef0e769e3817ed5978) *(0/91 malicious)*
* [https://bcnogroup.ac.uk/about/](https://www.virustotal.com/gui/url/f3f1304c6c794da4af8e8c26678a18c8810739ccd330a31170992a837dd0c373) *(0/90 malicious)*
* [https://www.bcom.ac.uk/](https://www.virustotal.com/gui/url/80bbf433f87116d27194892368e24e04c257c9f80461b5881c397e49e71bf55a) *(0/92 malicious)*
* [https://bcom.ac.uk/](https://www.virustotal.com/gui/url/621855a22144dd98b65311c1a882f9bd7a52b99c3cf6a1b49fca7530e0d96adc) *(0/93 malicious)*
* [http://bcom.ac.uk/](https://www.virustotal.com/gui/url/8da7192093e1d10abaa87cdba7cb07a4ff72858de2f4972f49d995547bc62bab) *(0/93 malicious)*
* [http://www.bcom.ac.uk/](https://www.virustotal.com/gui/url/2b0ed4c4be29c3c786e73dacafcf8036663edc7ddd64c58e9cb5bb6194db8d4e) *(0/91 malicious)*
* [http://bcno.ac.uk/cgi-bin/](https://www.virustotal.com/gui/url/afa19d1f5901820898214b40bf7ff2bd1c03e0d3b28763b77d97e8438bceeb02) *(0/87 malicious)*

### Discovered Infrastructure & Subdomains
The subdomains identified support routine campus operations, intranet access, remote administrative access, and electronic mail services:
* **[bcno.ac.uk](https://www.virustotal.com/gui/domain/bcno.ac.uk)**: [ftp.bcno.ac.uk](https://www.virustotal.com/gui/domain/ftp.bcno.ac.uk), [www.bcno.ac.uk](https://www.virustotal.com/gui/domain/www.bcno.ac.uk)
* **[bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup.ac.uk)**: [e.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/e.bcnogroup.ac.uk), [rds.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/rds.bcnogroup.ac.uk), [www.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/www.bcnogroup.ac.uk)
* **[bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk)**: [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk), [ts.bcom.ac.uk](https://www.virustotal.com/gui/domain/ts.bcom.ac.uk), [enterpriseenrollment.bcom.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.bcom.ac.uk), [sip.bcom.ac.uk](https://www.virustotal.com/gui/domain/sip.bcom.ac.uk), [intranet.bcom.ac.uk](https://www.virustotal.com/gui/domain/intranet.bcom.ac.uk), [autodiscover.bcom.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bcom.ac.uk), [mail.bcom.ac.uk](https://www.virustotal.com/gui/domain/mail.bcom.ac.uk), [frazer.bcom.ac.uk](https://www.virustotal.com/gui/domain/frazer.bcom.ac.uk), [osteonet.bcom.ac.uk](https://www.virustotal.com/gui/domain/osteonet.bcom.ac.uk), [www.bcom.ac.uk](https://www.virustotal.com/gui/domain/www.bcom.ac.uk)

---

## Target (DOMAIN): [bcno.ac.uk](https://www.virustotal.com/gui/domain/bcno.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bcno.ac.uk/](https://www.virustotal.com/gui/url/70f14b35f10732749157d8148c2ac7785458b0ccbbca7e611c7fe604cd980562) *(Verdict: 1/88 malicious)*
  - [http://bcno.ac.uk/cgi-bin/](https://www.virustotal.com/gui/url/afa19d1f5901820898214b40bf7ff2bd1c03e0d3b28763b77d97e8438bceeb02) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.21.2](https://www.virustotal.com/gui/ip-address/62.182.21.2) *(Date: 2022-07-28)*
  - [46.29.89.246](https://www.virustotal.com/gui/ip-address/46.29.89.246) *(Date: 2019-12-04)*
- **Subdomains**:
  - [ftp.bcno.ac.uk](https://www.virustotal.com/gui/domain/ftp.bcno.ac.uk)
  - [www.bcno.ac.uk](https://www.virustotal.com/gui/domain/www.bcno.ac.uk)
---
## Target (DOMAIN): [bcnogroup-students.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup-students.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2022-07-03)*
---
## Target (DOMAIN): [bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/bcnogroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://bcnogroup.ac.uk/wp-content/uploads/2022/12/Academic-Regulations-2022-2023.pdf](https://www.virustotal.com/gui/url/8d2934585da4727fc52ce7ffbd59793d40c9b045a38cc511922aff2cf3b6aee2) *(Verdict: 0/98 malicious)*
  - [https://bcnogroup.ac.uk/caroline-easter-presents-research-at-io-convention/](https://www.virustotal.com/gui/url/8a0be25ec180a8c44341ed9fb2d86b7ac279cc2cd5367e672f51d8702be4a079) *(Verdict: 0/97 malicious)*
  - [https://bcnogroup.ac.uk/](https://www.virustotal.com/gui/url/52895510e4af98a4a5ee4b70a8970c3b31d946916ccb1ff6340a0c7f8d4d4ace) *(Verdict: 0/97 malicious)*
  - [https://bcnogroup.ac.uk/about-osteopathy/what-is-osteopathy/](https://www.virustotal.com/gui/url/5bf726bfb78b956a74dd8b5e6ca38ae559cefcb3f52db8bc2875bff0e3928449) *(Verdict: 0/96 malicious)*
  - [https://bcnogroup.ac.uk/about-us/the-bcno-group/](https://www.virustotal.com/gui/url/8590a7d95a14731e03c4d0e0024d1bab614a8615b9fd3f8db47fd5c2bba502e0) *(Verdict: 0/96 malicious)*
  - [https://bcnogroup.ac.uk/about-osteopathy/careers-information/](https://www.virustotal.com/gui/url/341b739b4c298dccf63b6d46971cd2c684fe11ce747848c258fcd209089b15c7) *(Verdict: 0/96 malicious)*
  - [https://bcnogroup.ac.uk/courses/undergraduate/bsc-hons/](https://www.virustotal.com/gui/url/b36bee6fd7e4b49bf2b9b7b5cd6c8f1083196986a2c51319c31af52ae5a656f2) *(Verdict: 0/96 malicious)*
  - [https://bcnogroup.ac.uk/courses/undergraduate/most/](https://www.virustotal.com/gui/url/17ec1b60db793fd2f74684946ac269c447e44914308a9d58f47814d1f3b6b529) *(Verdict: 0/91 malicious)*
  - [https://bcnogroup.ac.uk/clinics/eso-kent/about-our-clinics/](https://www.virustotal.com/gui/url/c681e291082a5246f6196a0c9d19dbc5c107f43e59d59301432037cd11e98c0b) *(Verdict: 0/91 malicious)*
  - [https://bcnogroup.ac.uk/clearing/](https://www.virustotal.com/gui/url/e8902b1374b5857094ed2f143c2769ffbf5f00f29ad3579d61659f89b9d4452d) *(Verdict: 0/90 malicious)*
  - [https://bcnogroup.ac.uk/clinics/eso-kent/prices/](https://www.virustotal.com/gui/url/d5f9ded9bfbc21b9d1ecfe2d5c3b37ca0e5c745c878e9820c84e478f4ff40f41) *(Verdict: 0/90 malicious)*
  - [https://bcnogroup.ac.uk/student-life/bcom-london/](https://www.virustotal.com/gui/url/cb474c1b06205b1f33636af4377c0cf4ccfcf27b4c74d86a725205398eae9126) *(Verdict: 0/90 malicious)*
  - [https://bcnogroup.ac.uk/clinics/eso-kent/our-clinics/sports-clinic/](https://www.virustotal.com/gui/url/7428f516b7f7c7950b98807ad4a7d0150586ab3a5278b4857c0ecf307613c07a) *(Verdict: 0/89 malicious)*
  - [https://bcnogroup.ac.uk/courses/](https://www.virustotal.com/gui/url/735d9d32447addee214ae9143e49ca611db638de8847a6ef0e769e3817ed5978) *(Verdict: 0/91 malicious)*
  - [https://bcnogroup.ac.uk/about/](https://www.virustotal.com/gui/url/f3f1304c6c794da4af8e8c26678a18c8810739ccd330a31170992a837dd0c373) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.189](https://www.virustotal.com/gui/ip-address/85.92.70.189) *(Date: 2022-03-14)*
- **Subdomains**:
  - [e.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/e.bcnogroup.ac.uk)
  - [rds.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/rds.bcnogroup.ac.uk)
  - [www.bcnogroup.ac.uk](https://www.virustotal.com/gui/domain/www.bcnogroup.ac.uk)
---
## Target (DOMAIN): [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [9f44788da8ef43cb733d037b1febf8b4c45ece36ca9dd3522ff98ac95ef8655e](https://www.virustotal.com/gui/file/9f44788da8ef43cb733d037b1febf8b4c45ece36ca9dd3522ff98ac95ef8655e) (Type: FILE)
  - [993c075067f2fbafa9f68f502931abc564e0c07ba023f29e26e803108223c546](https://www.virustotal.com/gui/file/993c075067f2fbafa9f68f502931abc564e0c07ba023f29e26e803108223c546) (Type: FILE)
  - [9ee985e0865785fbd9f16f60e3315c853d61e3f02ae50256c3607ca64f50519c](https://www.virustotal.com/gui/file/9ee985e0865785fbd9f16f60e3315c853d61e3f02ae50256c3607ca64f50519c) (Type: FILE)
  - [507a3cb8501068436e771192b66f754adad9c3cfc02e6a515ded97419cf51353](https://www.virustotal.com/gui/file/507a3cb8501068436e771192b66f754adad9c3cfc02e6a515ded97419cf51353) (Type: FILE)
  - [be9e25af6840ff34b5a711974592b407186f8cda90372880aab25be4bd4d48db](https://www.virustotal.com/gui/file/be9e25af6840ff34b5a711974592b407186f8cda90372880aab25be4bd4d48db) (Type: FILE)
  - [4d49c61cb9ba561e9e0d7f58966e17b57c80817f1ef2ad6c3d19c8986c758015](https://www.virustotal.com/gui/file/4d49c61cb9ba561e9e0d7f58966e17b57c80817f1ef2ad6c3d19c8986c758015) (Type: FILE)
  - [4f8c9fba5f5f30ff728a44401208bd2235cbe62bfa488cacb6db09a6b9bdfc8a](https://www.virustotal.com/gui/file/4f8c9fba5f5f30ff728a44401208bd2235cbe62bfa488cacb6db09a6b9bdfc8a) (Type: FILE)
  - [047f9360a65c0bc97a0f3e0cf9fe863c3865bd691e87efaecece8c7e5cc6407d](https://www.virustotal.com/gui/file/047f9360a65c0bc97a0f3e0cf9fe863c3865bd691e87efaecece8c7e5cc6407d) (Type: FILE)
  - [d91caa7b71a88fbe4727081576674b2b316164757da9d611f2ef0a920f24f472](https://www.virustotal.com/gui/file/d91caa7b71a88fbe4727081576674b2b316164757da9d611f2ef0a920f24f472) (Type: FILE)
  - [ba519717302ff6e70bd89c9ad7353d2f784f17dc748227016e162553fa99e388](https://www.virustotal.com/gui/file/ba519717302ff6e70bd89c9ad7353d2f784f17dc748227016e162553fa99e388) (Type: FILE)
  - [0f21d959b94f51350a2a73f1821c45c1512f12df05365cd94690606330da6f73](https://www.virustotal.com/gui/file/0f21d959b94f51350a2a73f1821c45c1512f12df05365cd94690606330da6f73) (Type: FILE)
  - [d3c2c2d8e66fe7bd1de8e9ff556a5e22788762ae6012f35d1882615f55dba94d](https://www.virustotal.com/gui/file/d3c2c2d8e66fe7bd1de8e9ff556a5e22788762ae6012f35d1882615f55dba94d) (Type: FILE)
  - [83365ba21c5f0bd9d7b16fc1850e2ba4ff86f09e9e2debbea3714bd883ac2565](https://www.virustotal.com/gui/file/83365ba21c5f0bd9d7b16fc1850e2ba4ff86f09e9e2debbea3714bd883ac2565) (Type: FILE)
  - [1a699cedcaaf5e2b5648a3b14d54677f6e7f114f7b8544a7320a817a85bf6ad8](https://www.virustotal.com/gui/file/1a699cedcaaf5e2b5648a3b14d54677f6e7f114f7b8544a7320a817a85bf6ad8) (Type: FILE)
  - [e361bfc4fca81009c525c45365c8d192dd8869ab8133fa610b6063b9bc88e0b5](https://www.virustotal.com/gui/file/e361bfc4fca81009c525c45365c8d192dd8869ab8133fa610b6063b9bc88e0b5) (Type: FILE)
  - [ec6384a669f6a2159528198d89d2aeee703232953dec1915498fa33fae430485](https://www.virustotal.com/gui/file/ec6384a669f6a2159528198d89d2aeee703232953dec1915498fa33fae430485) (Type: FILE)
  - [e511dcedf28e54ec6b38f97b669677d0dabd2d956e43e02704201d4a40943058](https://www.virustotal.com/gui/file/e511dcedf28e54ec6b38f97b669677d0dabd2d956e43e02704201d4a40943058) (Type: FILE)
  - [8f57b5b67b4f3859077650b450cc47c57047408e97a82313b7c2e3f30f725f45](https://www.virustotal.com/gui/file/8f57b5b67b4f3859077650b450cc47c57047408e97a82313b7c2e3f30f725f45) (Type: FILE)
  - [023ca46caead8c406ddac43bcb54becc2e2e2bd03d9b9bb22187237a73fdf274](https://www.virustotal.com/gui/file/023ca46caead8c406ddac43bcb54becc2e2e2bd03d9b9bb22187237a73fdf274) (Type: FILE)
  - [6699c2ba88eec7cedab7ac672a7a2c1e331aeabbe10241a946da35c43a7692dd](https://www.virustotal.com/gui/file/6699c2ba88eec7cedab7ac672a7a2c1e331aeabbe10241a946da35c43a7692dd) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bcom.ac.uk/](https://www.virustotal.com/gui/url/80bbf433f87116d27194892368e24e04c257c9f80461b5881c397e49e71bf55a) *(Verdict: 0/92 malicious)*
  - [https://bcom.ac.uk/](https://www.virustotal.com/gui/url/621855a22144dd98b65311c1a882f9bd7a52b99c3cf6a1b49fca7530e0d96adc) *(Verdict: 0/93 malicious)*
  - [http://bcom.ac.uk/](https://www.virustotal.com/gui/url/8da7192093e1d10abaa87cdba7cb07a4ff72858de2f4972f49d995547bc62bab) *(Verdict: 0/93 malicious)*
  - [http://www.bcom.ac.uk/](https://www.virustotal.com/gui/url/2b0ed4c4be29c3c786e73dacafcf8036663edc7ddd64c58e9cb5bb6194db8d4e) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.189](https://www.virustotal.com/gui/ip-address/85.92.70.189) *(Date: 2022-02-12)*
  - [5.134.13.154](https://www.virustotal.com/gui/ip-address/5.134.13.154) *(Date: 2021-10-13)*
  - [178.238.139.42](https://www.virustotal.com/gui/ip-address/178.238.139.42) *(Date: 2020-07-08)*
  - [146.177.16.171](https://www.virustotal.com/gui/ip-address/146.177.16.171) *(Date: 2019-11-29)*
  - [185.119.174.141](https://www.virustotal.com/gui/ip-address/185.119.174.141) *(Date: 2017-03-16)*
  - [195.62.28.54](https://www.virustotal.com/gui/ip-address/195.62.28.54) *(Date: 2015-08-07)*
- **Subdomains**:
  - [bcom.ac.uk](https://www.virustotal.com/gui/domain/bcom.ac.uk)
  - [ts.bcom.ac.uk](https://www.virustotal.com/gui/domain/ts.bcom.ac.uk)
  - [enterpriseenrollment.bcom.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.bcom.ac.uk)
  - [sip.bcom.ac.uk](https://www.virustotal.com/gui/domain/sip.bcom.ac.uk)
  - [intranet.bcom.ac.uk](https://www.virustotal.com/gui/domain/intranet.bcom.ac.uk)
  - [autodiscover.bcom.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bcom.ac.uk)
  - [mail.bcom.ac.uk](https://www.virustotal.com/gui/domain/mail.bcom.ac.uk)
  - [frazer.bcom.ac.uk](https://www.virustotal.com/gui/domain/frazer.bcom.ac.uk)
  - [osteonet.bcom.ac.uk](https://www.virustotal.com/gui/domain/osteonet.bcom.ac.uk)
  - [www.bcom.ac.uk](https://www.virustotal.com/gui/domain/www.bcom.ac.uk)
---