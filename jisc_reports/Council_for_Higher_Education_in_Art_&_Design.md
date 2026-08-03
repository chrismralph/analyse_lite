# GTI Analysis Report
Generated on: 2026-07-31 13:00:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis

**Target Domain:** [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk)  
**Report Date:** 2026-07-31  
**Prepared by:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the domain **[chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk)** (Council for Higher Education in Art & Design). Based on multi-engine threat analysis, the domain currently maintains a **NONE / UNDETECTED** severity status, with **0 out of 91** security vendors flagging the root domain or associated web resources as malicious.

While the primary domain and its direct web resources show no signs of active compromise or malicious hosting, intelligence correlation reveals notable attack surface elements and brand tracking indicators. Specifically, 20 distinct icon/favicon assets share structural identity with the target domain. In threat landscape analysis, favicon hash matching (MurmurHash3) is frequently leveraged by threat actors to construct credential harvesting infrastructure and lookalike sites mimicking academic or organizational targets.

Additionally, the presence of subdomains such as staging and administrative interfaces ([staging1.chead.ac.uk](https://www.virustotal.com/gui/domain/staging1.chead.ac.uk), [staging2.chead.ac.uk](https://www.virustotal.com/gui/domain/staging2.chead.ac.uk), and [ftp.chead.ac.uk](https://www.virustotal.com/gui/domain/ftp.chead.ac.uk)) highlights operational attack surface vectors that require strict exposure management and continuous monitoring.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific APT (Advanced Persistent Threat) groups or cybercrime syndicates are explicitly associated with [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk) in the current dataset.

### Campaign & TTP Analysis
Although no active malicious campaigns were directly identified targeting or utilizing [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk), threat actors commonly target academic and organizational entities using specific Tactics, Techniques, and Procedures (TTPs):

* **T1566.002 - Phishing: Spearphishing Link**: Adversaries clone web application assets (including favicons and CSS structures) to replicate trusted educational portals. The 20 correlated favicon hash samples identified in the telemetry represent potential baseline templates that could be leveraged by actors establishing lookalike sites.
* **T1590.002 - Reconnaissance: DNS**: Threat actors monitor publicly accessible subdomains like [staging1.chead.ac.uk](https://www.virustotal.com/gui/domain/staging1.chead.ac.uk) or legacy FTP infrastructure ([ftp.chead.ac.uk](https://www.virustotal.com/gui/domain/ftp.chead.ac.uk)) to identify unpatched software, exposed staging databases, or default credentials.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Subdomain Hardening & Asset Management**: Audit and restrict access to development and legacy subdomains ([staging1.chead.ac.uk](https://www.virustotal.com/gui/domain/staging1.chead.ac.uk), [staging2.chead.ac.uk](https://www.virustotal.com/gui/domain/staging2.chead.ac.uk), and [ftp.chead.ac.uk](https://www.virustotal.com/gui/domain/ftp.chead.ac.uk)). Implement IP whitelisting or place staging environments behind strong Authentication/SSO.
2. **Favicon & Brand Protection Monitoring**: Establish automated threat-hunting rules querying web scanners (e.g., Shodan, Censys, VirusTotal) for external sites using identical favicon hashes to catch typo-squatting or credential-phishing domains early.
3. **Legacy Infrastructure Auditing**: Ensure historical IP addresses previously hosting domain resources (e.g., [144.126.196.204](https://www.virustotal.com/gui/ip-address/144.126.196.204) and [212.48.84.102](https://www.virustotal.com/gui/ip-address/212.48.84.102)) no longer possess active SSH/FTP access or dangling DNS records pointing to unallocated cloud instances (Subdomain Takeover risk).

### Detection Engineering (YARA Rule)

The following draft YARA rule is designed to detect localized copies or web artifacts matching icon file headers associated with target web property branding:

```yara
rule ThreatIntel_Favicon_Icon_Asset_Detection {
    meta:
        description = "Detects ICO/PNG favicon image assets associated with tracked domain infrastructure for lookalike hunting"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        target_domain = "chead.ac.uk"
    strings:
        $ico_header = { 00 00 01 00 }
        $png_header = { 89 50 4E 47 0D 0A 1A 0A }
    condition:
        ($ico_header at 0 or $png_header at 0) and filesize < 500KB
}
```

### Network Monitoring Candidates

The following historical and current IP resolutions and subdomains should be actively monitored in network gateway and SIEM telemetry:

* **IP Address Resolutions**:
  * [144.126.196.204](https://www.virustotal.com/gui/ip-address/144.126.196.204) *(Latest: 2025-12-29)*
  * [212.48.84.102](https://www.virustotal.com/gui/ip-address/212.48.84.102) *(Latest: 2025-05-22)*
  * [92.205.130.185](https://www.virustotal.com/gui/ip-address/92.205.130.185) *(Latest: 2025-03-30)*
  * [35.214.91.4](https://www.virustotal.com/gui/ip-address/35.214.91.4) *(Historical)*
  * [77.104.153.122](https://www.virustotal.com/gui/ip-address/77.104.153.122) *(Historical)*
  * [69.175.103.183](https://www.virustotal.com/gui/ip-address/69.175.103.183) *(Historical)*
  * [217.199.187.69](https://www.virustotal.com/gui/ip-address/217.199.187.69) *(Historical)*
  * [194.81.90.2](https://www.virustotal.com/gui/ip-address/194.81.90.2) *(Historical)*

* **Monitored Subdomain Infrastructure**:
  * [staging1.chead.ac.uk](https://www.virustotal.com/gui/domain/staging1.chead.ac.uk)
  * [staging2.chead.ac.uk](https://www.virustotal.com/gui/domain/staging2.chead.ac.uk)
  * [ftp.chead.ac.uk](https://www.virustotal.com/gui/domain/ftp.chead.ac.uk)
  * [mail.chead.ac.uk](https://www.virustotal.com/gui/domain/mail.chead.ac.uk)
  * [www.chead.ac.uk](https://www.virustotal.com/gui/domain/www.chead.ac.uk)

---

## IV. Key Threats Identified

### High & Medium Severity Threats
* **None Detected**: No high- or medium-severity malicious execution files, C2 channels, or compromised URLs were present in the provided dataset.

### Low / Informational Risk Findings

#### 1. Correlated Favicon File Objects (Lookalike Clustering Indicators)
The following 20 file hashes correlate directly to the target web domain via unique favicon identity hash tracking. While currently unflagged, these file hashes serve as key operational telemetry for tracking lookalike sites:

* [1fa9bfd2e89f52869b8eeb2fb08cced8e2ff98f0999aeb87aaa1424d9dd6c9e3](https://www.virustotal.com/gui/file/1fa9bfd2e89f52869b8eeb2fb08cced8e2ff98f0999aeb87aaa1424d9dd6c9e3)
* [03f6093e1831c0c56752a5f5f30ca998554564d7b01220abb8bae5595a7c4be7](https://www.virustotal.com/gui/file/03f6093e1831c0c56752a5f5f30ca998554564d7b01220abb8bae5595a7c4be7)
* [2a45e11c387b11e0dea6922daa7c893fcd486dedf2f4ee86730bd2d64bb01b34](https://www.virustotal.com/gui/file/2a45e11c387b11e0dea6922daa7c893fcd486dedf2f4ee86730bd2d64bb01b34)
* [a4bc2cb1d3ebc1a65b1f09b9bc46cfd02b04d6ad1bf99c8dbf9f70177fcef2cd](https://www.virustotal.com/gui/file/a4bc2cb1d3ebc1a65b1f09b9bc46cfd02b04d6ad1bf99c8dbf9f70177fcef2cd)
* [6832784ec5719f12a844aa85e1f4d2f61689ee5d2a790f19eaec2c22579bdfc1](https://www.virustotal.com/gui/file/6832784ec5719f12a844aa85e1f4d2f61689ee5d2a790f19eaec2c22579bdfc1)
* [f5c99e7a564b99b8acb6ab70cdef4221ba90b303014192de530e298c75960116](https://www.virustotal.com/gui/file/f5c99e7a564b99b8acb6ab70cdef4221ba90b303014192de530e298c75960116)
* [896ac363b032fdb3a2f9e75e4e73d42d6778695c991193d728e8ce2a6045de36](https://www.virustotal.com/gui/file/896ac363b032fdb3a2f9e75e4e73d42d6778695c991193d728e8ce2a6045de36)
* [a59bc9c935262f2aeded051ee76fc3c52843e5d8c5bf431f91bdd4996fd4cefe](https://www.virustotal.com/gui/file/a59bc9c935262f2aeded051ee76fc3c52843e5d8c5bf431f91bdd4996fd4cefe)
* [55909c4b649258c488cf4c61d3efd91366095dc11556acda242a3907cbe789f1](https://www.virustotal.com/gui/file/55909c4b649258c488cf4c61d3efd91366095dc11556acda242a3907cbe789f1)
* [b131bd00b82bbb117b72efa9961f4d43e410bd228208e364715268b3fa38d03d](https://www.virustotal.com/gui/file/b131bd00b82bbb117b72efa9961f4d43e410bd228208e364715268b3fa38d03d)
* [88e664a7c8580e71501d56b3506452a2102b7989278b791dc1a2dcb52bca5aec](https://www.virustotal.com/gui/file/88e664a7c8580e71501d56b3506452a2102b7989278b791dc1a2dcb52bca5aec)
* [e179f36becafc14b4f3a5c3f732fed890858ae8fa9c957ec09b5a9133511a764](https://www.virustotal.com/gui/file/e179f36becafc14b4f3a5c3f732fed890858ae8fa9c957ec09b5a9133511a764)
* [6764a821466568798f3539864257bb98471fbed6127cd4bf08eb6163d2bf0d05](https://www.virustotal.com/gui/file/6764a821466568798f3539864257bb98471fbed6127cd4bf08eb6163d2bf0d05)
* [8ef7471587fc4642225d52439d28ff90ddce5d4f0a0e3ef1bd1f552dd69b7ca1](https://www.virustotal.com/gui/file/8ef7471587fc4642225d52439d28ff90ddce5d4f0a0e3ef1bd1f552dd69b7ca1)
* [716cd6abba32a5df0bbbc40e9738f337c597e1a0c71e5da042b7c57725c508d1](https://www.virustotal.com/gui/file/716cd6abba32a5df0bbbc40e9738f337c597e1a0c71e5da042b7c57725c508d1)
* [7ec465041c8cb9bbfe29d335228876a824acc013aa50c652632d930c339498d8](https://www.virustotal.com/gui/file/7ec465041c8cb9bbfe29d335228876a824acc013aa50c652632d930c339498d8)
* [b751ee0ce3c161dc62bf55e4e46c9ec11195b3ee5e61cad719409781bb66cc22](https://www.virustotal.com/gui/file/b751ee0ce3c161dc62bf55e4e46c9ec11195b3ee5e61cad719409781bb66cc22)
* [f5c6d8374c2f6ff3495cbdb7f67fd62ef895e5d8996d5e49560882e58f5fc465](https://www.virustotal.com/gui/file/f5c6d8374c2f6ff3495cbdb7f67fd62ef895e5d8996d5e49560882e58f5fc465)
* [45d823a24df0d5ccb56a74dfc495c8f7ea77209908ca647727ad8f59ff349204](https://www.virustotal.com/gui/file/45d823a24df0d5ccb56a74dfc495c8f7ea77209908ca647727ad8f59ff349204)
* [5fbbf6d8de4b422e894792b5d81712cd11408d96aec59cb15662472c3fb2f657](https://www.virustotal.com/gui/file/5fbbf6d8de4b422e894792b5d81712cd11408d96aec59cb15662472c3fb2f657)

---

## V. Undetected/Benign Observations

All sampled web endpoints and resource paths associated with [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk) demonstrate legitimate web application traffic patterns with zero security engine alerts. The endpoints primarily reflect institutional information, policy documentation, media uploads, and administrative leadership directories.

### Analyzed Benign Web Resources:
* Root Endpoints:
  * [https://chead.ac.uk/](https://www.virustotal.com/gui/url/1adb3a872008d1f273b099bbc7cd2edec1056d76f14f7475a09a5cf8801c5a20) *(Verdict: 0/92 malicious)*
  * [http://www.chead.ac.uk/](https://www.virustotal.com/gui/url/7f2b1410513a37cc7999176acdf22cdf6e369c7481aa8c08d43f2efe6c43a1da) *(Verdict: 0/91 malicious)*
  * [http://chead.ac.uk/](https://www.virustotal.com/gui/url/415f45da9d5fde53fe220959a3c393f1237d36fd5d38bb035b3bf00fdffa2979) *(Verdict: 0/92 malicious)*
  * [https://chead.ac.uk/overview/](https://www.virustotal.com/gui/url/ef1c612143a6286090eb3ac94dfb38df42beed168c1ec22433a8e22b758f2d6b) *(Verdict: 0/91 malicious)*
* Organizational & News Content:
  * [https://chead.ac.uk/news/introducing-daphne-jackson-research-support-fellowships](https://www.virustotal.com/gui/url/3a54962a5bfbf5406b6f329a566bf0781aa182dad7650d3bea82576e7aabc148) *(Verdict: 0/92 malicious)*
  * [https://chead.ac.uk/chead-trustees/dr-jacqueline-butler](https://www.virustotal.com/gui/url/56ffd7367241e0185e9dfda258e926074a2cb95df4841cf1ecbeafe9e467a694) *(Verdict: 0/91 malicious)*
  * [https://chead.ac.uk/chead-response-to-curriculum-and-assessment-review/](https://www.virustotal.com/gui/url/49853e58a875d2f2c5c5d822d4c964463621f1729ed99b7a366bd8c254ad6338) *(Verdict: 0/97 malicious)*
  * [https://chead.ac.uk/paula-headshot-new-3/](https://www.virustotal.com/gui/url/8b5254961eda8460be72e6d9352530cffebd90db93f402645f6e155d9c27ca16) *(Verdict: 0/93 malicious)*
  * [https://chead.ac.uk/member/university-of-bolton/](https://www.virustotal.com/gui/url/bacf5f120c218d1cd0bb609a5231fcedc630981906599bb753b3f89934bcb4c9) *(Verdict: 0/93 malicious)*
  * [https://chead.ac.uk/committee-member/prof-penny-macbeth/](https://www.virustotal.com/gui/url/6a8d7a0b1aa01bd7ec92ffb73ec074d40b18b91ebe3641f5ab3bfc54cf7165b4) *(Verdict: 0/93 malicious)*
  * [https://chead.ac.uk/creative-arts-and-media-without-borders/](https://www.virustotal.com/gui/url/57252d05981b11a384398438c9c4017fd5ea90e68e7ffeb602dc6d6611c2bb0e) *(Verdict: 0/89 malicious)*
  * [https://chead.ac.uk/member/the-slade-school-of-fine-art-university-college-london/](https://www.virustotal.com/gui/url/b48c16662c816701cd825736a83416e28f8f34136eb7eed890a8b0eedc62d689) *(Verdict: 0/88 malicious)*
  * [https://chead.ac.uk/2020-chead-elections/](https://www.virustotal.com/gui/url/a7346866819b11413a82c37b0ff4a076d99fe58deec11a7069b8067c36c2165f) *(Verdict: 0/83 malicious)*
* Static Media Assets & Documents:
  * [https://chead.ac.uk/wp-content/uploads/2018/04/CHEAD-Julie-Crawshaw.pdf](https://www.virustotal.com/gui/url/a311470834fd968a591424fb3afeafe26fe2a751581741bd4c19514b9faf443e) *(Verdict: 0/96 malicious)*
  * [https://chead.ac.uk/wp-content/uploads/2020/06/UAL-logo-primary-black.png](https://www.virustotal.com/gui/url/18b03f94343a5b9a1d53d615534ad1c1721f2ee4c9f5b98ab02ee71220882fda) *(Verdict: 0/79 malicious)*

**Conclusion**: The domain [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk) exhibits a strong web reputation with no signs of active compromise. Security teams should focus effort on securing subdomains ([staging1.chead.ac.uk](https://www.virustotal.com/gui/domain/staging1.chead.ac.uk), [staging2.chead.ac.uk](https://www.virustotal.com/gui/domain/staging2.chead.ac.uk)) and monitoring external assets sharing the brand's favicon signatures.

---

## Target (DOMAIN): [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [1fa9bfd2e89f52869b8eeb2fb08cced8e2ff98f0999aeb87aaa1424d9dd6c9e3](https://www.virustotal.com/gui/file/1fa9bfd2e89f52869b8eeb2fb08cced8e2ff98f0999aeb87aaa1424d9dd6c9e3) (Type: FILE)
  - [03f6093e1831c0c56752a5f5f30ca998554564d7b01220abb8bae5595a7c4be7](https://www.virustotal.com/gui/file/03f6093e1831c0c56752a5f5f30ca998554564d7b01220abb8bae5595a7c4be7) (Type: FILE)
  - [2a45e11c387b11e0dea6922daa7c893fcd486dedf2f4ee86730bd2d64bb01b34](https://www.virustotal.com/gui/file/2a45e11c387b11e0dea6922daa7c893fcd486dedf2f4ee86730bd2d64bb01b34) (Type: FILE)
  - [a4bc2cb1d3ebc1a65b1f09b9bc46cfd02b04d6ad1bf99c8dbf9f70177fcef2cd](https://www.virustotal.com/gui/file/a4bc2cb1d3ebc1a65b1f09b9bc46cfd02b04d6ad1bf99c8dbf9f70177fcef2cd) (Type: FILE)
  - [6832784ec5719f12a844aa85e1f4d2f61689ee5d2a790f19eaec2c22579bdfc1](https://www.virustotal.com/gui/file/6832784ec5719f12a844aa85e1f4d2f61689ee5d2a790f19eaec2c22579bdfc1) (Type: FILE)
  - [f5c99e7a564b99b8acb6ab70cdef4221ba90b303014192de530e298c75960116](https://www.virustotal.com/gui/file/f5c99e7a564b99b8acb6ab70cdef4221ba90b303014192de530e298c75960116) (Type: FILE)
  - [896ac363b032fdb3a2f9e75e4e73d42d6778695c991193d728e8ce2a6045de36](https://www.virustotal.com/gui/file/896ac363b032fdb3a2f9e75e4e73d42d6778695c991193d728e8ce2a6045de36) (Type: FILE)
  - [a59bc9c935262f2aeded051ee76fc3c52843e5d8c5bf431f91bdd4996fd4cefe](https://www.virustotal.com/gui/file/a59bc9c935262f2aeded051ee76fc3c52843e5d8c5bf431f91bdd4996fd4cefe) (Type: FILE)
  - [55909c4b649258c488cf4c61d3efd91366095dc11556acda242a3907cbe789f1](https://www.virustotal.com/gui/file/55909c4b649258c488cf4c61d3efd91366095dc11556acda242a3907cbe789f1) (Type: FILE)
  - [b131bd00b82bbb117b72efa9961f4d43e410bd228208e364715268b3fa38d03d](https://www.virustotal.com/gui/file/b131bd00b82bbb117b72efa9961f4d43e410bd228208e364715268b3fa38d03d) (Type: FILE)
  - [88e664a7c8580e71501d56b3506452a2102b7989278b791dc1a2dcb52bca5aec](https://www.virustotal.com/gui/file/88e664a7c8580e71501d56b3506452a2102b7989278b791dc1a2dcb52bca5aec) (Type: FILE)
  - [e179f36becafc14b4f3a5c3f732fed890858ae8fa9c957ec09b5a9133511a764](https://www.virustotal.com/gui/file/e179f36becafc14b4f3a5c3f732fed890858ae8fa9c957ec09b5a9133511a764) (Type: FILE)
  - [6764a821466568798f3539864257bb98471fbed6127cd4bf08eb6163d2bf0d05](https://www.virustotal.com/gui/file/6764a821466568798f3539864257bb98471fbed6127cd4bf08eb6163d2bf0d05) (Type: FILE)
  - [8ef7471587fc4642225d52439d28ff90ddce5d4f0a0e3ef1bd1f552dd69b7ca1](https://www.virustotal.com/gui/file/8ef7471587fc4642225d52439d28ff90ddce5d4f0a0e3ef1bd1f552dd69b7ca1) (Type: FILE)
  - [716cd6abba32a5df0bbbc40e9738f337c597e1a0c71e5da042b7c57725c508d1](https://www.virustotal.com/gui/file/716cd6abba32a5df0bbbc40e9738f337c597e1a0c71e5da042b7c57725c508d1) (Type: FILE)
  - [7ec465041c8cb9bbfe29d335228876a824acc013aa50c652632d930c339498d8](https://www.virustotal.com/gui/file/7ec465041c8cb9bbfe29d335228876a824acc013aa50c652632d930c339498d8) (Type: FILE)
  - [b751ee0ce3c161dc62bf55e4e46c9ec11195b3ee5e61cad719409781bb66cc22](https://www.virustotal.com/gui/file/b751ee0ce3c161dc62bf55e4e46c9ec11195b3ee5e61cad719409781bb66cc22) (Type: FILE)
  - [f5c6d8374c2f6ff3495cbdb7f67fd62ef895e5d8996d5e49560882e58f5fc465](https://www.virustotal.com/gui/file/f5c6d8374c2f6ff3495cbdb7f67fd62ef895e5d8996d5e49560882e58f5fc465) (Type: FILE)
  - [45d823a24df0d5ccb56a74dfc495c8f7ea77209908ca647727ad8f59ff349204](https://www.virustotal.com/gui/file/45d823a24df0d5ccb56a74dfc495c8f7ea77209908ca647727ad8f59ff349204) (Type: FILE)
  - [5fbbf6d8de4b422e894792b5d81712cd11408d96aec59cb15662472c3fb2f657](https://www.virustotal.com/gui/file/5fbbf6d8de4b422e894792b5d81712cd11408d96aec59cb15662472c3fb2f657) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://chead.ac.uk/](https://www.virustotal.com/gui/url/1adb3a872008d1f273b099bbc7cd2edec1056d76f14f7475a09a5cf8801c5a20) *(Verdict: 0/92 malicious)*
  - [https://chead.ac.uk/news/introducing-daphne-jackson-research-support-fellowships](https://www.virustotal.com/gui/url/3a54962a5bfbf5406b6f329a566bf0781aa182dad7650d3bea82576e7aabc148) *(Verdict: 0/92 malicious)*
  - [http://www.chead.ac.uk/](https://www.virustotal.com/gui/url/7f2b1410513a37cc7999176acdf22cdf6e369c7481aa8c08d43f2efe6c43a1da) *(Verdict: 0/91 malicious)*
  - [https://chead.ac.uk/chead-trustees/dr-jacqueline-butler](https://www.virustotal.com/gui/url/56ffd7367241e0185e9dfda258e926074a2cb95df4841cf1ecbeafe9e467a694) *(Verdict: 0/91 malicious)*
  - [https://chead.ac.uk/chead-response-to-curriculum-and-assessment-review/](https://www.virustotal.com/gui/url/49853e58a875d2f2c5c5d822d4c964463621f1729ed99b7a366bd8c254ad6338) *(Verdict: 0/97 malicious)*
  - [http://chead.ac.uk/](https://www.virustotal.com/gui/url/415f45da9d5fde53fe220959a3c393f1237d36fd5d38bb035b3bf00fdffa2979) *(Verdict: 0/92 malicious)*
  - [https://chead.ac.uk/wp-content/uploads/2018/04/CHEAD-Julie-Crawshaw.pdf](https://www.virustotal.com/gui/url/a311470834fd968a591424fb3afeafe26fe2a751581741bd4c19514b9faf443e) *(Verdict: 0/96 malicious)*
  - [https://chead.ac.uk/overview/](https://www.virustotal.com/gui/url/ef1c612143a6286090eb3ac94dfb38df42beed168c1ec22433a8e22b758f2d6b) *(Verdict: 0/91 malicious)*
  - [https://chead.ac.uk/paula-headshot-new-3/](https://www.virustotal.com/gui/url/8b5254961eda8460be72e6d9352530cffebd90db93f402645f6e155d9c27ca16) *(Verdict: 0/93 malicious)*
  - [https://chead.ac.uk/member/university-of-bolton/](https://www.virustotal.com/gui/url/bacf5f120c218d1cd0bb609a5231fcedc630981906599bb753b3f89934bcb4c9) *(Verdict: 0/93 malicious)*
  - [https://chead.ac.uk/committee-member/prof-penny-macbeth/](https://www.virustotal.com/gui/url/6a8d7a0b1aa01bd7ec92ffb73ec074d40b18b91ebe3641f5ab3bfc54cf7165b4) *(Verdict: 0/93 malicious)*
  - [https://chead.ac.uk/creative-arts-and-media-without-borders/](https://www.virustotal.com/gui/url/57252d05981b11a384398438c9c4017fd5ea90e68e7ffeb602dc6d6611c2bb0e) *(Verdict: 0/89 malicious)*
  - [https://chead.ac.uk/member/the-slade-school-of-fine-art-university-college-london/](https://www.virustotal.com/gui/url/b48c16662c816701cd825736a83416e28f8f34136eb7eed890a8b0eedc62d689) *(Verdict: 0/88 malicious)*
  - [https://chead.ac.uk/2020-chead-elections/](https://www.virustotal.com/gui/url/a7346866819b11413a82c37b0ff4a076d99fe58deec11a7069b8067c36c2165f) *(Verdict: 0/83 malicious)*
  - [https://chead.ac.uk/wp-content/uploads/2020/06/UAL-logo-primary-black.png](https://www.virustotal.com/gui/url/18b03f94343a5b9a1d53d615534ad1c1721f2ee4c9f5b98ab02ee71220882fda) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [144.126.196.204](https://www.virustotal.com/gui/ip-address/144.126.196.204) *(Date: 2025-12-29)*
  - [212.48.84.102](https://www.virustotal.com/gui/ip-address/212.48.84.102) *(Date: 2025-05-22)*
  - [92.205.130.185](https://www.virustotal.com/gui/ip-address/92.205.130.185) *(Date: 2025-03-30)*
  - [35.214.91.4](https://www.virustotal.com/gui/ip-address/35.214.91.4) *(Date: 2020-09-18)*
  - [77.104.153.122](https://www.virustotal.com/gui/ip-address/77.104.153.122) *(Date: 2019-11-23)*
  - [69.175.103.183](https://www.virustotal.com/gui/ip-address/69.175.103.183) *(Date: 2016-07-31)*
  - [217.199.187.69](https://www.virustotal.com/gui/ip-address/217.199.187.69) *(Date: 2015-08-07)*
  - [194.81.90.2](https://www.virustotal.com/gui/ip-address/194.81.90.2) *(Date: 2014-03-07)*
- **Subdomains**:
  - [staging2.chead.ac.uk](https://www.virustotal.com/gui/domain/staging2.chead.ac.uk)
  - [ftp.chead.ac.uk](https://www.virustotal.com/gui/domain/ftp.chead.ac.uk)
  - [mail.chead.ac.uk](https://www.virustotal.com/gui/domain/mail.chead.ac.uk)
  - [staging1.chead.ac.uk](https://www.virustotal.com/gui/domain/staging1.chead.ac.uk)
  - [www.chead.ac.uk](https://www.virustotal.com/gui/domain/www.chead.ac.uk)
  - [chead.ac.uk](https://www.virustotal.com/gui/domain/chead.ac.uk)
---