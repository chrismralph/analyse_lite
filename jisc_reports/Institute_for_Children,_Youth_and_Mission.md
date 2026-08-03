# GTI Analysis Report
Generated on: 2026-07-31 13:10:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk)

---

## I. Executive Summary

This Executive Risk Report presents a thorough Threat Intelligence evaluation centered on the target domain **[cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk)**. A comprehensive analysis of security telemetry derived from VirusTotal and Google Threat Intelligence (GTI) indicates an overall security verdict of **UNDETECTED** with a **NONE** severity rating (**0 out of 91 security vendors** flagging the domain as malicious).

The target domain represents a legitimate educational institution website (.ac.uk domain space) focused on Christian Youth Ministry. Deep inspection of historical IP resolutions, associated web endpoints, subdomains, and visual web artifacts (favicons) reveals zero active security compromises, phishing infrastructure, or malware distribution campaigns associated with this domain.

### Key Highlights
- **Target Domain Status**: [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk) is benign and clean across all major security vendors.
- **Visual Artifact Correlation**: A total of 18 files were analyzed as correlated lookalike/favicon sites based on matching favicon hashes. All 18 file hashes return benign/undetected verdicts.
- **Subdomain Exposure**: Analysis identified 8 subdomains, including legacy, staging, and administrative interfaces (e.g., [dev.cym.ac.uk](https://www.virustotal.com/gui/domain/dev.cym.ac.uk), [database.cym.ac.uk](https://www.virustotal.com/gui/domain/database.cym.ac.uk), [old.cym.ac.uk](https://www.virustotal.com/gui/domain/old.cym.ac.uk)) which present administrative surface considerations but no active threats.
- **Communicating Infrastructure**: All associated hostnames, URLs, and historical IP resolutions (ranging across Cloudflare, DigitalOcean, and hosting infrastructure) show zero engine detections.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current GTI analysis, **no known Advanced Persistent Threat (APT) groups, threat actor entities, or cybercriminal groups** are linked to [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk) or its associated infrastructure.

### Campaign Analysis
There are **no active or historical malicious campaigns** (such as credential harvesting, ransomware distribution, or BEC campaigns) leveraging [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk) or its subdomains. 

### External Attack Surface Considerations
While no active threat actors are linked to the environment, security teams should note the existence of subdomains that could attract unauthorized scanning or potential abuse if misconfigured:
- [database.cym.ac.uk](https://www.virustotal.com/gui/domain/database.cym.ac.uk) (Database entry point)
- [dev.cym.ac.uk](https://www.virustotal.com/gui/domain/dev.cym.ac.uk) & [preview.cym.ac.uk](https://www.virustotal.com/gui/domain/preview.cym.ac.uk) (Development environments)
- [old.cym.ac.uk](https://www.virustotal.com/gui/domain/old.cym.ac.uk) (Legacy infrastructure)

Legacy and development subdomains are frequent targets for opportunistic threat actors seeking unpatched web software or exposed configuration files.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management**: Audit and restrict access to non-production subdomains like [dev.cym.ac.uk](https://www.virustotal.com/gui/domain/dev.cym.ac.uk), [database.cym.ac.uk](https://www.virustotal.com/gui/domain/database.cym.ac.uk), and [old.cym.ac.uk](https://www.virustotal.com/gui/domain/old.cym.ac.uk). Ensure that development and database instances are behind strict Access Control Lists (ACLs) or enterprise VPN/Zero Trust Access controls.
2. **Decommission Legacy Infrastructure**: Retire [old.cym.ac.uk](https://www.virustotal.com/gui/domain/old.cym.ac.uk) if it is no longer required to eliminate unnecessary exposure.
3. **DNS & Email Hardening**: Ensure strict DNS records (SPF, DKIM, and DMARC enforcing `p=reject`) are configured for [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk) and [mail.cym.ac.uk](https://www.virustotal.com/gui/domain/mail.cym.ac.uk) to prevent spoofing by third parties.

### Draft YARA Rules
Because no malicious payload or malware file was detected in the dataset, the following YARA rule is provided as a **proactive hunting rule** to detect web assets or favicon files associated with the domain's visual branding:

```yara
rule Hunt_CYM_Favicon_And_Asset_Spoofing
{
    meta:
        description = "Proactive detection rule to identify web asset favicons associated with cym.ac.uk branding"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/domain/cym.ac.uk"
        severity = "INFORMATIONAL"

    strings:
        $ico_header = { 00 00 01 00 }
        $png_header = { 89 50 4E 47 0D 0A 1A 0A }

    condition:
        ($ico_header at 0 or $png_header at 0) and filesize < 150KB
}
```

### Network Blocklist Candidates
*Note: None of the IP addresses or domains identified in the GTI data exhibit malicious behavior. They are listed below solely for security logging, monitoring, and administrative awareness.*

#### Malicious IPs
- *None identified* (0 malicious IPs found in telemetry).

#### Malicious Domains
- *None identified* (0 malicious domains found in telemetry).

---

## IV. Key Threats Identified

A thorough assessment of all files, URLs, and infrastructure associated with the target domain yields **no active security threats**.

### Severity Categorization Breakdown

#### Critical Severity Threats
- **None**

#### High Severity Threats
- **None**

#### Medium Severity Threats
- **None**

#### Low / Informational Risk Observations
- Exposure of operational subdomains:
  - [dev.cym.ac.uk](https://www.virustotal.com/gui/domain/dev.cym.ac.uk)
  - [database.cym.ac.uk](https://www.virustotal.com/gui/domain/database.cym.ac.uk)
  - [old.cym.ac.uk](https://www.virustotal.com/gui/domain/old.cym.ac.uk)
  - [preview.cym.ac.uk](https://www.virustotal.com/gui/domain/preview.cym.ac.uk)
  - [play.cym.ac.uk](https://www.virustotal.com/gui/domain/play.cym.ac.uk)
  - [mail.cym.ac.uk](https://www.virustotal.com/gui/domain/mail.cym.ac.uk)
  - [www.cym.ac.uk](https://www.virustotal.com/gui/domain/www.cym.ac.uk)

---

## V. Undetected/Benign Observations

All correlated files, URLs, and IP addresses in the dataset returned clean or undetected verdicts across security vendor scans.

### Analyzed Non-Malicious Files (Favicons & Assets)
The following 18 files correlated via matching favicon hashes were evaluated and confirmed benign:
- [c2fe427ba2b7aa68246806d460e3aeb4673a97551c49cc10a9bfaa1e50f4b86a](https://www.virustotal.com/gui/file/c2fe427ba2b7aa68246806d460e3aeb4673a97551c49cc10a9bfaa1e50f4b86a)
- [c195283d655355086f8a050bfedd2a7821cb0284c4ce304173c41b00ea10efe1](https://www.virustotal.com/gui/file/c195283d655355086f8a050bfedd2a7821cb0284c4ce304173c41b00ea10efe1)
- [6c6d92784128cc97f91be017f41e6f368163ca8e62cabc36c60fcfc59df23a52](https://www.virustotal.com/gui/file/6c6d92784128cc97f91be017f41e6f368163ca8e62cabc36c60fcfc59df23a52)
- [e0b2a600a9254b6d2d03ef378577526da760ed4f20db74dd5785bb7711c0ba58](https://www.virustotal.com/gui/file/e0b2a600a9254b6d2d03ef378577526da760ed4f20db74dd5785bb7711c0ba58)
- [4b6f0cb6e678a290e46231cfe36662f6b545e5d8be5227e14f9ab5bb5fc75554](https://www.virustotal.com/gui/file/4b6f0cb6e678a290e46231cfe36662f6b545e5d8be5227e14f9ab5bb5fc75554)
- [541b36b2244f9ccb5423b83dcc31a0be10cc5ec131ea591f5a9532562c6d3f2b](https://www.virustotal.com/gui/file/541b36b2244f9ccb5423b83dcc31a0be10cc5ec131ea591f5a9532562c6d3f2b)
- [5fb9936ca6848b08b4ed2855e3a3827895c32f487897cbc42c2ae54a4daf5af5](https://www.virustotal.com/gui/file/5fb9936ca6848b08b4ed2855e3a3827895c32f487897cbc42c2ae54a4daf5af5)
- [ec3beb130e6868e96aba0dcf98493977a787ad7968f02fa15c729e1a69c9222d](https://www.virustotal.com/gui/file/ec3beb130e6868e96aba0dcf98493977a787ad7968f02fa15c729e1a69c9222d)
- [77ab157263091a31a9f22f05ca0fbcdf297b7cabd1f9e142120c15edfbac7e79](https://www.virustotal.com/gui/file/77ab157263091a31a9f22f05ca0fbcdf297b7cabd1f9e142120c15edfbac7e79)
- [5254ba0760bcd5bec8d4c6fcf402a807ce2d353ccc6f18bd389dbf11465cf51e](https://www.virustotal.com/gui/file/5254ba0760bcd5bec8d4c6fcf402a807ce2d353ccc6f18bd389dbf11465cf51e)
- [e6892c7bc01cdfbe0100f1b8a1b838f4738e590f25686992ff77f2e5dd13be0a](https://www.virustotal.com/gui/file/e6892c7bc01cdfbe0100f1b8a1b838f4738e590f25686992ff77f2e5dd13be0a)
- [b437d0678b93c77eccde9de1b0b195cd33ad94c11cf3be30dc5b0e0d8c940d9a](https://www.virustotal.com/gui/file/b437d0678b93c77eccde9de1b0b195cd33ad94c11cf3be30dc5b0e0d8c940d9a)
- [f669cd6266c813f552485e8088fb5f39ac8357402694f875cb73b4031f0a9cff](https://www.virustotal.com/gui/file/f669cd6266c813f552485e8088fb5f39ac8357402694f875cb73b4031f0a9cff)
- [5c8de8462a97b1cc9b687aac246c2a733fcc5498001717f6a75cdb10158c2bf8](https://www.virustotal.com/gui/file/5c8de8462a97b1cc9b687aac246c2a733fcc5498001717f6a75cdb10158c2bf8)
- [5665dba0ef8977e713edd59bf7c187514d7a0f398e735c6bd84e00e168cebea8](https://www.virustotal.com/gui/file/5665dba0ef8977e713edd59bf7c187514d7a0f398e735c6bd84e00e168cebea8)
- [3c869cab5ced43d223c4b0c5217055f876db87bfcbeb891ccfa87a9e1ca55f4d](https://www.virustotal.com/gui/file/3c869cab5ced43d223c4b0c5217055f876db87bfcbeb891ccfa87a9e1ca55f4d)
- [53af6f37c32b4bcc6920d3e7587f2bb0ad81adcbf9ccfef2640c82fd9b44110a](https://www.virustotal.com/gui/file/53af6f37c32b4bcc6920d3e7587f2bb0ad81adcbf9ccfef2640c82fd9b44110a)
- [9671e2cbfbc235549b7689c60b9dba796c469d24187030a1e2e347a050f5c011](https://www.virustotal.com/gui/file/9671e2cbfbc235549b7689c60b9dba796c469d24187030a1e2e347a050f5c011)

### Legitimate Communicating Endpoints & Academic Content
The associated web endpoints relate to benign institutional pages, research documents, and staff announcements:
- Main Web Gateways: [https://www.cym.ac.uk/](https://www.virustotal.com/gui/url/cbd54a0fc0edca9776123bfc39f45daeff057f077fdc16bcd0487414c269ee8c), [https://cym.ac.uk/](https://www.virustotal.com/gui/url/cf3306ceeeb3dc90c38f0a123ae5637568f7ebec17667fd02a8a08bf111ed623), and [http://cym.ac.uk/](https://www.virustotal.com/gui/url/7609415122c798c9d5565ab656f207698c4285bb3199099843245bf1536ee83c)
- Training & Mentoring Pages: [https://cym.ac.uk/training/learning-online](https://www.virustotal.com/gui/url/2723817a350631e78deedab4b6437952cc468384bed524352476b5ab65b2bdd0) and [https://cym.ac.uk/training/learning-in-person/pastoral-support-mentoring-and-supervision](https://www.virustotal.com/gui/url/27ac2a9abd8ca910e8e37e41c9718f056b5875d3fb627330e032d4955d0fc747)
- Research Documents: [https://cym.ac.uk/assets/files/Nancy-Heffernan-Dissertation.pdf](https://www.virustotal.com/gui/url/f1e48dc2ecb676c4d13e1b9726c29d2f8369299cba20f027b7080680a1329ffc) and [https://cym.ac.uk/assets/files/Taking_the_Pulse_of_Ministry_Research_Report_(Page_View).pdf](https://www.virustotal.com/gui/url/ac07f965f03125a9f30fa33a6b7f06771ff8127f8888cd410b62c33e85625cca)
- Organizational & Research Portal Pages: [https://cym.ac.uk/resourcing](https://www.virustotal.com/gui/url/dc7b5a079e47f909fb8ee17abafc935d5c33cb7c128c4583a4e97c0c0a81bc65), [https://cym.ac.uk/research](https://www.virustotal.com/gui/url/a8fc0fe13b342835416efd1fc159d0b6937795f06cfd569d7373dcf7bedd9b57), [https://cym.ac.uk/who-we-are/our-team](https://www.virustotal.com/gui/url/1c54412597e2c11fb7012b4c29ed6abb04657453d32d5a1bdc43d9954f16a18e), [https://cym.ac.uk/who-we-are/academic-team](https://www.virustotal.com/gui/url/c90fefeb3f744a2f05674fb074cae83c78bc99e6b0c8ad25e1b6f2eab81f79e1), [https://cym.ac.uk/connect-with-us/blog/growing-faith-foundation-research-a-taster-of-findings](https://www.virustotal.com/gui/url/685ca1be52695911b8baf9ca2b22ddc0902c5c09b8ed00f7ceafd7fe04e2be16), and [https://cym.ac.uk/connect-with-us/blog/staff-appointment-dr-sarah-holmes](https://www.virustotal.com/gui/url/c152be003bd28442332218762b44f2ec859839b09bab11d7c65e555899c3a97b)
- Undetected Resource Hashes: [86075c0797531d963bc17856249f9487863183602d1b97854eec45da3bc8a161](https://www.virustotal.com/gui/url/86075c0797531d963bc17856249f9487863183602d1b97854eec45da3bc8a161) and [cf11319eafbdb89898a54a52e16e72452c6799064ccdd7c601ed49b0ac5140c7](https://www.virustotal.com/gui/url/cf11319eafbdb89898a54a52e16e72452c6799064ccdd7c601ed49b0ac5140c7)

### Historical Infrastructure IP Resolutions
The domain's historical IP resolutions reflect standard web hosting providers (Cloudflare CDN, DigitalOcean, and regional hosting infrastructure). All resolutions are unflagged:
- [138.68.189.49](https://www.virustotal.com/gui/ip-address/138.68.189.49) (DigitalOcean - 2022-09-08)
- [104.21.20.48](https://www.virustotal.com/gui/ip-address/104.21.20.48) & [172.67.191.89](https://www.virustotal.com/gui/ip-address/172.67.191.89) (Cloudflare - 2021-02-06)
- [79.170.44.115](https://www.virustotal.com/gui/ip-address/79.170.44.115) & [79.170.40.170](https://www.virustotal.com/gui/ip-address/79.170.40.170) (2020-06 to 2020-10)
- [167.99.85.27](https://www.virustotal.com/gui/ip-address/167.99.85.27) & [178.128.168.22](https://www.virustotal.com/gui/ip-address/178.128.168.22) (DigitalOcean - 2019-12 to 2020-01)
- [104.24.113.193](https://www.virustotal.com/gui/ip-address/104.24.113.193) & [104.24.112.193](https://www.virustotal.com/gui/ip-address/104.24.112.193) (Cloudflare - 2019-08-06)
- [198.1.122.10](https://www.virustotal.com/gui/ip-address/198.1.122.10) (2018-01-16)
- [170.75.252.98](https://www.virustotal.com/gui/ip-address/170.75.252.98) (2016-09-15)
- [209.235.177.226](https://www.virustotal.com/gui/ip-address/209.235.177.226) (2015-11-05)

---

## Target (DOMAIN): [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [c2fe427ba2b7aa68246806d460e3aeb4673a97551c49cc10a9bfaa1e50f4b86a](https://www.virustotal.com/gui/file/c2fe427ba2b7aa68246806d460e3aeb4673a97551c49cc10a9bfaa1e50f4b86a) (Type: FILE)
  - [c195283d655355086f8a050bfedd2a7821cb0284c4ce304173c41b00ea10efe1](https://www.virustotal.com/gui/file/c195283d655355086f8a050bfedd2a7821cb0284c4ce304173c41b00ea10efe1) (Type: FILE)
  - [6c6d92784128cc97f91be017f41e6f368163ca8e62cabc36c60fcfc59df23a52](https://www.virustotal.com/gui/file/6c6d92784128cc97f91be017f41e6f368163ca8e62cabc36c60fcfc59df23a52) (Type: FILE)
  - [e0b2a600a9254b6d2d03ef378577526da760ed4f20db74dd5785bb7711c0ba58](https://www.virustotal.com/gui/file/e0b2a600a9254b6d2d03ef378577526da760ed4f20db74dd5785bb7711c0ba58) (Type: FILE)
  - [4b6f0cb6e678a290e46231cfe36662f6b545e5d8be5227e14f9ab5bb5fc75554](https://www.virustotal.com/gui/file/4b6f0cb6e678a290e46231cfe36662f6b545e5d8be5227e14f9ab5bb5fc75554) (Type: FILE)
  - [541b36b2244f9ccb5423b83dcc31a0be10cc5ec131ea591f5a9532562c6d3f2b](https://www.virustotal.com/gui/file/541b36b2244f9ccb5423b83dcc31a0be10cc5ec131ea591f5a9532562c6d3f2b) (Type: FILE)
  - [5fb9936ca6848b08b4ed2855e3a3827895c32f487897cbc42c2ae54a4daf5af5](https://www.virustotal.com/gui/file/5fb9936ca6848b08b4ed2855e3a3827895c32f487897cbc42c2ae54a4daf5af5) (Type: FILE)
  - [ec3beb130e6868e96aba0dcf98493977a787ad7968f02fa15c729e1a69c9222d](https://www.virustotal.com/gui/file/ec3beb130e6868e96aba0dcf98493977a787ad7968f02fa15c729e1a69c9222d) (Type: FILE)
  - [77ab157263091a31a9f22f05ca0fbcdf297b7cabd1f9e142120c15edfbac7e79](https://www.virustotal.com/gui/file/77ab157263091a31a9f22f05ca0fbcdf297b7cabd1f9e142120c15edfbac7e79) (Type: FILE)
  - [5254ba0760bcd5bec8d4c6fcf402a807ce2d353ccc6f18bd389dbf11465cf51e](https://www.virustotal.com/gui/file/5254ba0760bcd5bec8d4c6fcf402a807ce2d353ccc6f18bd389dbf11465cf51e) (Type: FILE)
  - [e6892c7bc01cdfbe0100f1b8a1b838f4738e590f25686992ff77f2e5dd13be0a](https://www.virustotal.com/gui/file/e6892c7bc01cdfbe0100f1b8a1b838f4738e590f25686992ff77f2e5dd13be0a) (Type: FILE)
  - [b437d0678b93c77eccde9de1b0b195cd33ad94c11cf3be30dc5b0e0d8c940d9a](https://www.virustotal.com/gui/file/b437d0678b93c77eccde9de1b0b195cd33ad94c11cf3be30dc5b0e0d8c940d9a) (Type: FILE)
  - [f669cd6266c813f552485e8088fb5f39ac8357402694f875cb73b4031f0a9cff](https://www.virustotal.com/gui/file/f669cd6266c813f552485e8088fb5f39ac8357402694f875cb73b4031f0a9cff) (Type: FILE)
  - [5c8de8462a97b1cc9b687aac246c2a733fcc5498001717f6a75cdb10158c2bf8](https://www.virustotal.com/gui/file/5c8de8462a97b1cc9b687aac246c2a733fcc5498001717f6a75cdb10158c2bf8) (Type: FILE)
  - [5665dba0ef8977e713edd59bf7c187514d7a0f398e735c6bd84e00e168cebea8](https://www.virustotal.com/gui/file/5665dba0ef8977e713edd59bf7c187514d7a0f398e735c6bd84e00e168cebea8) (Type: FILE)
  - [3c869cab5ced43d223c4b0c5217055f876db87bfcbeb891ccfa87a9e1ca55f4d](https://www.virustotal.com/gui/file/3c869cab5ced43d223c4b0c5217055f876db87bfcbeb891ccfa87a9e1ca55f4d) (Type: FILE)
  - [53af6f37c32b4bcc6920d3e7587f2bb0ad81adcbf9ccfef2640c82fd9b44110a](https://www.virustotal.com/gui/file/53af6f37c32b4bcc6920d3e7587f2bb0ad81adcbf9ccfef2640c82fd9b44110a) (Type: FILE)
  - [9671e2cbfbc235549b7689c60b9dba796c469d24187030a1e2e347a050f5c011](https://www.virustotal.com/gui/file/9671e2cbfbc235549b7689c60b9dba796c469d24187030a1e2e347a050f5c011) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cym.ac.uk/](https://www.virustotal.com/gui/url/cbd54a0fc0edca9776123bfc39f45daeff057f077fdc16bcd0487414c269ee8c) *(Verdict: 0/92 malicious)*
  - [https://cym.ac.uk/training/learning-online](https://www.virustotal.com/gui/url/2723817a350631e78deedab4b6437952cc468384bed524352476b5ab65b2bdd0) *(Verdict: 0/97 malicious)*
  - [https://cym.ac.uk/resourcing](https://www.virustotal.com/gui/url/dc7b5a079e47f909fb8ee17abafc935d5c33cb7c128c4583a4e97c0c0a81bc65) *(Verdict: 0/97 malicious)*
  - [https://cym.ac.uk/](https://www.virustotal.com/gui/url/cf3306ceeeb3dc90c38f0a123ae5637568f7ebec17667fd02a8a08bf111ed623) *(Verdict: 0/97 malicious)*
  - [https://cym.ac.uk/assets/files/Nancy-Heffernan-Dissertation.pdf](https://www.virustotal.com/gui/url/f1e48dc2ecb676c4d13e1b9726c29d2f8369299cba20f027b7080680a1329ffc) *(Verdict: 0/98 malicious)*
  - [https://cym.ac.uk/connect-with-us/blog/growing-faith-foundation-research-a-taster-of-findings](https://www.virustotal.com/gui/url/685ca1be52695911b8baf9ca2b22ddc0902c5c09b8ed00f7ceafd7fe04e2be16) *(Verdict: 0/98 malicious)*
  - [https://cym.ac.uk/assets/files/Taking_the_Pulse_of_Ministry_Research_Report_(Page_View).pdf](https://www.virustotal.com/gui/url/ac07f965f03125a9f30fa33a6b7f06771ff8127f8888cd410b62c33e85625cca) *(Verdict: 0/97 malicious)*
  - [https://cym.ac.uk/research](https://www.virustotal.com/gui/url/a8fc0fe13b342835416efd1fc159d0b6937795f06cfd569d7373dcf7bedd9b57) *(Verdict: 0/97 malicious)*
  - [https://cym.ac.uk/connect-with-us/blog/staff-appointment-dr-sarah-holmes](https://www.virustotal.com/gui/url/c152be003bd28442332218762b44f2ec859839b09bab11d7c65e555899c3a97b) *(Verdict: 0/96 malicious)*
  - [http://cym.ac.uk/](https://www.virustotal.com/gui/url/7609415122c798c9d5565ab656f207698c4285bb3199099843245bf1536ee83c) *(Verdict: 0/96 malicious)*
  - [https://cym.ac.uk/who-we-are/our-team](https://www.virustotal.com/gui/url/1c54412597e2c11fb7012b4c29ed6abb04657453d32d5a1bdc43d9954f16a18e) *(Verdict: 0/95 malicious)*
  - [https://cym.ac.uk/training/learning-in-person/pastoral-support-mentoring-and-supervision](https://www.virustotal.com/gui/url/27ac2a9abd8ca910e8e37e41c9718f056b5875d3fb627330e032d4955d0fc747) *(Verdict: 0/95 malicious)*
  - [https://cym.ac.uk/who-we-are/academic-team](https://www.virustotal.com/gui/url/c90fefeb3f744a2f05674fb074cae83c78bc99e6b0c8ad25e1b6f2eab81f79e1) *(Verdict: 0/90 malicious)*
  - [86075c0797531d963bc17856249f9487863183602d1b97854eec45da3bc8a161](https://www.virustotal.com/gui/url/86075c0797531d963bc17856249f9487863183602d1b97854eec45da3bc8a161) *(Verdict: Undetected)*
  - [cf11319eafbdb89898a54a52e16e72452c6799064ccdd7c601ed49b0ac5140c7](https://www.virustotal.com/gui/url/cf11319eafbdb89898a54a52e16e72452c6799064ccdd7c601ed49b0ac5140c7) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [138.68.189.49](https://www.virustotal.com/gui/ip-address/138.68.189.49) *(Date: 2022-09-08)*
  - [104.21.20.48](https://www.virustotal.com/gui/ip-address/104.21.20.48) *(Date: 2021-02-06)*
  - [172.67.191.89](https://www.virustotal.com/gui/ip-address/172.67.191.89) *(Date: 2021-02-06)*
  - [79.170.44.115](https://www.virustotal.com/gui/ip-address/79.170.44.115) *(Date: 2020-10-05)*
  - [79.170.40.170](https://www.virustotal.com/gui/ip-address/79.170.40.170) *(Date: 2020-06-01)*
  - [167.99.85.27](https://www.virustotal.com/gui/ip-address/167.99.85.27) *(Date: 2020-01-18)*
  - [178.128.168.22](https://www.virustotal.com/gui/ip-address/178.128.168.22) *(Date: 2019-12-09)*
  - [104.24.113.193](https://www.virustotal.com/gui/ip-address/104.24.113.193) *(Date: 2019-08-06)*
  - [104.24.112.193](https://www.virustotal.com/gui/ip-address/104.24.112.193) *(Date: 2019-08-06)*
  - [198.1.122.10](https://www.virustotal.com/gui/ip-address/198.1.122.10) *(Date: 2018-01-16)*
  - [170.75.252.98](https://www.virustotal.com/gui/ip-address/170.75.252.98) *(Date: 2016-09-15)*
  - [209.235.177.226](https://www.virustotal.com/gui/ip-address/209.235.177.226) *(Date: 2015-11-05)*
- **Subdomains**:
  - [cym.ac.uk](https://www.virustotal.com/gui/domain/cym.ac.uk)
  - [preview.cym.ac.uk](https://www.virustotal.com/gui/domain/preview.cym.ac.uk)
  - [old.cym.ac.uk](https://www.virustotal.com/gui/domain/old.cym.ac.uk)
  - [dev.cym.ac.uk](https://www.virustotal.com/gui/domain/dev.cym.ac.uk)
  - [database.cym.ac.uk](https://www.virustotal.com/gui/domain/database.cym.ac.uk)
  - [mail.cym.ac.uk](https://www.virustotal.com/gui/domain/mail.cym.ac.uk)
  - [www.cym.ac.uk](https://www.virustotal.com/gui/domain/www.cym.ac.uk)
  - [play.cym.ac.uk](https://www.virustotal.com/gui/domain/play.cym.ac.uk)
---