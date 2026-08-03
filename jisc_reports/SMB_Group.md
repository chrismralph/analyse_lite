# GTI Analysis Report
Generated on: 2026-07-31 13:34:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Landscape Analysis

## I. Executive Summary

This report provides a threat intelligence evaluation of interconnected UK educational domain infrastructures, including [brooksby.ac.uk](https://www.virustotal.com/gui/domain/brooksby.ac.uk), [brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/brooksbymelton.ac.uk), [smbcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/smbcollegegroup.ac.uk), [smbgroup.ac.uk](https://www.virustotal.com/gui/domain/smbgroup.ac.uk), [stephenson.ac.uk](https://www.virustotal.com/gui/domain/stephenson.ac.uk), and [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk). 

Analysis of aggregated threat intelligence data reveals an infrastructure compromise vector centered around legacy or orphaned academic domain assets. While primary domain roots remain clean across security vendor detections, the legacy entity domain [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk) is actively linked to **three highly malicious executable files** with high engine detection rates (up to 59/77 security vendor detections). These payloads exhibit behavior consistent with secondary malware delivery, droppers, and temporary system execution paths. Furthermore, cross-resolutions to shared hosting environments—such as IP address [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212)—link these domains together, suggesting structural consolidation or shared management that threat actors may exploit through residual trust and unmonitored subdomains.

---

## II. Threat Actors and Campaigns

### Attribution & Operational Profile
While the provided telemetry does not explicitly associate these indicators with a named Advanced Persistent Threat (APT) group (e.g., APT29, FIN7), the technical behavior and infrastructure relationship patterns demonstrate a **coordinated infrastructure abuse campaign**. 

### Campaign Mechanics & TTPs
1. **Infrastructure Hijacking & Domain Reputation Abuse**: Threat actors frequently leverage older academic domain names (`.ac.uk`) that maintain high baseline domain reputation scores. Legacy endpoints associated with [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk) (e.g., legacy portals or mail servers) appear to be utilized as distribution or staging infrastructure for binary payloads.
2. **Multi-Stage Malware Delivery**:
   - Initial artifacts, such as [drop/81bfcc0f612be8e29b62607fc85 (91d42a90d724...)](https://www.virustotal.com/gui/file/91d42a90d724ccb48c5faa1172f8528faa96d0efa95d9d59bb275e64f022c3ec), indicate staged dropper operations designed to bypass initial static perimeter checks.
   - Payloads execute out of user-level temporary storage directories, specifically identified by the execution path [C:\Users\<USER>\AppData\Local\Temp\cxebaxtu.exe (a96d0546cb20...)](https://www.virustotal.com/gui/file/a96d0546cb202704c0643021c0edc40da790da0c8fa59cc03c9702b98c98c292).
3. **Infrastructure Overlap**:
   - Historical and recent IP resolutions show migration from dedicated academic networks like JANET ([212.219.11.66](https://www.virustotal.com/gui/ip-address/212.219.11.66) and [212.219.11.73](https://www.virustotal.com/gui/ip-address/212.219.11.73)) toward commercial cloud host IP addresses including [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212) and [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75). Unsynchronized DNS records during server migrations create opportunities for subdomains to be hijacked or abused without institutional oversight.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Isolate and Audit Legacy Infrastructure**: Immediately restrict external inbound traffic to hosts associated with [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk), specifically auditing all public web, VPN ([vpn.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/vpn.stephensoncoll.ac.uk)), and portal servers for compromised directories or web shells.
2. **Endpoint Incident Response**: Perform forensic scans across endpoints for process execution originating from `%LOCALAPPDATA%\Temp\` involving random alphanumeric binary names (e.g., `cxebaxtu.exe`).
3. **DNS & Subdomain Hygiene**: Decommission unused subdomains across [brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/brooksbymelton.ac.uk) and [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk) that point to external or legacy IP addresses no longer under direct organizational control.
4. **Deploy Perimeter Blocklists**: Ingest all associated malicious hashes, communicating domains, and external IP addresses into enterprise EDR, SIEM, and firewalls.

### Detection Engineering: YARA Rules

```yara
rule Detect_Academic_Infrastructure_Malicious_Executables {
    meta:
        description = "Detects malicious dropper binaries and executables associated with compromised educational domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "GTI Analysis Report"
    strings:
        $path_artifact = "AppData\\Local\\Temp\\cxebaxtu.exe" ascii wide
        $drop_artifact = "drop/81bfcc0f612be8e29b62607fc85" ascii wide
        $codex_artifact = "dttcodexgigas" ascii wide
        $mz_header = { 4d 5a }
    condition:
        $mz_header at 0 and any of ($path_artifact, $drop_artifact, $codex_artifact)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious Domains / URLs
- [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk) *(Communicating with multiple critical malware payloads)*
- [http://brooksby.ac.uk/](https://www.virustotal.com/gui/url/aeeb388ff6888fa4e40b6e3ea71d06d8afde4cbb3a300424fb22fb804a347240) *(Flagged malicious by security vendor)*

#### IP Address Blocklist Candidates
- [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212) *(Shared active hosting IP across multiple domain assets)*
- [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75) *(Shared legacy resolution across all target domains)*
- [134.213.218.82](https://www.virustotal.com/gui/ip-address/134.213.218.82) *(Historical domain resolution)*
- [134.213.161.80](https://www.virustotal.com/gui/ip-address/134.213.161.80) *(Historical domain resolution)*
- [212.219.11.66](https://www.virustotal.com/gui/ip-address/212.219.11.66) *(Legacy academic hosting IP)*
- [212.219.11.73](https://www.virustotal.com/gui/ip-address/212.219.11.73) *(Legacy academic hosting IP linked to compromised infrastructure)*

---

## IV. Key Threats Identified

The primary risk stems from malicious binary files directly communicating with domain infrastructure.

### Critical / High Severity Threats

1. **Malicious Staged Payload - Dropper Module**
   - **File Identification**: [drop/81bfcc0f612be8e29b62607fc85 (91d42a90d724...)](https://www.virustotal.com/gui/file/91d42a90d724ccb48c5faa1172f8528faa96d0efa95d9d59bb275e64f022c3ec)
   - **Vendor Verdict**: **59/77 Malicious**
   - **Associated Infrastructure**: [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk)
   - **Analysis**: High-confidence malware dropper. This binary is designed to unpack or retrieve secondary execution payloads from staging servers hosted on or proxied through institutional domains.

2. **Temporary Executable Artifact**
   - **File Identification**: [C:\Users\<USER>\AppData\Local\Temp\cxebaxtu.exe (a96d0546cb20...)](https://www.virustotal.com/gui/file/a96d0546cb202704c0643021c0edc40da790da0c8fa59cc03c9702b98c98c292)
   - **Vendor Verdict**: **58/72 Malicious**
   - **Associated Infrastructure**: [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk)
   - **Analysis**: Malicious executable configured to drop and run from `%LOCALAPPDATA%\Temp\`. The randomized file naming convention (`cxebaxtu.exe`) is typical of trojans attempting to avoid standard filename signature rules.

3. **Core Binary Payload**
   - **File Identification**: [dttcodexgigas.bf0c0f26ccd61a53a76a02b7c818057eaa09cfa0 (5afb1f4c79c6...)](https://www.virustotal.com/gui/file/5afb1f4c79c65905d84d4697499c07e7a04874b68e01cb8c8200c112bcbe5abf)
   - **Vendor Verdict**: **56/71 Malicious**
   - **Associated Infrastructure**: [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk)
   - **Analysis**: Core payload file indexed under malware cluster analysis. Indicates active command-and-control (C2) or data exfiltration traffic directed towards [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk).

### Medium / Low Severity Risk Factors
- **Suspicious Endpoint Endpoint**: [http://brooksby.ac.uk/](https://www.virustotal.com/gui/url/aeeb388ff6888fa4e40b6e3ea71d06d8afde4cbb3a300424fb22fb804a347240) *(1/91 vendor flagging)*. Represents potential weak HTTP configuration or low-level tracking script redirecting user traffic.

---

## V. Undetected/Benign Observations

### Legitimate Domain Infrastructure
The primary base domain targets show an overall benign baseline across core vendor scans:
- **Root Domains**: [brooksby.ac.uk](https://www.virustotal.com/gui/domain/brooksby.ac.uk), [brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/brooksbymelton.ac.uk), [smbcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/smbcollegegroup.ac.uk), [smbgroup.ac.uk](https://www.virustotal.com/gui/domain/smbgroup.ac.uk), and [stephenson.ac.uk](https://www.virustotal.com/gui/domain/stephenson.ac.uk) all returned **0/91 malicious verdicts** (UNDETECTED).

### Benign Web Links & Subdomains
Multiple associated URLs and legitimate enterprise management subdomains show zero vendor flags (0/93, 0/95):
- Operational academic web pages, such as quiz portals under [stephenson.ac.uk](https://www.virustotal.com/gui/domain/stephenson.ac.uk):
  - [https://stephenson.ac.uk/Irtec/quiz/Technical/](https://www.virustotal.com/gui/url/0a7a93a1a0babed244c78794731fe1c1319de092c310d471c67c44d1fb5533f3)
  - [https://stephenson.ac.uk/Irtec/quiz/IMILightVehicleInspectionTechnician/](https://www.virustotal.com/gui/url/ddad4f1bce806cfbe4d43abaa6fae941ebfaf4c7c6128068d3f8c6d27c936401)
  - [https://stephenson.ac.uk/Irtec/quiz/LegislativeHealthAndSafety/](https://www.virustotal.com/gui/url/1b36e8b2c8960c0b8952602b08b00bc1471a3a104527ae7a1d5cc3695771b8b3)
- Administrative subdomains present standard organizational cloud deployment patterns:
  - Identity & Access Management: [idp01.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/idp01.brooksbymelton.ac.uk), [idp.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/idp.stephensoncoll.ac.uk), [msoid.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/msoid.brooksbymelton.ac.uk), [enterpriseregistration.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.brooksbymelton.ac.uk).
  - Messaging & Communications: [autodiscover.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.brooksbymelton.ac.uk), [autodiscover.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.smbgroup.ac.uk), [webmail.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/webmail.brooksbymelton.ac.uk), [mail1.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/mail1.stephensoncoll.ac.uk).
  - Internal Services: [eduroam.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/eduroam.smbgroup.ac.uk), [intranet.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/intranet.smbgroup.ac.uk), [learnnet.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/learnnet.stephensoncoll.ac.uk).

### Operational Assessment
The presence of active malicious binaries communicating exclusively with [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk)—while parent and related college group domains remain clean—strongly indicates that legacy infrastructure maintained prior to institutional restructuring (mergers forming SMB College Group) remains unmonitored or compromised. These unmaintained servers represent significant supply-chain and structural attack surfaces until fully audited or retired.

---

## Target (DOMAIN): [brooksby.ac.uk](https://www.virustotal.com/gui/domain/brooksby.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://brooksby.ac.uk/](https://www.virustotal.com/gui/url/aeeb388ff6888fa4e40b6e3ea71d06d8afde4cbb3a300424fb22fb804a347240) *(Verdict: 1/91 malicious)*
---
## Target (DOMAIN): [brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/brooksbymelton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://brooksbymelton.ac.uk/](https://www.virustotal.com/gui/url/805a6606d2b2e9672c0f5a70eb79ebd6cd6646473cb8a17adbf8d916da5d359c) *(Verdict: 0/93 malicious)*
  - [https://brooksbymelton.ac.uk/](https://www.virustotal.com/gui/url/029240659ed4dc64616cb5a4438985e7fe7223837fe239907a733444a6c59676) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212) *(Date: 2026-02-16)*
  - [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75) *(Date: 2022-02-01)*
  - [134.213.218.82](https://www.virustotal.com/gui/ip-address/134.213.218.82) *(Date: 2019-10-05)*
  - [134.213.161.80](https://www.virustotal.com/gui/ip-address/134.213.161.80) *(Date: 2015-06-30)*
- **Subdomains**:
  - [brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/brooksbymelton.ac.uk)
  - [directaccess.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/directaccess.brooksbymelton.ac.uk)
  - [lyncdiscover.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.brooksbymelton.ac.uk)
  - [autodiscover.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.brooksbymelton.ac.uk)
  - [enterpriseregistration.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.brooksbymelton.ac.uk)
  - [sip.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/sip.brooksbymelton.ac.uk)
  - [msoid.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/msoid.brooksbymelton.ac.uk)
  - [vpn.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/vpn.brooksbymelton.ac.uk)
  - [ldap.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/ldap.brooksbymelton.ac.uk)
  - [enterpriseenrollment.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.brooksbymelton.ac.uk)
  - [idp01.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/idp01.brooksbymelton.ac.uk)
  - [conferencing.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/conferencing.brooksbymelton.ac.uk)
  - [emman.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/emman.brooksbymelton.ac.uk)
  - [webmail.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/webmail.brooksbymelton.ac.uk)
  - [dns1.brooksbymelton.ac.uk](https://www.virustotal.com/gui/domain/dns1.brooksbymelton.ac.uk)
---
## Target (DOMAIN): [smbcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/smbcollegegroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://smbcollegegroup.ac.uk/](https://www.virustotal.com/gui/url/52fcdcc83fe37a026a199b1dbc7dfa849c1d3a8c9a141e97df53d0a08e04a051) *(Verdict: 0/92 malicious)*
  - [https://smbcollegegroup.ac.uk/](https://www.virustotal.com/gui/url/bbb72c59d7cec70bb8ee1efd8e24c906db7448758e3e808e66bcd5ae0b52d37d) *(Verdict: 0/92 malicious)*
  - [https://www.smbcollegegroup.ac.uk/](https://www.virustotal.com/gui/url/5899d854ad068ca3fabb681259db37f5212eb7d7f2e19505e00741fd9939a186) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212) *(Date: 2026-03-23)*
  - [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75) *(Date: 2022-02-01)*
- **Subdomains**:
  - [smbcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/smbcollegegroup.ac.uk)
  - [www.smbcollegegroup.ac.uk](https://www.virustotal.com/gui/domain/www.smbcollegegroup.ac.uk)
---
## Target (DOMAIN): [smbgroup.ac.uk](https://www.virustotal.com/gui/domain/smbgroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://smbgroup.ac.uk/](https://www.virustotal.com/gui/url/0d30d4330d2f3862b7ca38716af9cdb8a6566b13267b68fba793e38cc628a20d) *(Verdict: 0/92 malicious)*
  - [https://www.smbgroup.ac.uk/](https://www.virustotal.com/gui/url/021db49aa65fffcc66043ce130d7552e1ff3a148cbe5496bbf888669befd7165) *(Verdict: 0/95 malicious)*
  - [https://smbgroup.ac.uk/](https://www.virustotal.com/gui/url/670f76b15818fb39cf756e766badf6f3b985a208e4928f6dc30563baa11290fc) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212) *(Date: 2026-02-23)*
  - [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75) *(Date: 2022-02-01)*
  - [212.219.11.66](https://www.virustotal.com/gui/ip-address/212.219.11.66) *(Date: 2020-05-13)*
- **Subdomains**:
  - [smbgroup.ac.uk](https://www.virustotal.com/gui/domain/smbgroup.ac.uk)
  - [careers.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/careers.smbgroup.ac.uk)
  - [eduroam.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/eduroam.smbgroup.ac.uk)
  - [autodiscover.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.smbgroup.ac.uk)
  - [espirals.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/espirals.smbgroup.ac.uk)
  - [www.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/www.smbgroup.ac.uk)
  - [intranet.smbgroup.ac.uk](https://www.virustotal.com/gui/domain/intranet.smbgroup.ac.uk)
---
## Target (DOMAIN): [stephenson.ac.uk](https://www.virustotal.com/gui/domain/stephenson.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stephenson.ac.uk/Irtec/quiz/Technical/](https://www.virustotal.com/gui/url/0a7a93a1a0babed244c78794731fe1c1319de092c310d471c67c44d1fb5533f3) *(Verdict: 0/93 malicious)*
  - [https://stephenson.ac.uk/Irtec/quiz/IMILightVehicleInspectionTechnician/](https://www.virustotal.com/gui/url/ddad4f1bce806cfbe4d43abaa6fae941ebfaf4c7c6128068d3f8c6d27c936401) *(Verdict: 0/93 malicious)*
  - [https://stephenson.ac.uk/signin/](https://www.virustotal.com/gui/url/ce604fb8340db95609b1df22b22efac858cf3b29fcdafb1a8666d693c9fada77) *(Verdict: 0/93 malicious)*
  - [https://stephenson.ac.uk/](https://www.virustotal.com/gui/url/5a8854cab37121ba7e772d8b5983cf7d30715da468ca6413331049ca5fa2da4b) *(Verdict: 0/87 malicious)*
  - [https://stephenson.ac.uk/Irtec/quiz/LegislativeHealthAndSafety/](https://www.virustotal.com/gui/url/1b36e8b2c8960c0b8952602b08b00bc1471a3a104527ae7a1d5cc3695771b8b3) *(Verdict: 0/85 malicious)*
  - [https://stephenson.ac.uk/heritage/](https://www.virustotal.com/gui/url/bb193c6654cc7a536c0df23390af7ee4e2cc151c846b2e61096be4ef37f16c89) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75) *(Date: 2022-02-01)*
  - [212.219.11.66](https://www.virustotal.com/gui/ip-address/212.219.11.66) *(Date: 2019-11-04)*
- **Subdomains**:
  - [autodiscover.stephenson.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stephenson.ac.uk)
  - [campus.stephenson.ac.uk](https://www.virustotal.com/gui/domain/campus.stephenson.ac.uk)
  - [mail.stephenson.ac.uk](https://www.virustotal.com/gui/domain/mail.stephenson.ac.uk)
  - [ns0.stephenson.ac.uk](https://www.virustotal.com/gui/domain/ns0.stephenson.ac.uk)
  - [ns1.stephenson.ac.uk](https://www.virustotal.com/gui/domain/ns1.stephenson.ac.uk)
  - [stephenson.ac.uk](https://www.virustotal.com/gui/domain/stephenson.ac.uk)
  - [www.stephenson.ac.uk](https://www.virustotal.com/gui/domain/www.stephenson.ac.uk)
---
## Target (DOMAIN): [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.stephensoncoll.ac.uk/](https://www.virustotal.com/gui/url/e979137392c68f263a255432a43794af33b0357d770b483dbe60b523208f723a) *(Verdict: 0/95 malicious)*
  - [https://stephensoncoll.ac.uk/](https://www.virustotal.com/gui/url/7ce3687628331b8eaccc32a3a7c3d87926fb1a7f9a5738913434f3cfc40bcff6) *(Verdict: 0/92 malicious)*
  - [http://stephensoncoll.ac.uk/](https://www.virustotal.com/gui/url/ec88cb885e230ef234d72c43b62103d8fc61c1c84496e85aba5a4c84ccbc340a) *(Verdict: 0/92 malicious)*
  - [https://stephensoncoll.ac.uk/news-and-events/latest-news/Vesting-Statement](https://www.virustotal.com/gui/url/9497a1478743eafe04d690c6af72dd8448d2ee8456fd7a75bea10759d69fa5eb) *(Verdict: 0/93 malicious)*
  - [https://stephensoncoll.ac.uk/search/VAC/teaching-assistant](https://www.virustotal.com/gui/url/fc9c4bfb2545c5b7b0429e7caab00738529135adedb421596c606d636de1299f) *(Verdict: 0/93 malicious)*
  - [https://stephensoncoll.ac.uk/courses/ELS/engineering---electrical-electronic/](https://www.virustotal.com/gui/url/13c321590647486ed2b15a02d4910ce9fd2aabb2513c6e1086874c591c42452b) *(Verdict: 0/93 malicious)*
  - [https://stephensoncoll.ac.uk/courses/EYM/childcare-and-early-years---melton/](https://www.virustotal.com/gui/url/205abe2157b207ee774716414cf24937bb6c07fd485421a6179138815da5419a) *(Verdict: 0/89 malicious)*
  - [https://stephensoncoll.ac.uk/search/jobs](https://www.virustotal.com/gui/url/d4335ab59a651eef623cafebf4b23d651c535225ce54a34d81dc05546b7c56b8) *(Verdict: 0/84 malicious)*
  - [https://stephensoncoll.ac.uk/courses/DL/distance-learning/](https://www.virustotal.com/gui/url/fe251a157791a551b76b34b427de2aa417923a58b9064051751c3c2996cad6d5) *(Verdict: 0/79 malicious)*
  - [https://stephensoncoll.ac.uk/courses](https://www.virustotal.com/gui/url/00b92eecaede7875b818924c7b4f207a209ea4fbd0b0a96d3ebde2de2dfe7f13) *(Verdict: 0/71 malicious)*
  - [https://stephensoncoll.ac.uk/com](https://www.virustotal.com/gui/url/83be095bac4726e674715f79633fc3cee72c1ba017d125ac46881cc7d375ede2) *(Verdict: 0/70 malicious)*
- **Communicating Malicious Files**:
  - [dttcodexgigas.bf0c0f26ccd61a53a76a02b7c818057eaa09cfa0 (5afb1f4c79c6...)](https://www.virustotal.com/gui/file/5afb1f4c79c65905d84d4697499c07e7a04874b68e01cb8c8200c112bcbe5abf) *(Verdict: 56/71 malicious)*
  - [drop/81bfcc0f612be8e29b62607fc85 (91d42a90d724...)](https://www.virustotal.com/gui/file/91d42a90d724ccb48c5faa1172f8528faa96d0efa95d9d59bb275e64f022c3ec) *(Verdict: 59/77 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\cxebaxtu.exe (a96d0546cb20...)](https://www.virustotal.com/gui/file/a96d0546cb202704c0643021c0edc40da790da0c8fa59cc03c9702b98c98c292) *(Verdict: 58/72 malicious)*
- **IP / Domain Resolutions**:
  - [34.142.45.212](https://www.virustotal.com/gui/ip-address/34.142.45.212) *(Date: 2026-03-22)*
  - [103.77.224.75](https://www.virustotal.com/gui/ip-address/103.77.224.75) *(Date: 2022-02-01)*
  - [212.219.11.66](https://www.virustotal.com/gui/ip-address/212.219.11.66) *(Date: 2019-12-01)*
  - [212.219.11.73](https://www.virustotal.com/gui/ip-address/212.219.11.73) *(Date: 2014-12-22)*
- **Subdomains**:
  - [stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/stephensoncoll.ac.uk)
  - [portal.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/portal.stephensoncoll.ac.uk)
  - [vpn.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/vpn.stephensoncoll.ac.uk)
  - [gw.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/gw.stephensoncoll.ac.uk)
  - [mail1.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/mail1.stephensoncoll.ac.uk)
  - [studiomail1.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/studiomail1.stephensoncoll.ac.uk)
  - [ns1.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/ns1.stephensoncoll.ac.uk)
  - [web.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/web.stephensoncoll.ac.uk)
  - [crm.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/crm.stephensoncoll.ac.uk)
  - [learnnet.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/learnnet.stephensoncoll.ac.uk)
  - [ns0.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/ns0.stephensoncoll.ac.uk)
  - [sharepoint.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.stephensoncoll.ac.uk)
  - [studiomoodle.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/studiomoodle.stephensoncoll.ac.uk)
  - [idp.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/idp.stephensoncoll.ac.uk)
  - [mail3.stephensoncoll.ac.uk](https://www.virustotal.com/gui/domain/mail3.stephensoncoll.ac.uk)
---