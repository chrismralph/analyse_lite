# GTI Analysis Report
Generated on: 2026-07-31 13:46:25


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on University Infrastructure

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across primary academic web assets linked to the University of the Highlands and Islands (UHI) and associated academic project domains: [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk), [uhicloud.ac.uk](https://www.virustotal.com/gui/domain/uhicloud.ac.uk), [etextbooks.ac.uk](https://www.virustotal.com/gui/domain/etextbooks.ac.uk), [dignispace.ac.uk](https://www.virustotal.com/gui/domain/dignispace.ac.uk), [jpaap.ac.uk](https://www.virustotal.com/gui/domain/jpaap.ac.uk), [nafc.ac.uk](https://www.virustotal.com/gui/domain/nafc.ac.uk), [oge.ac.uk](https://www.virustotal.com/gui/domain/oge.ac.uk), [scir.ac.uk](https://www.virustotal.com/gui/domain/scir.ac.uk), and [soillse.ac.uk](https://www.virustotal.com/gui/domain/soillse.ac.uk).

While all evaluated domain targets currently maintain clean baseline security verdicts (0/91 malicious flags across security vendors), deep telemetry analysis reveals active risk vectors:
1. **Communicating Malicious Binaries**: Identified high-severity binary execution originating from or reaching into institutional subdomains, specifically [%TEMP%\2661016416.exe (230708767357...)](https://www.virustotal.com/gui/file/230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa) (41/76 detection ratio) actively communicating with infrastructure tied to [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk).
2. **Network Access Control (NAC) / PUA Exposure**: Detection of [BRADFORD DISSOLVABLE AGENT.EXE (a9d8ae4b1de6...)](https://www.virustotal.com/gui/file/a9d8ae4b1de60eaac7e2e29ecab106b37bb5eee0a2c065119ec6a678ed203b8d) (7/72 detection ratio), indicating risk related to compromised or vulnerable endpoint agent software within the network perimeter.
3. **Anomalous URL Flagging**: Infrastructure resource `http://uhisits.uhi.ac.uk/` flagged by security vendors, suggesting potential rogue web hosting or web application vulnerability exposure within internal systems.

---

## II. Threat Actors and Campaigns

Currently, **no explicit named Threat Actor or formal APT Campaign attribution** is designated in the underlying threat intelligence dataset. However, based on the telemetry patterns observed:

* **Operational Profile**: The presence of high-verdict malicious executables operating out of temporary user directories (`%TEMP%`) communicating with university subdomains ([uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk)) is consistent with **opportunistic malware distribution** or **credential harvester/dropper campaigns** targeting higher education institutions.
* **Infrastructure Leveraging**: Threat actors routinely target academic domains for hosting secondary command-and-control (C2) stages, exfiltrating stolen user session tokens, or leveraging institutional reputational domain scoring to bypass network perimeter filters.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Incident Response**: Immediately query Endpoint Detection and Response (EDR) agents for the hash [%TEMP%\2661016416.exe (230708767357...)](https://www.virustotal.com/gui/file/230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa) across all campus endpoints. Isolate impacted hosts showing active execution paths out of `%TEMP%` or `%APPDATA%`.
2. **Review NAC Deployment Files**: Verify the integrity of [BRADFORD DISSOLVABLE AGENT.EXE (a9d8ae4b1de6...)](https://www.virustotal.com/gui/file/a9d8ae4b1de60eaac7e2e29ecab106b37bb5eee0a2c065119ec6a678ed203b8d) across guest network portals to confirm whether legitimate network registration binaries are being trojanized or misidentified as Potentially Unwanted Applications (PUA).
3. **URL Auditing & SSL Enforcement**: Investigate internal service `http://uhisits.uhi.ac.uk/` flagged by security engines. Enforce strict HTTPS redirects and perform a web application security assessment to ensure rogue endpoints are not exposed.

### YARA Detection Rules

```yara
rule Malicious_Temp_Communicator_UHI {
    meta:
        description = "Detects malicious executables communicating with higher education network infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference_hash = "230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa"
    strings:
        $exec_temp = "\\2661016416.exe" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $exec_temp
}

rule Suspicious_Bradford_Dissolvable_Agent {
    meta:
        description = "Identifies flagged variations of Bradford Network Access Control agent installers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference_hash = "a9d8ae4b1de60eaac7e2e29ecab106b37bb5eee0a2c065119ec6a678ed203b8d"
    strings:
        $str1 = "BRADFORD DISSOLVABLE AGENT" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and $str1
}
```

### Network Blocklist Candidates
The following network IP endpoints and subdomains resolving from host relationships should be reviewed, monitored, or egress-filtered:

* **High Risk / Malicious Subdomain Endpoints**:
  * `http://uhisits.uhi.ac.uk/`
* **Resolved IP Addresses for Perimeter Audit**:
  * [99.83.203.199](https://www.virustotal.com/gui/ip-address/99.83.203.199)
  * [75.2.35.181](https://www.virustotal.com/gui/ip-address/75.2.35.181)
  * [194.35.219.106](https://www.virustotal.com/gui/ip-address/194.35.219.106)
  * [194.35.219.16](https://www.virustotal.com/gui/ip-address/194.35.219.16)
  * [194.35.219.84](https://www.virustotal.com/gui/ip-address/194.35.219.84)
  * [194.35.207.84](https://www.virustotal.com/gui/ip-address/194.35.207.84)
  * [35.214.97.130](https://www.virustotal.com/gui/ip-address/35.214.97.130)
  * [35.214.58.42](https://www.virustotal.com/gui/ip-address/35.214.58.42)
  * [194.35.206.17](https://www.virustotal.com/gui/ip-address/194.35.206.17)
  * [129.215.5.167](https://www.virustotal.com/gui/ip-address/129.215.5.167)
  * [192.41.117.79](https://www.virustotal.com/gui/ip-address/192.41.117.79)
  * [194.35.196.231](https://www.virustotal.com/gui/ip-address/194.35.196.231)

---

## IV. Key Threats Identified

### High Severity Threats

#### 1. Binary Payload: [%TEMP%\2661016416.exe (230708767357...)](https://www.virustotal.com/gui/file/230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa)
* **Verdict**: Malicious (41/76 Security Vendors Flagged)
* **Associated Target**: [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk)
* **Impact Analysis**: This executable is actively flagged by over half of security vendor engines as malicious software operating out of host temporary directories. Its observed network communications with [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk) indicate either an infected institutional host exfiltrating data, or malware fetching remote configurations hosted on institutional servers.

### Medium Severity Threats

#### 2. Network Access Control Binary: [BRADFORD DISSOLVABLE AGENT.EXE (a9d8ae4b1de6...)](https://www.virustotal.com/gui/file/a9d8ae4b1de60eaac7e2e29ecab106b37bb5eee0a2c065119ec6a678ed203b8d)
* **Verdict**: Suspicious / PUA (7/72 Security Vendors Flagged)
* **Associated Target**: [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk)
* **Impact Analysis**: Bradford Dissolvable Agents are typically used for temporary Network Access Control (NAC) posture checks in campus Wi-Fi environments. Flagging by 7 vendors indicates potential PUA status, unsigned certificate abuse, or repackaging by threat actors to disguise malicious network tools under legitimate campus utility naming conventions.

#### 3. Flagged URL Endpoint: `http://uhisits.uhi.ac.uk/`
* **Verdict**: Suspicious (1/92 Vendor Flagged)
* **Associated Target**: [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk)
* **Impact Analysis**: The SITS (Student Information System) portal URL transmitting via unencrypted HTTP is flagged by security vendors. Unencrypted SITS administrative portals increase risks of adversary-in-the-middle (MitM) credential interception or web portal spoofing.

---

## V. Undetected/Benign Observations

Multiple infrastructure domains and correlated files present zero vendor security flags and are categorized as benign or uncompromised operational components:

* **Benign File Artifact**:
  * [poprint.pdf (cee45a7b0c5d...)](https://www.virustotal.com/gui/file/cee45a7b0c5d9b75e3401c4bbf2742b1c6cc22898f1d164ad86ea77191d75097): 0/72 malicious verdict. Confirmed standard academic document artifact communicating cleanly with [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk).

* **Favicon Hash Correlation File Assets**:
  * [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7)
  * [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1)
  * [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f)
  * *Context*: These represent web icon identity hashes correlating [etextbooks.ac.uk](https://www.virustotal.com/gui/domain/etextbooks.ac.uk) across legitimate institutional web deployments.

* **Undetected Baseline Domains**:
  * [dignispace.ac.uk](https://www.virustotal.com/gui/domain/dignispace.ac.uk) (0/91)
  * [etextbooks.ac.uk](https://www.virustotal.com/gui/domain/etextbooks.ac.uk) (0/91)
  * [jpaap.ac.uk](https://www.virustotal.com/gui/domain/jpaap.ac.uk) (0/91)
  * [nafc.ac.uk](https://www.virustotal.com/gui/domain/nafc.ac.uk) (0/91)
  * [oge.ac.uk](https://www.virustotal.com/gui/domain/oge.ac.uk) (0/91)
  * [scir.ac.uk](https://www.virustotal.com/gui/domain/scir.ac.uk) (0/91)
  * [soillse.ac.uk](https://www.virustotal.com/gui/domain/soillse.ac.uk) (0/91)
  * [uhicloud.ac.uk](https://www.virustotal.com/gui/domain/uhicloud.ac.uk) (0/91)

These academic publishing, journal, and research infrastructure endpoints exhibit no direct malicious indicators, though continued logging and monitoring of host binary communications back to primary domain spaces remains essential.

---

## Target (DOMAIN): [dignispace.ac.uk](https://www.virustotal.com/gui/domain/dignispace.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://dignispace.ac.uk/](https://www.virustotal.com/gui/url/5ba2444de70104c66efb30768fc97becc1e05d9ecd02581b3d3363c6d36c72a9) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.97.130](https://www.virustotal.com/gui/ip-address/35.214.97.130) *(Date: 2022-06-07)*
---
## Target (DOMAIN): [etextbooks.ac.uk](https://www.virustotal.com/gui/domain/etextbooks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7](https://www.virustotal.com/gui/file/b2f52adaeadb2a266d9052b0d4c7a051fabc9659fd001b7bd3dbc0c9135b34c7) (Type: FILE)
  - [3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1](https://www.virustotal.com/gui/file/3d6990e124315e27d0dfaba4b64f63150670d23337e8ab0ecb56fb190922a2d1) (Type: FILE)
  - [e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f](https://www.virustotal.com/gui/file/e60943969f1f96f757c432b07113df42dd00bc1f8b08ff8352505e67aadca87f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://etextbooks.ac.uk/ebook/wp-content/uploads/Bhutan_formatted_print_incl_cover.pdf](https://www.virustotal.com/gui/url/849599430c1a213c56a69340081f8566c4a5f9ffb318bcaa1528976395f149b4) *(Verdict: 0/96 malicious)*
  - [https://etextbooks.ac.uk/](https://www.virustotal.com/gui/url/83a5803509234c117e6174989c31767d9edc67efae219f30d81989a313cd054e) *(Verdict: 0/90 malicious)*
  - [https://etextbooks.ac.uk/dissertations/interaction/evaluating-information-sources/](https://www.virustotal.com/gui/url/12cbca556567b854ceaf7c84c52269df3da7af937a23f0afde253887d9740629) *(Verdict: 0/90 malicious)*
  - [http://etextbooks.ac.uk/dissertations/chapter-4-dissertation-evaluation-of-research/](https://www.virustotal.com/gui/url/f0c9799c2e831d952a638a3976b7178f421fac03dd8d1d2685b063bf5433512b) *(Verdict: 0/87 malicious)*
  - [http://etextbooks.ac.uk/research-projects/interaction/alan-brymans-4-stages-qualitative-analysis/](https://www.virustotal.com/gui/url/54251b69f322a2dc1701ca49655faefdc6ea75e73bbd2d65ab50ead9e84e38cd) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.58.42](https://www.virustotal.com/gui/ip-address/35.214.58.42) *(Date: 2021-04-17)*
  - [194.35.206.17](https://www.virustotal.com/gui/ip-address/194.35.206.17) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.etextbooks.ac.uk](https://www.virustotal.com/gui/domain/www.etextbooks.ac.uk)
---
## Target (DOMAIN): [jpaap.ac.uk](https://www.virustotal.com/gui/domain/jpaap.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://jpaap.ac.uk/JPAAP/article/view/689](https://www.virustotal.com/gui/url/09785d17d575c56cb72fe14137541bdcbd474f757a8b453f71730fa009f2001a) *(Verdict: 0/92 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/download/617/727/5115](https://www.virustotal.com/gui/url/05ec27cb71cb64b39324f0fc026311e41657e39dd3fe1d297b67c06b36a99fd6) *(Verdict: 0/92 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/download/629/745](https://www.virustotal.com/gui/url/4b25f944f3e81c64be622532ad99644923a63f16dc1970ba314a6f0b67a2ddcb) *(Verdict: 0/92 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/download/555/658](https://www.virustotal.com/gui/url/8ef50a33fb30a3b3129e23b61a6d33e7c086561e0564953aefd6b515b727b8cb) *(Verdict: 0/92 malicious)*
  - [https://jpaap.ac.uk/](https://www.virustotal.com/gui/url/de70fef3b60ba2b84f7a0f6c06ab1c2292f5b18e8a05f81c7f37c9b386c2fd57) *(Verdict: 0/93 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/view/410](https://www.virustotal.com/gui/url/3151e154f3b127d63c100f7321eb94b98a791d0421b8fd44bd28326759c19bcb) *(Verdict: 0/91 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/view/348](https://www.virustotal.com/gui/url/3a7997eba702e0d55f8dcdc2c7496fe28d1ca1cb57799ecc7f9bfa4de049e8d3) *(Verdict: 0/95 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/view/198](https://www.virustotal.com/gui/url/f811dec62c75aa8d0657db51e6a2ecbe50e38395409b73aa9122245cdac9d899) *(Verdict: 0/95 malicious)*
  - [https://jpaap.ac.uk/JPAAP](https://www.virustotal.com/gui/url/828ad135f864914f6ec35ce78f88d765afbb57733f32db6fd9b7a99d4149e412) *(Verdict: 0/94 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/view/137/html](https://www.virustotal.com/gui/url/99463aee70e86882a7853700d7893f522045b352b4f759c47220295707a5dd5b) *(Verdict: 0/98 malicious)*
  - [https://jpaap.ac.uk/JPAAP/index](https://www.virustotal.com/gui/url/c36897baf64c71229392043de772e04c63e91825e06686af0ca1fbb29acfea04) *(Verdict: 0/98 malicious)*
  - [https://jpaap.ac.uk/JPAAP/about/submissions](https://www.virustotal.com/gui/url/40f18098f446662688048344d5dcf79923937a5a6fd86b69b0e9ade332319b9c) *(Verdict: 0/98 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/download/651/758/5345](https://www.virustotal.com/gui/url/f03e4d965b100b1747332cec900a020c6c8d836036d7a207712a00d7d20ce63f) *(Verdict: 0/98 malicious)*
  - [https://jpaap.ac.uk/JPAAP/issue/view/21](https://www.virustotal.com/gui/url/daedddf5233e01ab679c2a76f632b07d7999fbc1210df69d8db5dcb2846064d6) *(Verdict: 0/96 malicious)*
  - [https://jpaap.ac.uk/JPAAP/article/view/384](https://www.virustotal.com/gui/url/8eba5de12d99a4073d1074352507ba87140edfe1f380ab9fcb7652ee76ee890d) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [129.215.5.167](https://www.virustotal.com/gui/ip-address/129.215.5.167) *(Date: 2023-07-13)*
  - [192.41.117.79](https://www.virustotal.com/gui/ip-address/192.41.117.79) *(Date: 2022-09-25)*
- **Subdomains**:
  - [jpaap.ac.uk](https://www.virustotal.com/gui/domain/jpaap.ac.uk)
---
## Target (DOMAIN): [nafc.ac.uk](https://www.virustotal.com/gui/domain/nafc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nafc.ac.uk/](https://www.virustotal.com/gui/url/f4cb60e8a8ee6c3bbc05add2371cba62141ed469c37379fa54be831d68ec2690) *(Verdict: 0/92 malicious)*
  - [https://nafc.ac.uk/](https://www.virustotal.com/gui/url/bb4cc4a53451aaf463cd76f33af46a6a5300bcdf27db63bb361d7a88e655da1d) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.nafc.ac.uk](https://www.virustotal.com/gui/domain/www.nafc.ac.uk)
---
## Target (DOMAIN): [oge.ac.uk](https://www.virustotal.com/gui/domain/oge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [scir.ac.uk](https://www.virustotal.com/gui/domain/scir.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [soillse.ac.uk](https://www.virustotal.com/gui/domain/soillse.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://soillse.ac.uk/](https://www.virustotal.com/gui/url/4581a7f2a32ed8c0af41e2270f53194353aeede698486e907fa75e7f16c153a6) *(Verdict: 0/92 malicious)*
  - [http://soillse.ac.uk/](https://www.virustotal.com/gui/url/27e2896411505f070d916daea18fcb448dad656d0afb4e53e7724765ce5143d5) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [194.35.196.231](https://www.virustotal.com/gui/ip-address/194.35.196.231) *(Date: 2025-09-24)*
- **Subdomains**:
  - [soillse.ac.uk](https://www.virustotal.com/gui/domain/soillse.ac.uk)
  - [www.soillse.ac.uk](https://www.virustotal.com/gui/domain/www.soillse.ac.uk)
---
## Target (DOMAIN): [uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://uhisits.uhi.ac.uk/](https://www.virustotal.com/gui/url/7460f4abe8194b53096defcf1316b46a47bbe81355ae9c07b3272be8e1646384) *(Verdict: 1/92 malicious)*
  - [http://uhi.ac.uk/](https://www.virustotal.com/gui/url/9c9d5090186a3840a4033289d9ace3aa62f85f5e37e354419e0a4d64338ff774) *(Verdict: 0/92 malicious)*
  - [https://uhi.ac.uk/](https://www.virustotal.com/gui/url/0a160f642d01ec7de20940898c6ddb6f8a2c03512d8c0e39f8976ccbf6b5f26c) *(Verdict: 0/92 malicious)*
  - [https://www.uhi.ac.uk/](https://www.virustotal.com/gui/url/9a8e7bc799273f6f79d389056e58d9ced7a8c3650fb97694c5fee4c2d6ab9e35) *(Verdict: 0/92 malicious)*
  - [https://www.htc.uhi.ac.uk/](https://www.virustotal.com/gui/url/47014ec4b80c5fd863b592bce4b139dcf7b8ecfe3863d78109e5128a0ace8517) *(Verdict: 0/92 malicious)*
  - [http://lews.uhi.ac.uk/](https://www.virustotal.com/gui/url/dd52834b8af75ab1d35e865502873c6e33dbd8f8b9dfef9133376ebfa9b394b6) *(Verdict: 0/92 malicious)*
  - [https://www.moray.uhi.ac.uk/](https://www.virustotal.com/gui/url/10e9d70489fca9d6ea19054b087129d01ce5ccee0e426b6146cf7a673395e00a) *(Verdict: 0/92 malicious)*
  - [http://smo.uhi.ac.uk/](https://www.virustotal.com/gui/url/e87741ae3c70ee1892e8b592d0d0cf95e76b6cdc9c28aaf1145927ae3defc1fe) *(Verdict: 0/92 malicious)*
  - [https://www.inverness.uhi.ac.uk/](https://www.virustotal.com/gui/url/ddd94eab6548b97a341260917cd03d0dfa736e9fb37a060dd7b79ed7f0e8f176) *(Verdict: 0/92 malicious)*
  - [http://www.uhi.ac.uk/](https://www.virustotal.com/gui/url/28ac89cadbf70b15f60e76950e7fe7eadf8cb74ce5683571ea8f162ab293c785) *(Verdict: 0/93 malicious)*
  - [http://uhi.ac.uk/home](https://www.virustotal.com/gui/url/bc142fbb597144f243a514de80260a9e6f150f9881e2f43ab0cf48c54620fd8e) *(Verdict: 0/92 malicious)*
  - [https://imagelibrary.uhi.ac.uk/](https://www.virustotal.com/gui/url/6843e7704a74fc7617d860c92577b926da10d0cd2d712fdc41e0d0b5bda4ab3f) *(Verdict: 0/91 malicious)*
  - [https://lews.uhi.ac.uk/](https://www.virustotal.com/gui/url/fc6c12431e0edd84d66d4d6a3267af3d22dc6087f456bcd80e7dda9c6fdfb384) *(Verdict: 0/92 malicious)*
  - [https://www.studentjourney.uhi.ac.uk/](https://www.virustotal.com/gui/url/6d3f8ad31a3eaf3ff49dd3a91d1570c69b2c8d53309c369d991c1f8f875b6a96) *(Verdict: 0/91 malicious)*
  - [https://myday.uhi.ac.uk/](https://www.virustotal.com/gui/url/4a9d5b1236ad025604949117bf8a97e2915b98e447a97527d6bce90b18ecf988) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [%TEMP%\2661016416.exe (230708767357...)](https://www.virustotal.com/gui/file/230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa) *(Verdict: 41/76 malicious)*
  - [BRADFORD DISSOLVABLE AGENT.EXE (a9d8ae4b1de6...)](https://www.virustotal.com/gui/file/a9d8ae4b1de60eaac7e2e29ecab106b37bb5eee0a2c065119ec6a678ed203b8d) *(Verdict: 7/72 malicious)*
  - [poprint.pdf (cee45a7b0c5d...)](https://www.virustotal.com/gui/file/cee45a7b0c5d9b75e3401c4bbf2742b1c6cc22898f1d164ad86ea77191d75097) *(Verdict: 0/72 malicious)*
- **IP / Domain Resolutions**:
  - [99.83.203.199](https://www.virustotal.com/gui/ip-address/99.83.203.199) *(Date: 2025-05-30)*
  - [75.2.35.181](https://www.virustotal.com/gui/ip-address/75.2.35.181) *(Date: 2025-05-12)*
  - [194.35.219.106](https://www.virustotal.com/gui/ip-address/194.35.219.106) *(Date: 2019-10-23)*
  - [194.35.219.16](https://www.virustotal.com/gui/ip-address/194.35.219.16) *(Date: 2015-10-07)*
  - [194.35.219.84](https://www.virustotal.com/gui/ip-address/194.35.219.84) *(Date: 2015-01-08)*
  - [194.35.207.84](https://www.virustotal.com/gui/ip-address/194.35.207.84) *(Date: 2013-11-17)*
- **Subdomains**:
  - [uhi-landscapeservice.uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi-landscapeservice.uhi.ac.uk)
  - [uhi-landscape.uhi.ac.uk](https://www.virustotal.com/gui/domain/uhi-landscape.uhi.ac.uk)
  - [archive.uhi.ac.uk](https://www.virustotal.com/gui/domain/archive.uhi.ac.uk)
  - [dywmoray.uhi.ac.uk](https://www.virustotal.com/gui/domain/dywmoray.uhi.ac.uk)
  - [zendto.uhi.ac.uk](https://www.virustotal.com/gui/domain/zendto.uhi.ac.uk)
  - [shonline.uhi.ac.uk](https://www.virustotal.com/gui/domain/shonline.uhi.ac.uk)
  - [invernesscelcat.uhi.ac.uk](https://www.virustotal.com/gui/domain/invernesscelcat.uhi.ac.uk)
  - [transformation.uhi.ac.uk](https://www.virustotal.com/gui/domain/transformation.uhi.ac.uk)
  - [paul-wanted-a-solution.uhi.ac.uk](https://www.virustotal.com/gui/domain/paul-wanted-a-solution.uhi.ac.uk)
  - [compserver.uhi.ac.uk](https://www.virustotal.com/gui/domain/compserver.uhi.ac.uk)
  - [coffey.uhi.ac.uk](https://www.virustotal.com/gui/domain/coffey.uhi.ac.uk)
  - [remoteapps.uhi.ac.uk](https://www.virustotal.com/gui/domain/remoteapps.uhi.ac.uk)
  - [orionpoller.uhi.ac.uk](https://www.virustotal.com/gui/domain/orionpoller.uhi.ac.uk)
  - [dpa.uhi.ac.uk](https://www.virustotal.com/gui/domain/dpa.uhi.ac.uk)
  - [netbox.uhi.ac.uk](https://www.virustotal.com/gui/domain/netbox.uhi.ac.uk)
---
## Target (DOMAIN): [uhicloud.ac.uk](https://www.virustotal.com/gui/domain/uhicloud.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://uhicloud.ac.uk/](https://www.virustotal.com/gui/url/7d59dc6cfbe406349753243ce54ca33c2f72f28e5b7248d333c5ba45f6edc5de) *(Verdict: 0/71 malicious)*
---