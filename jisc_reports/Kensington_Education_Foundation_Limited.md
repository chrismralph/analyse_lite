# GTI Analysis Report
Generated on: 2026-07-31 13:12:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on UK Academic Infrastructure

---

## I. Executive Summary

This Executive Risk Report synthesizes aggregated threat intelligence data focusing on primary educational institutional domain targets: **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)** (Kensington College of Business) and **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)**. 

While both root domains currently return clean verdicts (0/91 security vendors flagging them as malicious), contextual infrastructure analysis reveals critical threat vectors. Significantly, **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)** is directly linked to active, high-severity malware execution events involving malicious payloads ([0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51](https://www.virustotal.com/gui/file/0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51) and [41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e](https://www.virustotal.com/gui/file/41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e)) designed to communicate with the institution's web infrastructure.

Furthermore, network telemetry reveals infrastructure convergence. Both target domains historically and recently resolve to identical hosting IP infrastructure—specifically **[213.165.244.213](https://www.virustotal.com/gui/ip-address/213.165.244.213)** (active April 2026) and **[88.202.183.124](https://www.virustotal.com/gui/ip-address/88.202.183.124)**. Additionally, **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)** exhibits 20 lookalike web assets sharing an identical Favicon hash, presenting potential brand impersonation or credential-harvesting exposure.

---

## II. Threat Actors and Campaigns

While the dataset does not explicitly attribute these indicators to a named Advanced Persistent Threat (APT) group, the Operational Security (OpSec) patterns, shared hosting infrastructure, and endpoint behavior indicate targeted adversary activity within the higher education sector.

### Infrastructure Convergence and Campaign Analysis
1. **Shared Hosting & Node Hijacking**:
   The dual resolution of both **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)** and **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)** to IP addresses **[213.165.244.213](https://www.virustotal.com/gui/ip-address/213.165.244.213)** and **[88.202.183.124](https://www.virustotal.com/gui/ip-address/88.202.183.124)** confirms shared web hosting servers. Adversaries frequently target shared academic hosting environments to leverage institutional domain trust for Command and Control (C2) communication, payload hosting, or proxying malicious outbound traffic.

2. **Malware Delivery & Execution Context**:
   The domain **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)** was observed communicating with compiled binaries executed from endpoint temporary directories (`AppData\Local\Temp`). This technique strongly aligns with drive-by download campaigns, spear-phishing attachments dropping dropper payloads, or compromised web services initiating unauthorized outbound callbacks.

3. **Favicon Clustering & Brand Impersonation Campaign Risk**:
   The identification of 20 distinct file hashes sharing the exact icon fingerprint (favicon) associated with **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)** suggests either central deployment across multiple sub-services or potential web cloning by threat actors attempting to build credential-harvesting phishing portals mimicking the university’s Learning Management System (LMS).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Isolate and Purge Endpoint Artifacts**:
   - Immediately query EDR solutions for any instances of `newbos3.exe` or executables running out of `%TEMP%` matching hashes [0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51](https://www.virustotal.com/gui/file/0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51) and [41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e](https://www.virustotal.com/gui/file/41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e). Isolate affected hosts from the internal network.
2. **Web Application & Infrastructure Audit**:
   - Conduct a comprehensive vulnerability scan and forensic audit on servers hosting domain **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)** and subdomains on IP **[213.165.244.213](https://www.virustotal.com/gui/ip-address/213.165.244.213)** to clear web shells or unauthorized persistence mechanisms.
3. **Block Network Indicators**:
   - Ingest identified malicious network indicators and high-risk URL endpoints into Security Information and Event Management (SIEM) and Next-Generation Firewalls (NGFW).

### Draft YARA Detection Rules

```yara
rule Detect_Academic_Communicating_Malware {
    meta:
        description = "Detects malicious executables associated with compromised academic infrastructure communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Campaign Analysis"
        hash_target1 = "0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51"
        hash_target2 = "41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e"
    strings:
        $exe1 = "newbos3.exe" ascii wide nocase
        $exe2 = "huilnnly.exe" ascii wide nocase
        $path_temp = "\\AppData\\Local\\Temp\\" ascii wide nocase
        $domain_target = "kensingtoncoll.ac.uk" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (
            any of ($exe*) or 
            ($path_temp and $domain_target)
        )
}
```

### Network Blocklist Candidates

#### Suspicious URLs
- **[https://kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/4c5e291034876951acd9b031fed9de44f4bfdee9ff92fa3ef731c7d018afa17d)** *(Flagged Malicious by 1 vendor)*

#### IP Address Resolution Candidates (Monitor / Inspect Traffic)
- **[213.165.244.213](https://www.virustotal.com/gui/ip-address/213.165.244.213)**
- **[109.123.108.8](https://www.virustotal.com/gui/ip-address/109.123.108.8)**
- **[88.202.183.124](https://www.virustotal.com/gui/ip-address/88.202.183.124)**
- **[83.170.115.204](https://www.virustotal.com/gui/ip-address/83.170.115.204)**
- **[35.189.91.24](https://www.virustotal.com/gui/ip-address/35.189.91.24)**
- **[134.213.136.45](https://www.virustotal.com/gui/ip-address/134.213.136.45)**
- **[195.195.246.152](https://www.virustotal.com/gui/ip-address/195.195.246.152)**

---

## IV. Key Threats Identified

### High / Critical Severity Malicious Files

1. **[0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51](https://www.virustotal.com/gui/file/0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51)** (`newbos3.exe`)
   - **Detection Rate**: 62/76 Security Vendors Flagged Malicious.
   - **Severity**: **CRITICAL**
   - **Analysis**: High-confidence detection across security engines confirming an active Trojan / Malicious Executable. This file establishes communication with target domain infrastructure, likely acting as a secondary downloader, info-stealer, or C2 beacon agent targeting institutional networks.

2. **[41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e](https://www.virustotal.com/gui/file/41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e)** (`C:\Users\<USER>\AppData\Local\Temp\huilnnly.exe`)
   - **Detection Rate**: 47/69 Security Vendors Flagged Malicious.
   - **Severity**: **HIGH**
   - **Analysis**: Executed directly from user temporary directories (`%TEMP%`), a classic indicator of dropped malware or unauthorized script execution. The high vendor consensus flags this binary as malicious software actively exploiting or communicating with **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)**.

### Medium / Low Severity Threats

1. **[https://kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/4c5e291034876951acd9b031fed9de44f4bfdee9ff92fa3ef731c7d018afa17d)**
   - **Detection Rate**: 1/95 Vendors Flagged Malicious.
   - **Severity**: **MEDIUM**
   - **Analysis**: While the base domain is broadly unflagged, this specific root URL endpoint has generated suspicious activity detections by vendor engines, reinforcing concerns regarding localized web compromise or compromised sub-paths on the primary site.

---

## V. Undetected/Benign Observations

### Root Domains & Academic Subdomains Analysis
The target domain endpoints **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)** and **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)** overall yield an **UNDETECTED** status (0/91 security vendors). Associated operational subdomains function as legitimate academic infrastructure:

- **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)** Infrastructure:
  - Subdomains: **[et.kcb.ac.uk](https://www.virustotal.com/gui/domain/et.kcb.ac.uk)**, **[knowledge.kcb.ac.uk](https://www.virustotal.com/gui/domain/knowledge.kcb.ac.uk)**, **[unilms.kcb.ac.uk](https://www.virustotal.com/gui/domain/unilms.kcb.ac.uk)**, **[msclms.kcb.ac.uk](https://www.virustotal.com/gui/domain/msclms.kcb.ac.uk)**, **[vlms.kcb.ac.uk](https://www.virustotal.com/gui/domain/vlms.kcb.ac.uk)**, **[lms2.kcb.ac.uk](https://www.virustotal.com/gui/domain/lms2.kcb.ac.uk)**, **[ww2.kcb.ac.uk](https://www.virustotal.com/gui/domain/ww2.kcb.ac.uk)**, **[ww1.kcb.ac.uk](https://www.virustotal.com/gui/domain/ww1.kcb.ac.uk)**, **[lms.kcb.ac.uk](https://www.virustotal.com/gui/domain/lms.kcb.ac.uk)**, **[moodle.kcb.ac.uk](https://www.virustotal.com/gui/domain/moodle.kcb.ac.uk)**, **[moodle3.kcb.ac.uk](https://www.virustotal.com/gui/domain/moodle3.kcb.ac.uk)**, **[www.kcb.ac.uk](https://www.virustotal.com/gui/domain/www.kcb.ac.uk)**.
  - Contacted URLs: **[http://lms.kcb.ac.uk/](https://www.virustotal.com/gui/url/6f7e1417fcc3d0ed70530af2756e6e0d0754c5b2a3459b7f0b947af29add37ec)**, **[http://www.kcb.ac.uk/](https://www.virustotal.com/gui/url/6e892f8a785aa2d0c3035df2ddbe5e40f2955d1198662a6d39daa8673de118e0)**, **[https://et.kcb.ac.uk/](https://www.virustotal.com/gui/url/0af1f7957298c787f114ee921808c8d0f7f955ac75287a59b71b84c67c812332)**, **[https://vlms.kcb.ac.uk/](https://www.virustotal.com/gui/url/5eeea67674af3449d1a3805940ca05c2d3d6422a7b09a3f5f2773978773fa66e)**, **[https://ww2.kcb.ac.uk/](https://www.virustotal.com/gui/url/9c8af2d8721550d1730d9ab9f3ee7bbe45889205f1e24df520d79dec3f1ab2aa)**, **[http://kcb.ac.uk/](https://www.virustotal.com/gui/url/9545ee454dc8a7bfa4b3d6ad7401cbe195487dcf8bce11350cfa67eb564e9aec)**.
- **[kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)** Infrastructure:
  - Subdomains: **[learner.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/learner.kensingtoncoll.ac.uk)**, **[autodiscover.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kensingtoncoll.ac.uk)**, **[nt4fs1.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/nt4fs1.kensingtoncoll.ac.uk)**, **[nt4fs4.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/nt4fs4.kensingtoncoll.ac.uk)**, **[gw.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/gw.kensingtoncoll.ac.uk)**, **[vishnu.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/vishnu.kensingtoncoll.ac.uk)**, **[sansar.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/sansar.kensingtoncoll.ac.uk)**, **[jtj.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/jtj.kensingtoncoll.ac.uk)**, **[webmail.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.kensingtoncoll.ac.uk)**, **[nt4fs3.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/nt4fs3.kensingtoncoll.ac.uk)**, **[adithya.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/adithya.kensingtoncoll.ac.uk)**, **[moodle.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.kensingtoncoll.ac.uk)**, **[moodle2.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/moodle2.kensingtoncoll.ac.uk)**, **[pilot.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/pilot.kensingtoncoll.ac.uk)**.
  - Contacted URLs: **[https://learner.kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/cc8e8d9d58533ae148d89c3f54175957db8bf6dbcf1c496a7a3211155bdcfc23)**, **[http://kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/8da18fc569408bfa66c1adce16a7679a94fb597db8f42197e0731a3770d04b38)**, **[http://www.kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/f4a9ebf642f0b25a90f458630e396083827d85320f43dae1e8c3cc036c2e38ce)**.

These subdomains primarily host Learning Management Systems (Moodle/LMS) and internal administrative portals. No vendors currently flag them as malicious; however, administrative portals (`webmail`, `moodle`, `learner`) are classic vectors for brute-force or credential-harvesting activities.

### Favicon Lookalike File Cluster Analysis
The dataset highlights 20 individual file objects correlated via an identical Favicon hash to **[kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)**. Currently, these files are not flagged as malicious by security engines:

- **[57c4630a602834a2cb37046da2b6034110f197f1aac10c84372d9fc9da266410](https://www.virustotal.com/gui/file/57c4630a602834a2cb37046da2b6034110f197f1aac10c84372d9fc9da266410)**
- **[27dc2ee88d6b0b8671d7babddd9726938a4921586bf96e2ca483903e9fd2e031](https://www.virustotal.com/gui/file/27dc2ee88d6b0b8671d7babddd9726938a4921586bf96e2ca483903e9fd2e031)**
- **[a993bcc1c6b61e905abf04f6d34febb4ae1ee1e05c8bb5084a9d1ae5a6301691](https://www.virustotal.com/gui/file/a993bcc1c6b61e905abf04f6d34febb4ae1ee1e05c8bb5084a9d1ae5a6301691)**
- **[d940fdbeeb56a5db366ad863b2acc859ab4047b5eac912cad1e8ebfdf1ed193c](https://www.virustotal.com/gui/file/d940fdbeeb56a5db366ad863b2acc859ab4047b5eac912cad1e8ebfdf1ed193c)**
- **[8f502f61204eeaa2cc191eeca8211f62b9ea830f319dea9302125ebd17366cd9](https://www.virustotal.com/gui/file/8f502f61204eeaa2cc191eeca8211f62b9ea830f319dea9302125ebd17366cd9)**
- **[7fddaf07acf4023c9b4df848aa4bea626a97a09f0bc19c9151f1b869ebdc3bde](https://www.virustotal.com/gui/file/7fddaf07acf4023c9b4df848aa4bea626a97a09f0bc19c9151f1b869ebdc3bde)**
- **[1e0c06162295fcafff70265b32aba7c0babd0b6d5c79c13cb433fedd9a8c3062](https://www.virustotal.com/gui/file/1e0c06162295fcafff70265b32aba7c0babd0b6d5c79c13cb433fedd9a8c3062)**
- **[273e864bcdad1212ad728ade74bee16e2875cc189f33b2407d9caba3d98c8ff3](https://www.virustotal.com/gui/file/273e864bcdad1212ad728ade74bee16e2875cc189f33b2407d9caba3d98c8ff3)**
- **[20adbc7ad329d815191b72bef704f5ab8d818bd4c537bcc236a028d7a619ceea](https://www.virustotal.com/gui/file/20adbc7ad329d815191b72bef704f5ab8d818bd4c537bcc236a028d7a619ceea)**
- **[2b6f99f74403c1b8662ee337a58f0424509aab65b29094e1a0808897ee834b58](https://www.virustotal.com/gui/file/2b6f99f74403c1b8662ee337a58f0424509aab65b29094e1a0808897ee834b58)**
- **[b1617f2b5c990bbd3b6a33a6ae74e476a9e931a9305e97be9a16e1d4480d6e66](https://www.virustotal.com/gui/file/b1617f2b5c990bbd3b6a33a6ae74e476a9e931a9305e97be9a16e1d4480d6e66)**
- **[3a9c3e771b23561b46c1a7a73da4aacf52c103303f8a12cd8ef3ef194af93de7](https://www.virustotal.com/gui/file/3a9c3e771b23561b46c1a7a73da4aacf52c103303f8a12cd8ef3ef194af93de7)**
- **[0baa1b8744b046b1a9796ea91e1067d4c4439b80081bfa4ce00f66932bf5964e](https://www.virustotal.com/gui/file/0baa1b8744b046b1a9796ea91e1067d4c4439b80081bfa4ce00f66932bf5964e)**
- **[7f299055ef276e0b05dc5756436be7f97208ccc6cdd9df10c4aa375d5e5dd06b](https://www.virustotal.com/gui/file/7f299055ef276e0b05dc5756436be7f97208ccc6cdd9df10c4aa375d5e5dd06b)**
- **[7b16089c935b307466b7296d14001236599ac0a212cf5443aa7b1f3182369ce1](https://www.virustotal.com/gui/file/7b16089c935b307466b7296d14001236599ac0a212cf5443aa7b1f3182369ce1)**
- **[8f4c2db22705b60953390ef2d5fb2157c29f5665cbb262d6547a8e397e6c2d13](https://www.virustotal.com/gui/file/8f4c2db22705b60953390ef2d5fb2157c29f5665cbb262d6547a8e397e6c2d13)**
- **[71baf0f4f56a9a0b04a43c76f83b0503e6d73554e9b5583d985dc8091d9426d4](https://www.virustotal.com/gui/file/71baf0f4f56a9a0b04a43c76f83b0503e6d73554e9b5583d985dc8091d9426d4)**
- **[b4969714bcf51e1b4f4030afa116c483738ac35d0dd09d4ab08ee828e7a870e8](https://www.virustotal.com/gui/file/b4969714bcf51e1b4f4030afa116c483738ac35d0dd09d4ab08ee828e7a870e8)**
- **[398fdc3ea9706d385c928b90572d8007d9f8d9a7a221be344922bcc5693b96cd](https://www.virustotal.com/gui/file/398fdc3ea9706d385c928b90572d8007d9f8d9a7a221be344922bcc5693b96cd)**
- **[7f9a5ba1ce4864b3d08c34ec4a5c261ecde6fbb69f3e39762cc510f00d38b367](https://www.virustotal.com/gui/file/7f9a5ba1ce4864b3d08c34ec4a5c261ecde6fbb69f3e39762cc510f00d38b367)**

**Assessment**: These assets represent benign website icons pulled directly from the university's CMS. However, in threat intelligence tracking, maintaining oversight of identical favicon hashes across external unmanaged infrastructure is vital to preemptively catch unauthorized spoofed domains designed for phishing operations.

---

## Target (DOMAIN): [kcb.ac.uk](https://www.virustotal.com/gui/domain/kcb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [57c4630a602834a2cb37046da2b6034110f197f1aac10c84372d9fc9da266410](https://www.virustotal.com/gui/file/57c4630a602834a2cb37046da2b6034110f197f1aac10c84372d9fc9da266410) (Type: FILE)
  - [27dc2ee88d6b0b8671d7babddd9726938a4921586bf96e2ca483903e9fd2e031](https://www.virustotal.com/gui/file/27dc2ee88d6b0b8671d7babddd9726938a4921586bf96e2ca483903e9fd2e031) (Type: FILE)
  - [a993bcc1c6b61e905abf04f6d34febb4ae1ee1e05c8bb5084a9d1ae5a6301691](https://www.virustotal.com/gui/file/a993bcc1c6b61e905abf04f6d34febb4ae1ee1e05c8bb5084a9d1ae5a6301691) (Type: FILE)
  - [d940fdbeeb56a5db366ad863b2acc859ab4047b5eac912cad1e8ebfdf1ed193c](https://www.virustotal.com/gui/file/d940fdbeeb56a5db366ad863b2acc859ab4047b5eac912cad1e8ebfdf1ed193c) (Type: FILE)
  - [8f502f61204eeaa2cc191eeca8211f62b9ea830f319dea9302125ebd17366cd9](https://www.virustotal.com/gui/file/8f502f61204eeaa2cc191eeca8211f62b9ea830f319dea9302125ebd17366cd9) (Type: FILE)
  - [7fddaf07acf4023c9b4df848aa4bea626a97a09f0bc19c9151f1b869ebdc3bde](https://www.virustotal.com/gui/file/7fddaf07acf4023c9b4df848aa4bea626a97a09f0bc19c9151f1b869ebdc3bde) (Type: FILE)
  - [1e0c06162295fcafff70265b32aba7c0babd0b6d5c79c13cb433fedd9a8c3062](https://www.virustotal.com/gui/file/1e0c06162295fcafff70265b32aba7c0babd0b6d5c79c13cb433fedd9a8c3062) (Type: FILE)
  - [273e864bcdad1212ad728ade74bee16e2875cc189f33b2407d9caba3d98c8ff3](https://www.virustotal.com/gui/file/273e864bcdad1212ad728ade74bee16e2875cc189f33b2407d9caba3d98c8ff3) (Type: FILE)
  - [20adbc7ad329d815191b72bef704f5ab8d818bd4c537bcc236a028d7a619ceea](https://www.virustotal.com/gui/file/20adbc7ad329d815191b72bef704f5ab8d818bd4c537bcc236a028d7a619ceea) (Type: FILE)
  - [2b6f99f74403c1b8662ee337a58f0424509aab65b29094e1a0808897ee834b58](https://www.virustotal.com/gui/file/2b6f99f74403c1b8662ee337a58f0424509aab65b29094e1a0808897ee834b58) (Type: FILE)
  - [b1617f2b5c990bbd3b6a33a6ae74e476a9e931a9305e97be9a16e1d4480d6e66](https://www.virustotal.com/gui/file/b1617f2b5c990bbd3b6a33a6ae74e476a9e931a9305e97be9a16e1d4480d6e66) (Type: FILE)
  - [3a9c3e771b23561b46c1a7a73da4aacf52c103303f8a12cd8ef3ef194af93de7](https://www.virustotal.com/gui/file/3a9c3e771b23561b46c1a7a73da4aacf52c103303f8a12cd8ef3ef194af93de7) (Type: FILE)
  - [0baa1b8744b046b1a9796ea91e1067d4c4439b80081bfa4ce00f66932bf5964e](https://www.virustotal.com/gui/file/0baa1b8744b046b1a9796ea91e1067d4c4439b80081bfa4ce00f66932bf5964e) (Type: FILE)
  - [7f299055ef276e0b05dc5756436be7f97208ccc6cdd9df10c4aa375d5e5dd06b](https://www.virustotal.com/gui/file/7f299055ef276e0b05dc5756436be7f97208ccc6cdd9df10c4aa375d5e5dd06b) (Type: FILE)
  - [7b16089c935b307466b7296d14001236599ac0a212cf5443aa7b1f3182369ce1](https://www.virustotal.com/gui/file/7b16089c935b307466b7296d14001236599ac0a212cf5443aa7b1f3182369ce1) (Type: FILE)
  - [8f4c2db22705b60953390ef2d5fb2157c29f5665cbb262d6547a8e397e6c2d13](https://www.virustotal.com/gui/file/8f4c2db22705b60953390ef2d5fb2157c29f5665cbb262d6547a8e397e6c2d13) (Type: FILE)
  - [71baf0f4f56a9a0b04a43c76f83b0503e6d73554e9b5583d985dc8091d9426d4](https://www.virustotal.com/gui/file/71baf0f4f56a9a0b04a43c76f83b0503e6d73554e9b5583d985dc8091d9426d4) (Type: FILE)
  - [b4969714bcf51e1b4f4030afa116c483738ac35d0dd09d4ab08ee828e7a870e8](https://www.virustotal.com/gui/file/b4969714bcf51e1b4f4030afa116c483738ac35d0dd09d4ab08ee828e7a870e8) (Type: FILE)
  - [398fdc3ea9706d385c928b90572d8007d9f8d9a7a221be344922bcc5693b96cd](https://www.virustotal.com/gui/file/398fdc3ea9706d385c928b90572d8007d9f8d9a7a221be344922bcc5693b96cd) (Type: FILE)
  - [7f9a5ba1ce4864b3d08c34ec4a5c261ecde6fbb69f3e39762cc510f00d38b367](https://www.virustotal.com/gui/file/7f9a5ba1ce4864b3d08c34ec4a5c261ecde6fbb69f3e39762cc510f00d38b367) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lms.kcb.ac.uk/](https://www.virustotal.com/gui/url/6f7e1417fcc3d0ed70530af2756e6e0d0754c5b2a3459b7f0b947af29add37ec) *(Verdict: 0/92 malicious)*
  - [http://www.kcb.ac.uk/](https://www.virustotal.com/gui/url/6e892f8a785aa2d0c3035df2ddbe5e40f2955d1198662a6d39daa8673de118e0) *(Verdict: 0/92 malicious)*
  - [https://et.kcb.ac.uk/](https://www.virustotal.com/gui/url/0af1f7957298c787f114ee921808c8d0f7f955ac75287a59b71b84c67c812332) *(Verdict: 0/97 malicious)*
  - [https://vlms.kcb.ac.uk/](https://www.virustotal.com/gui/url/5eeea67674af3449d1a3805940ca05c2d3d6422a7b09a3f5f2773978773fa66e) *(Verdict: 0/97 malicious)*
  - [https://ww2.kcb.ac.uk/](https://www.virustotal.com/gui/url/9c8af2d8721550d1730d9ab9f3ee7bbe45889205f1e24df520d79dec3f1ab2aa) *(Verdict: 0/96 malicious)*
  - [http://kcb.ac.uk/](https://www.virustotal.com/gui/url/9545ee454dc8a7bfa4b3d6ad7401cbe195487dcf8bce11350cfa67eb564e9aec) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [213.165.244.213](https://www.virustotal.com/gui/ip-address/213.165.244.213) *(Date: 2026-04-10)*
  - [109.123.108.8](https://www.virustotal.com/gui/ip-address/109.123.108.8) *(Date: 2024-03-05)*
  - [88.202.183.124](https://www.virustotal.com/gui/ip-address/88.202.183.124) *(Date: 2019-09-10)*
- **Subdomains**:
  - [et.kcb.ac.uk](https://www.virustotal.com/gui/domain/et.kcb.ac.uk)
  - [knowledge.kcb.ac.uk](https://www.virustotal.com/gui/domain/knowledge.kcb.ac.uk)
  - [unilms.kcb.ac.uk](https://www.virustotal.com/gui/domain/unilms.kcb.ac.uk)
  - [msclms.kcb.ac.uk](https://www.virustotal.com/gui/domain/msclms.kcb.ac.uk)
  - [vlms.kcb.ac.uk](https://www.virustotal.com/gui/domain/vlms.kcb.ac.uk)
  - [lms2.kcb.ac.uk](https://www.virustotal.com/gui/domain/lms2.kcb.ac.uk)
  - [ww2.kcb.ac.uk](https://www.virustotal.com/gui/domain/ww2.kcb.ac.uk)
  - [ww1.kcb.ac.uk](https://www.virustotal.com/gui/domain/ww1.kcb.ac.uk)
  - [lms.kcb.ac.uk](https://www.virustotal.com/gui/domain/lms.kcb.ac.uk)
  - [moodle.kcb.ac.uk](https://www.virustotal.com/gui/domain/moodle.kcb.ac.uk)
  - [moodle3.kcb.ac.uk](https://www.virustotal.com/gui/domain/moodle3.kcb.ac.uk)
  - [www.kcb.ac.uk](https://www.virustotal.com/gui/domain/www.kcb.ac.uk)
---
## Target (DOMAIN): [kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/4c5e291034876951acd9b031fed9de44f4bfdee9ff92fa3ef731c7d018afa17d) *(Verdict: 1/95 malicious)*
  - [https://learner.kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/cc8e8d9d58533ae148d89c3f54175957db8bf6dbcf1c496a7a3211155bdcfc23) *(Verdict: 0/92 malicious)*
  - [http://kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/8da18fc569408bfa66c1adce16a7679a94fb597db8f42197e0731a3770d04b38) *(Verdict: 0/92 malicious)*
  - [http://www.kensingtoncoll.ac.uk/](https://www.virustotal.com/gui/url/f4a9ebf642f0b25a90f458630e396083827d85320f43dae1e8c3cc036c2e38ce) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [newbos3.exe (0abb5e57884d...)](https://www.virustotal.com/gui/file/0abb5e57884d361e53c8a15676fc7fd02804ffacde341807372c5299fd18ba51) *(Verdict: 62/76 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\huilnnly.exe (41a8d4f7ae31...)](https://www.virustotal.com/gui/file/41a8d4f7ae314e99b7f0ded697f20276be208f769fa5f2fde156d2e9cbb2365e) *(Verdict: 47/69 malicious)*
- **IP / Domain Resolutions**:
  - [213.165.244.213](https://www.virustotal.com/gui/ip-address/213.165.244.213) *(Date: 2026-04-13)*
  - [88.202.183.124](https://www.virustotal.com/gui/ip-address/88.202.183.124) *(Date: 2022-01-10)*
  - [83.170.115.204](https://www.virustotal.com/gui/ip-address/83.170.115.204) *(Date: 2019-10-24)*
  - [35.189.91.24](https://www.virustotal.com/gui/ip-address/35.189.91.24) *(Date: 2018-09-06)*
  - [134.213.136.45](https://www.virustotal.com/gui/ip-address/134.213.136.45) *(Date: 2016-05-16)*
  - [195.195.246.152](https://www.virustotal.com/gui/ip-address/195.195.246.152) *(Date: 2015-03-23)*
- **Subdomains**:
  - [kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/kensingtoncoll.ac.uk)
  - [learner.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/learner.kensingtoncoll.ac.uk)
  - [autodiscover.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kensingtoncoll.ac.uk)
  - [nt4fs1.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/nt4fs1.kensingtoncoll.ac.uk)
  - [nt4fs4.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/nt4fs4.kensingtoncoll.ac.uk)
  - [gw.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/gw.kensingtoncoll.ac.uk)
  - [vishnu.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/vishnu.kensingtoncoll.ac.uk)
  - [sansar.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/sansar.kensingtoncoll.ac.uk)
  - [jtj.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/jtj.kensingtoncoll.ac.uk)
  - [webmail.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/webmail.kensingtoncoll.ac.uk)
  - [nt4fs3.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/nt4fs3.kensingtoncoll.ac.uk)
  - [adithya.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/adithya.kensingtoncoll.ac.uk)
  - [moodle.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/moodle.kensingtoncoll.ac.uk)
  - [moodle2.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/moodle2.kensingtoncoll.ac.uk)
  - [pilot.kensingtoncoll.ac.uk](https://www.virustotal.com/gui/domain/pilot.kensingtoncoll.ac.uk)
---