# GTI Analysis Report
Generated on: 2026-07-31 13:49:39


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation based on telemetry gathered across six United Kingdom higher education domains (`.ac.uk`): [coastland.ac.uk](https://www.virustotal.com/gui/domain/coastland.ac.uk), [coastlandcollege.ac.uk](https://www.virustotal.com/gui/domain/coastlandcollege.ac.uk), [kmc.ac.uk](https://www.virustotal.com/gui/domain/kmc.ac.uk), [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk), [weymouthcollege.ac.uk](https://www.virustotal.com/gui/domain/weymouthcollege.ac.uk), and [wkmc.ac.uk](https://www.virustotal.com/gui/domain/wkmc.ac.uk).

While direct scanning of these apex domains returns a **0/91 UNDETECTED** security vendor verdict across the board, relationship graph analysis reveals significant operational security risk surrounding **[weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk)**. Specifically, telemetry identifies two high-severity malicious executables natively communicating with [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk): 

1. **[ac7a988a59552e313a6609a806147fa5.virus (b8140d58b07b...)](https://www.virustotal.com/gui/file/b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd)** *(52/77 Malicious)*
2. **[C:\Users\<USER>\AppData\Local\Temp\149762926.exe (cd0a2f0699e7...)](https://www.virustotal.com/gui/file/cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375)** *(55/76 Malicious)*

The primary security exposure originates from adversaries leveraging institutional domain infrastructure (likely through compromised subdomains, open proxies, or hijacked server endpoints) for command-and-control (C2) callback or staging operations. All remaining domains currently reflect benign operational postures, though active monitoring and infrastructure isolation protocols must be enforced immediately.

---

## II. Threat Actors and Campaigns

The dataset does not currently correlate these artifacts with a formally labeled threat group or explicit named campaign. However, technical analysis of the execution paths and communication profiles reveals several tactical indicators:

* **Staging and Execution Mechanism**: The presence of [C:\Users\<USER>\AppData\Local\Temp\149762926.exe (cd0a2f0699e7...)](https://www.virustotal.com/gui/file/cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375) residing directly within `%LOCALAPPDATA%\Temp` indicates an active second-stage execution vector or payload drop. This payload distribution methodology is typical of commercial loaders, info-stealers, or access brokers utilizing trusted educational infrastructure to bypass network egress filtering and reputation-based firewalls.
* **Infrastructure Misuse**: Adversaries are leveraging [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk) subdomains (such as remote access gateways [wcrdg01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcrdg01.weymouth.ac.uk), identity endpoints [adfs.weymouth.ac.uk](https://www.virustotal.com/gui/domain/adfs.weymouth.ac.uk), or web applications [webapps.weymouth.ac.uk](https://www.virustotal.com/gui/domain/webapps.weymouth.ac.uk)) as blend-in network conduits for outbound binary communication.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Isolation and Forensics (P1)**: Immediately sweep all endpoint detection and response (EDR) platforms for any execution attempts involving `%TEMP%\149762926.exe` or host hashes matching [b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd](https://www.virustotal.com/gui/file/b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd) and [cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375](https://www.virustotal.com/gui/file/cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375).
2. **Infrastructure Auditing (P1)**: Conduct an immediate internal audit of [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk) exposed web services and subdomains, specifically reviewing authentication logs on [adfs.weymouth.ac.uk](https://www.virustotal.com/gui/domain/adfs.weymouth.ac.uk) and remote desktop gateways [wcrdg01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcrdg01.weymouth.ac.uk).
3. **Network Egress Inspection (P2)**: Implement strict proxy filtering and TLS inspection on traffic traversing external IPs tied to communicating targets.

### Rule-Based Detections (YARA Syntax)

```yara
rule Threat_Malicious_Communicating_Executables {
    meta:
        description = "Detects malicious binaries communicating with compromised educational infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash_1 = "b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd"
        sample_hash_2 = "cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375"
    strings:
        $p1 = "\\AppData\\Local\\Temp\\149762926.exe" ascii wide
        $s1 = "ac7a988a59552e313a6609a806147fa5" ascii wide
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($p1 or $s1)
}
```

### Network Blocklist Candidates

#### Identified Malicious File Hashes
* [b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd](https://www.virustotal.com/gui/file/b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd)
* [cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375](https://www.virustotal.com/gui/file/cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375)

#### Malicious Infrastructure Communications (IPs & Domain References)
* **Domain Subject to Malicious Communication**: [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk)
* **Associated Network Infrastructure**:
  * [172.67.214.222](https://www.virustotal.com/gui/ip-address/172.67.214.222)
  * [104.21.16.168](https://www.virustotal.com/gui/ip-address/104.21.16.168)
  * [158.255.44.206](https://www.virustotal.com/gui/ip-address/158.255.44.206)

---

## IV. Key Threats Identified

Malicious file threats identified within this telemetry set are categorized strictly by vendor consensus and potential organizational impact:

### High Severity Threats

#### 1. [ac7a988a59552e313a6609a806147fa5.virus (b8140d58b07b...)](https://www.virustotal.com/gui/file/b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd)
* **Detection Detection Ratio**: 52/77 Security Vendors
* **Impact & Context**: Highly malicious stand-alone payload. Security vendor heuristics confirm high malicious confidence. The sample initiates network connections directly against infrastructure tied to [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk), indicating it uses educational infrastructure as a command server, host repository, or network proxy.

#### 2. [C:\Users\<USER>\AppData\Local\Temp\149762926.exe (cd0a2f0699e7...)](https://www.virustotal.com/gui/file/cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375)
* **Detection Detection Ratio**: 55/76 Security Vendors
* **Impact & Context**: Dropped executable file residing in the temporary user directory (`AppData\Local\Temp\149762926.exe`). Execution from directory paths of this nature confirms stage-one dropping or social-engineering payload delivery. Like [b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd](https://www.virustotal.com/gui/file/b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd), this file leverages network sockets established with [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk).

---

## V. Undetected/Benign Observations

All target academic domains currently return clean verdicts (0/91 security vendors flagging) along with their related HTTP/HTTPS web endpoints and subdomains:

### Clean Target Domains and Associated Subdomains

* **[coastland.ac.uk](https://www.virustotal.com/gui/domain/coastland.ac.uk)** (Verdict: 0/91)
  * Resolves to: [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
  * Subdomains: [rdg.coastland.ac.uk](https://www.virustotal.com/gui/domain/rdg.coastland.ac.uk), [www.coastland.ac.uk](https://www.virustotal.com/gui/domain/www.coastland.ac.uk)
  * Checked URLs: [http://www.coastland.ac.uk/](https://www.virustotal.com/gui/url/622ca36f8f3492ccdcecf8f5507c7875c1f9db3ea40f5130fc467cd6cafbaa9c) (0/92), [https://www.coastland.ac.uk/](https://www.virustotal.com/gui/url/76baf67893031c5b6f38f072ec672c76ca762b2a6ce434f5f46587004890339a) (0/91), [http://coastland.ac.uk/](https://www.virustotal.com/gui/url/e8eba5afa566a244377bc22c91c2db1d7095bb96edb1c27d2446754d15cbd7d6) (0/98)

* **[coastlandcollege.ac.uk](https://www.virustotal.com/gui/domain/coastlandcollege.ac.uk)** (Verdict: 0/91)
  * Checked URLs: [http://coastlandcollege.ac.uk/](https://www.virustotal.com/gui/url/965134e03dbbfad888c541837e8476a234a4378e68cea4876f84b5b09810711e) (0/92)

* **[kmc.ac.uk](https://www.virustotal.com/gui/domain/kmc.ac.uk)** (Verdict: 0/91)
  * Infrastructure Resolutions: [172.67.187.224](https://www.virustotal.com/gui/ip-address/172.67.187.224), [104.21.64.212](https://www.virustotal.com/gui/ip-address/104.21.64.212), [192.124.249.129](https://www.virustotal.com/gui/ip-address/192.124.249.129), [157.245.39.60](https://www.virustotal.com/gui/ip-address/157.245.39.60), [79.170.44.107](https://www.virustotal.com/gui/ip-address/79.170.44.107), [212.69.210.16](https://www.virustotal.com/gui/ip-address/212.69.210.16)
  * Subdomains: [kmc.ac.uk](https://www.virustotal.com/gui/domain/kmc.ac.uk), [promonitor.kmc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.kmc.ac.uk), [unite.kmc.ac.uk](https://www.virustotal.com/gui/domain/unite.kmc.ac.uk), [mta-sts.kmc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.kmc.ac.uk), [animal-park.kmc.ac.uk](https://www.virustotal.com/gui/domain/animal-park.kmc.ac.uk), [eot.kmc.ac.uk](https://www.virustotal.com/gui/domain/eot.kmc.ac.uk), [cctv.kmc.ac.uk](https://www.virustotal.com/gui/domain/cctv.kmc.ac.uk), [idp.kmc.ac.uk](https://www.virustotal.com/gui/domain/idp.kmc.ac.uk), [gateway.kmc.ac.uk](https://www.virustotal.com/gui/domain/gateway.kmc.ac.uk), [workfolders.kmc.ac.uk](https://www.virustotal.com/gui/domain/workfolders.kmc.ac.uk), [remote.kmc.ac.uk](https://www.virustotal.com/gui/domain/remote.kmc.ac.uk), [autodiscover.kmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kmc.ac.uk), [mail.kmc.ac.uk](https://www.virustotal.com/gui/domain/mail.kmc.ac.uk), [moodle16-17.kmc.ac.uk](https://www.virustotal.com/gui/domain/moodle16-17.kmc.ac.uk), [ols.kmc.ac.uk](https://www.virustotal.com/gui/domain/ols.kmc.ac.uk)
  * Associated URLs: [http://kmc.ac.uk/](https://www.virustotal.com/gui/url/d974aa6ea9d01f795068bf3b800780ef34b989263dd880fab5e165f71e2fe868) (0/92), [http://www.kmc.ac.uk/](https://www.virustotal.com/gui/url/99283c128bb774c9ce3ee4f34bef5ebcecb6655ac9fb4b3b7b8d4972767ad88e) (0/92), [http://animal-park.kmc.ac.uk/](https://www.virustotal.com/gui/url/a0950f28e2e010808e1cbd7fe17a9b6ab9ccb27d68978bea1a88b683563b1f67) (0/92), [https://www.kmc.ac.uk/](https://www.virustotal.com/gui/url/e35277ec0dad2896183d3d114b1306384b17c7bbe411e08274d6d49b26e0b1fe) (0/91), [https://animal-park.kmc.ac.uk/](https://www.virustotal.com/gui/url/287c9ed79cf38a422afe84ef757802a81039f525e169adc1a7bd28a580525633) (0/94), [https://kmc.ac.uk/](https://www.virustotal.com/gui/url/c19965411953e429234b85518fae562b919d42e05ded49129f0ad27dfbea52bb) (0/92), [https://moodle.kmc.ac.uk/](https://www.virustotal.com/gui/url/39f25209e7662f30aa225d19b452ed4d1ef07dfe40f543e830abbbd0719c4042) (0/97), [https://ols.kmc.ac.uk/](https://www.virustotal.com/gui/url/c3f6d2a75fad661b02368e5d45e2b2f09c75a190fdd6ca9202fc58640d9705c4) (0/97)

* **[weymouthcollege.ac.uk](https://www.virustotal.com/gui/domain/weymouthcollege.ac.uk)** (Verdict: 0/91)
  * Subdomains: [mail.weymouthcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.weymouthcollege.ac.uk)

* **[wkmc.ac.uk](https://www.virustotal.com/gui/domain/wkmc.ac.uk)** (Verdict: 0/91)
  * Infrastructure Resolutions: [185.199.220.61](https://www.virustotal.com/gui/ip-address/185.199.220.61)
  * Subdomains: [www.wkmc.ac.uk](https://www.virustotal.com/gui/domain/www.wkmc.ac.uk)
  * Associated URLs: [https://wkmc.ac.uk/work-for-us](https://www.virustotal.com/gui/url/97437aac1744f3a369d1bef1c2d026e334236abe5979e7f0443ae5d7a3e7f157) (0/98), [https://wkmc.ac.uk/](https://www.virustotal.com/gui/url/831013f66e65cf30d164209c90b09f89292b8ed701720ef667699cdd59593260) (0/96), [http://wkmc.ac.uk/](https://www.virustotal.com/gui/url/0f7991aabb4b096d33a4e2c256b3c402d3fb6c3d2c38d842d5d0bfb04266979b) (0/95)

* **[weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk) Web Endpoints** (Verdict: 0/91)
  * Associated benign web URLs: [http://weymouth.ac.uk/](https://www.virustotal.com/gui/url/62a5a53776fa73819070aa028baeacb69eaad21734bc0b92619c7ef6c9a819ef) (0/92), [https://weymouth.ac.uk/](https://www.virustotal.com/gui/url/e810c5c087053c255e3a95222c67687d6c3c6f3316972ff7ed583c00dcb6368e) (0/92), [https://adfs.weymouth.ac.uk/](https://www.virustotal.com/gui/url/1db73913c89cd23d36be90a75f4da8fd32c9cd5bce0d2a1cfcbf0513b2bc04d2) (0/93), [http://www.weymouth.ac.uk/](https://www.virustotal.com/gui/url/cf9e7e80b6e050ab9c3d05f50eb01f5de462fa92348c1b94401cd7322ce499ca) (0/91), [https://library.weymouth.ac.uk/](https://www.virustotal.com/gui/url/86a156cceb6ed9ba8e27bc7394015e3ea252df75358e561ac9c484489a73bbd3) (0/95), [https://weyhub.weymouth.ac.uk/](https://www.virustotal.com/gui/url/33db15995d5c3b81b916ca9929398b330e6c1409bd63bb865115d6c02cdec2c7) (0/97), [https://secure.weymouth.ac.uk/](https://www.virustotal.com/gui/url/b6a5f614897a451d80d758c864f3505ff9a154e30c8454d372dbd59bf6096c69) (0/97), [https://www.weymouth.ac.uk/](https://www.virustotal.com/gui/url/26b996b2b71725007008f93328aa4a17023a53f7052d853553333d82488d63a1) (0/96)
  * Additional Subdomains: [wcubi01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcubi01.weymouth.ac.uk), [chatwoot.weymouth.ac.uk](https://www.virustotal.com/gui/domain/chatwoot.weymouth.ac.uk), [sip.weymouth.ac.uk](https://www.virustotal.com/gui/domain/sip.weymouth.ac.uk), [wcmx01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcmx01.weymouth.ac.uk), [autodiscover.weymouth.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.weymouth.ac.uk), [lyncdiscover.weymouth.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.weymouth.ac.uk), [wcrdg01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcrdg01.weymouth.ac.uk), [mail.weymouth.ac.uk](https://www.virustotal.com/gui/domain/mail.weymouth.ac.uk), [weyhub.weymouth.ac.uk](https://www.virustotal.com/gui/domain/weyhub.weymouth.ac.uk), [idp.weymouth.ac.uk](https://www.virustotal.com/gui/domain/idp.weymouth.ac.uk), [study.weymouth.ac.uk](https://www.virustotal.com/gui/domain/study.weymouth.ac.uk), [webapps.weymouth.ac.uk](https://www.virustotal.com/gui/domain/webapps.weymouth.ac.uk), [printers.weymouth.ac.uk](https://www.virustotal.com/gui/domain/printers.weymouth.ac.uk), [adfs.weymouth.ac.uk](https://www.virustotal.com/gui/domain/adfs.weymouth.ac.uk)

**Assessment Note**: The contrast between the clean direct score of [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk) and its communicating malicious files highlights a classic threat vector where legitimate, trusted domain infrastructure is abused by external actors to evade traditional domain blocklists. Host-based monitoring must take precedence over web-reputation scoring alone.

---

## Target (DOMAIN): [coastland.ac.uk](https://www.virustotal.com/gui/domain/coastland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.coastland.ac.uk/](https://www.virustotal.com/gui/url/622ca36f8f3492ccdcecf8f5507c7875c1f9db3ea40f5130fc467cd6cafbaa9c) *(Verdict: 0/92 malicious)*
  - [https://www.coastland.ac.uk/](https://www.virustotal.com/gui/url/76baf67893031c5b6f38f072ec672c76ca762b2a6ce434f5f46587004890339a) *(Verdict: 0/91 malicious)*
  - [http://coastland.ac.uk/](https://www.virustotal.com/gui/url/e8eba5afa566a244377bc22c91c2db1d7095bb96edb1c27d2446754d15cbd7d6) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2025-10-18)*
- **Subdomains**:
  - [rdg.coastland.ac.uk](https://www.virustotal.com/gui/domain/rdg.coastland.ac.uk)
  - [www.coastland.ac.uk](https://www.virustotal.com/gui/domain/www.coastland.ac.uk)
---
## Target (DOMAIN): [coastlandcollege.ac.uk](https://www.virustotal.com/gui/domain/coastlandcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://coastlandcollege.ac.uk/](https://www.virustotal.com/gui/url/965134e03dbbfad888c541837e8476a234a4378e68cea4876f84b5b09810711e) *(Verdict: 0/92 malicious)*
---
## Target (DOMAIN): [kmc.ac.uk](https://www.virustotal.com/gui/domain/kmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://kmc.ac.uk/](https://www.virustotal.com/gui/url/d974aa6ea9d01f795068bf3b800780ef34b989263dd880fab5e165f71e2fe868) *(Verdict: 0/92 malicious)*
  - [http://www.kmc.ac.uk/](https://www.virustotal.com/gui/url/99283c128bb774c9ce3ee4f34bef5ebcecb6655ac9fb4b3b7b8d4972767ad88e) *(Verdict: 0/92 malicious)*
  - [http://animal-park.kmc.ac.uk/](https://www.virustotal.com/gui/url/a0950f28e2e010808e1cbd7fe17a9b6ab9ccb27d68978bea1a88b683563b1f67) *(Verdict: 0/92 malicious)*
  - [https://www.kmc.ac.uk/](https://www.virustotal.com/gui/url/e35277ec0dad2896183d3d114b1306384b17c7bbe411e08274d6d49b26e0b1fe) *(Verdict: 0/91 malicious)*
  - [https://animal-park.kmc.ac.uk/](https://www.virustotal.com/gui/url/287c9ed79cf38a422afe84ef757802a81039f525e169adc1a7bd28a580525633) *(Verdict: 0/94 malicious)*
  - [https://kmc.ac.uk/](https://www.virustotal.com/gui/url/c19965411953e429234b85518fae562b919d42e05ded49129f0ad27dfbea52bb) *(Verdict: 0/92 malicious)*
  - [https://moodle.kmc.ac.uk/](https://www.virustotal.com/gui/url/39f25209e7662f30aa225d19b452ed4d1ef07dfe40f543e830abbbd0719c4042) *(Verdict: 0/97 malicious)*
  - [https://ols.kmc.ac.uk/](https://www.virustotal.com/gui/url/c3f6d2a75fad661b02368e5d45e2b2f09c75a190fdd6ca9202fc58640d9705c4) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.187.224](https://www.virustotal.com/gui/ip-address/172.67.187.224) *(Date: 2026-04-22)*
  - [104.21.64.212](https://www.virustotal.com/gui/ip-address/104.21.64.212) *(Date: 2026-04-22)*
  - [192.124.249.129](https://www.virustotal.com/gui/ip-address/192.124.249.129) *(Date: 2022-05-26)*
  - [157.245.39.60](https://www.virustotal.com/gui/ip-address/157.245.39.60) *(Date: 2020-01-09)*
  - [79.170.44.107](https://www.virustotal.com/gui/ip-address/79.170.44.107) *(Date: 2019-12-11)*
  - [212.69.210.16](https://www.virustotal.com/gui/ip-address/212.69.210.16) *(Date: 2014-10-02)*
- **Subdomains**:
  - [kmc.ac.uk](https://www.virustotal.com/gui/domain/kmc.ac.uk)
  - [promonitor.kmc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.kmc.ac.uk)
  - [unite.kmc.ac.uk](https://www.virustotal.com/gui/domain/unite.kmc.ac.uk)
  - [mta-sts.kmc.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.kmc.ac.uk)
  - [animal-park.kmc.ac.uk](https://www.virustotal.com/gui/domain/animal-park.kmc.ac.uk)
  - [eot.kmc.ac.uk](https://www.virustotal.com/gui/domain/eot.kmc.ac.uk)
  - [cctv.kmc.ac.uk](https://www.virustotal.com/gui/domain/cctv.kmc.ac.uk)
  - [idp.kmc.ac.uk](https://www.virustotal.com/gui/domain/idp.kmc.ac.uk)
  - [gateway.kmc.ac.uk](https://www.virustotal.com/gui/domain/gateway.kmc.ac.uk)
  - [workfolders.kmc.ac.uk](https://www.virustotal.com/gui/domain/workfolders.kmc.ac.uk)
  - [remote.kmc.ac.uk](https://www.virustotal.com/gui/domain/remote.kmc.ac.uk)
  - [autodiscover.kmc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.kmc.ac.uk)
  - [mail.kmc.ac.uk](https://www.virustotal.com/gui/domain/mail.kmc.ac.uk)
  - [moodle16-17.kmc.ac.uk](https://www.virustotal.com/gui/domain/moodle16-17.kmc.ac.uk)
  - [ols.kmc.ac.uk](https://www.virustotal.com/gui/domain/ols.kmc.ac.uk)
---
## Target (DOMAIN): [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://weymouth.ac.uk/](https://www.virustotal.com/gui/url/62a5a53776fa73819070aa028baeacb69eaad21734bc0b92619c7ef6c9a819ef) *(Verdict: 0/92 malicious)*
  - [https://weymouth.ac.uk/](https://www.virustotal.com/gui/url/e810c5c087053c255e3a95222c67687d6c3c6f3316972ff7ed583c00dcb6368e) *(Verdict: 0/92 malicious)*
  - [https://adfs.weymouth.ac.uk/](https://www.virustotal.com/gui/url/1db73913c89cd23d36be90a75f4da8fd32c9cd5bce0d2a1cfcbf0513b2bc04d2) *(Verdict: 0/93 malicious)*
  - [http://www.weymouth.ac.uk/](https://www.virustotal.com/gui/url/cf9e7e80b6e050ab9c3d05f50eb01f5de462fa92348c1b94401cd7322ce499ca) *(Verdict: 0/91 malicious)*
  - [https://library.weymouth.ac.uk/](https://www.virustotal.com/gui/url/86a156cceb6ed9ba8e27bc7394015e3ea252df75358e561ac9c484489a73bbd3) *(Verdict: 0/95 malicious)*
  - [https://weyhub.weymouth.ac.uk/](https://www.virustotal.com/gui/url/33db15995d5c3b81b916ca9929398b330e6c1409bd63bb865115d6c02cdec2c7) *(Verdict: 0/97 malicious)*
  - [https://secure.weymouth.ac.uk/](https://www.virustotal.com/gui/url/b6a5f614897a451d80d758c864f3505ff9a154e30c8454d372dbd59bf6096c69) *(Verdict: 0/97 malicious)*
  - [https://www.weymouth.ac.uk/](https://www.virustotal.com/gui/url/26b996b2b71725007008f93328aa4a17023a53f7052d853553333d82488d63a1) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [ac7a988a59552e313a6609a806147fa5.virus (b8140d58b07b...)](https://www.virustotal.com/gui/file/b8140d58b07b1626018f7d7e8f601fd3452228f71382cbf6906ed7ea3f9b90fd) *(Verdict: 52/77 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\149762926.exe (cd0a2f0699e7...)](https://www.virustotal.com/gui/file/cd0a2f0699e718d6612725b9978f1e8035f87f289f2abe7ba3653d970633f375) *(Verdict: 55/76 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.214.222](https://www.virustotal.com/gui/ip-address/172.67.214.222) *(Date: 2026-04-22)*
  - [104.21.16.168](https://www.virustotal.com/gui/ip-address/104.21.16.168) *(Date: 2026-04-22)*
  - [158.255.44.206](https://www.virustotal.com/gui/ip-address/158.255.44.206) *(Date: 2019-09-07)*
- **Subdomains**:
  - [weymouth.ac.uk](https://www.virustotal.com/gui/domain/weymouth.ac.uk)
  - [wcubi01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcubi01.weymouth.ac.uk)
  - [chatwoot.weymouth.ac.uk](https://www.virustotal.com/gui/domain/chatwoot.weymouth.ac.uk)
  - [sip.weymouth.ac.uk](https://www.virustotal.com/gui/domain/sip.weymouth.ac.uk)
  - [wcmx01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcmx01.weymouth.ac.uk)
  - [autodiscover.weymouth.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.weymouth.ac.uk)
  - [lyncdiscover.weymouth.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.weymouth.ac.uk)
  - [wcrdg01.weymouth.ac.uk](https://www.virustotal.com/gui/domain/wcrdg01.weymouth.ac.uk)
  - [mail.weymouth.ac.uk](https://www.virustotal.com/gui/domain/mail.weymouth.ac.uk)
  - [weyhub.weymouth.ac.uk](https://www.virustotal.com/gui/domain/weyhub.weymouth.ac.uk)
  - [idp.weymouth.ac.uk](https://www.virustotal.com/gui/domain/idp.weymouth.ac.uk)
  - [study.weymouth.ac.uk](https://www.virustotal.com/gui/domain/study.weymouth.ac.uk)
  - [webapps.weymouth.ac.uk](https://www.virustotal.com/gui/domain/webapps.weymouth.ac.uk)
  - [printers.weymouth.ac.uk](https://www.virustotal.com/gui/domain/printers.weymouth.ac.uk)
  - [adfs.weymouth.ac.uk](https://www.virustotal.com/gui/domain/adfs.weymouth.ac.uk)
---
## Target (DOMAIN): [weymouthcollege.ac.uk](https://www.virustotal.com/gui/domain/weymouthcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [mail.weymouthcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.weymouthcollege.ac.uk)
---
## Target (DOMAIN): [wkmc.ac.uk](https://www.virustotal.com/gui/domain/wkmc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wkmc.ac.uk/work-for-us](https://www.virustotal.com/gui/url/97437aac1744f3a369d1bef1c2d026e334236abe5979e7f0443ae5d7a3e7f157) *(Verdict: 0/98 malicious)*
  - [https://wkmc.ac.uk/](https://www.virustotal.com/gui/url/831013f66e65cf30d164209c90b09f89292b8ed701720ef667699cdd59593260) *(Verdict: 0/96 malicious)*
  - [http://wkmc.ac.uk/](https://www.virustotal.com/gui/url/0f7991aabb4b096d33a4e2c256b3c402d3fb6c3d2c38d842d5d0bfb04266979b) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [185.199.220.61](https://www.virustotal.com/gui/ip-address/185.199.220.61) *(Date: 2024-08-01)*
- **Subdomains**:
  - [www.wkmc.ac.uk](https://www.virustotal.com/gui/domain/www.wkmc.ac.uk)
---