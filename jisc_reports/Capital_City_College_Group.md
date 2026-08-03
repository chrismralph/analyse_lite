# GTI Analysis Report
Generated on: 2026-07-31 12:56:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment on Institutional Educational Infrastructure

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Source Telemetry:** VirusTotal / Global Threat Intelligence (GTI) Aggregated Data  

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted across a cluster of UK higher education and college group web domains, primarily belonging to the Capital City College Group (including [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk), [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk), [conel.ac.uk](https://www.virustotal.com/gui/domain/conel.ac.uk), [capitalccg.ac.uk](https://www.virustotal.com/gui/domain/capitalccg.ac.uk), and affiliated domains). 

### Key Findings & Trends:
1. **Domain Assessment**: All primary domains evaluated—including [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk), [capitalccg.ac.uk](https://www.virustotal.com/gui/domain/capitalccg.ac.uk), [capitalcct.ac.uk](https://www.virustotal.com/gui/domain/capitalcct.ac.uk), [capitalcitycg.ac.uk](https://www.virustotal.com/gui/domain/capitalcitycg.ac.uk), [capitalcitycollege.ac.uk](https://www.virustotal.com/gui/domain/capitalcitycollege.ac.uk), [chenel.ac.uk](https://www.virustotal.com/gui/domain/chenel.ac.uk), [conel.ac.uk](https://www.virustotal.com/gui/domain/conel.ac.uk), [mycandi.ac.uk](https://www.virustotal.com/gui/domain/mycandi.ac.uk), [visionnaires.ac.uk](https://www.virustotal.com/gui/domain/visionnaires.ac.uk), [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk), and [wkcic.ac.uk](https://www.virustotal.com/gui/domain/wkcic.ac.uk)—have a vendor detection score of **0/91** (UNDETECTED) and present no direct malicious hosting flags on their root URLs.
2. **Infrastructure Convergence**: Historical and current IP resolution data reveals strong centralization. Most target domains resolve to the shared IP address [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) (active in July 2026), alongside web security application providers such as Sucuri ([192.124.249.67](https://www.virustotal.com/gui/ip-address/192.124.249.67), [192.124.249.162](https://www.virustotal.com/gui/ip-address/192.124.249.162), [192.124.249.109](https://www.virustotal.com/gui/ip-address/192.124.249.109), and [192.124.249.168](https://www.virustotal.com/gui/ip-address/192.124.249.168)).
3. **Endpoint Malware Exposure**: Despite clean domain reputations, telemetry indicates active communication from compromised endpoints or malicious payloads attempting outreach to these domains:
   - [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk) is associated with [ssppsvc.exe (cad8776940b6...)](https://www.virustotal.com/gui/file/cad8776940b67f196d46c2a59fa22cb421c7d22ed5198769fc05d029bc59946b), a heavily flagged malicious executable (**51/75** vendors).
   - [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk) shows communications with [b0ber01.exe (c02c18a825dc...)](https://www.virustotal.com/gui/file/c02c18a825dc1f216df6ddda7a0078ac87b6a6000fd3c4546732381fcfa53d17) (**6/46** vendors).

---

## II. Threat Actors and Campaigns

### Threat Actor & Campaign Analysis:
While no named threat actor group (e.g., APT or ransomware syndicate) is explicitly attributed in the raw telemetry metadata, the behavioral TTPs (Tactics, Techniques, and Procedures) derived from the communicating files provide critical context:

* **System Process Masquerading (T1036.005)**: The binary [ssppsvc.exe (cad8776940b6...)](https://www.virustotal.com/gui/file/cad8776940b67f196d46c2a59fa22cb421c7d22ed5198769fc05d029bc59946b) uses a file name designed to mimic the legitimate Microsoft Windows Software Protection Platform Service (`sppsvc.exe`). Threat actors frequently deploy extra characters (e.g., double 's') to bypass casual process inspection by system administrators or basic keyword filters.
* **Opportunistic Target Profiling / Educational Sector Targeting**: Educational institutions are primary targets for credential harvesting, initial access brokers (IABs), and ransomware pre-positioning. Malicious binaries communicating with infrastructure like [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk) and [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk) indicate that internal institutional hosts may already be compromised and initiating outbound C2 telemetry or exfiltration under the guise of legitimate web traffic.

---

## III. Actionable Summary

### Prioritized Remediation Steps:
1. **Endpoint Threat Hunting & Isolation**:
   - Immediately query EDR/SIEM tools across internal networks for processes matching `ssppsvc.exe` or hashes associated with [ssppsvc.exe (cad8776940b6...)](https://www.virustotal.com/gui/file/cad8776940b67f196d46c2a59fa22cb421c7d22ed5198769fc05d029bc59946b). Isolate host systems running non-standard Windows services residing outside of `C:\Windows\System32\sppsvc.exe`.
2. **Deploy Detection Signatures**: Deploy the YARA signatures provided below to EDR and network inspection tools to flag suspicious binaries attempting process masquerading or exhibiting known hash traits.
3. **Audit Web Application Firewall (WAF) & DNS Logs**: Review DNS request logs originating from local networks heading to [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) to ensure non-web browser processes (like unverified `.exe` or `.apk` files) are not initiating connections to institutional subdomains.

### Draft YARA Rules

```yara
rule ThreatIntel_Malicious_Ssppsvc_Masquerade {
    meta:
        description = "Detects malicious executable ssppsvc.exe masquerading as Windows Software Protection Service"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        hash = "cad8776940b67f196d46c2a59fa22cb421c7d22ed5198769fc05d029bc59946b"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $s1 = "ssppsvc.exe" ascii wide nocase
        $s2 = "sppsvc" ascii wide nocase
    condition:
        $mz at 0 and ($s1 or ($s2 and filename == "ssppsvc.exe"))
}

rule ThreatIntel_Suspicious_B0ber01_Binary {
    meta:
        description = "Detects suspicious executable b0ber01.exe communicating with educational domains"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        hash = "c02c18a825dc1f216df6ddda7a0078ac87b6a6000fd3c4546732381fcfa53d17"
        severity = "Medium"
    strings:
        $mz = { 4D 5A }
        $str1 = "b0ber01" ascii wide nocase
    condition:
        $mz at 0 and $str1
}
```

### Network Blocklist Candidates:
* **IP Addresses for Inspection/Monitoring**:
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Shared hosting node active for primary domain infrastructure)*
  - [37.128.186.141](https://www.virustotal.com/gui/ip-address/37.128.186.141) *(Historical resolution for [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk))*
  - [83.137.228.209](https://www.virustotal.com/gui/ip-address/83.137.228.209) *(Historical resolution for [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk))*
  - [103.77.224.11](https://www.virustotal.com/gui/ip-address/103.77.224.11) *(Historical resolution for [conel.ac.uk](https://www.virustotal.com/gui/domain/conel.ac.uk))*
  - [185.156.65.74](https://www.virustotal.com/gui/ip-address/185.156.65.74) *(Historical resolution for [conel.ac.uk](https://.virustotal.com/gui/domain/conel.ac.uk))*

---

## IV. Key Threats Identified

### 1. High Severity Threats

#### **Executable: [ssppsvc.exe (cad8776940b6...)](https://www.virustotal.com/gui/file/cad8776940b67f196d46c2a59fa22cb421c7d22ed5198769fc05d029bc59946b)**
- **Detection Ratio**: 51/75 Security Vendors
- **Verdict**: Malicious (Trojan / Backdoor / Masquerader)
- **Associated Target Domain**: Communicating with [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk)
- **Analysis**:
  - **Masquerading Technique**: The process name `ssppsvc.exe` is engineered to mimic the legitimate Microsoft Software Protection Platform Service (`sppsvc.exe`). Legitimate `sppsvc.exe` resides in `%SystemRoot%\System32`. Any occurrence of `ssppsvc.exe` outside typical path structures or containing the extra 's' indicates malicious software execution.
  - **Risk**: High vendor detection indicates well-known malicious behavior, often linked to unauthorized administrative access, privilege escalation, persistent execution, or payload downloading on institutional networks.

---

### 2. Medium Severity Threats

#### **Executable: [b0ber01.exe (c02c18a825dc...)](https://www.virustotal.com/gui/file/c02c18a825dc1f216df6ddda7a0078ac87b6a6000fd3c4546732381fcfa53d17)**
- **Detection Ratio**: 6/46 Security Vendors
- **Verdict**: Suspicious / Low-Detection Malware
- **Associated Target Domain**: Communicating with [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk)
- **Analysis**:
  - **Behavior**: The non-standard naming scheme combined with a 6/46 detection ratio suggests either a newly compiled/packed variant or potentially targeted tool set.
  - **Risk**: Outbound communications to educational domains like [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk) warrant isolation and sandbox analysis to confirm whether it serves as a stager, stealer, or loader.

---

## V. Undetected/Benign Observations

### 1. Android Application File: [bw_krono_real_bd9b549c8ef2b50f82ea3063bcf9c218.apk (a16a9a5f8b36...)](https://www.virustotal.com/gui/file/a16a9a5f8b36cadd7a5cebd1d315dfeda648d55022ff50239df191b637fa7cec)
- **Detection Ratio**: 0/73 Security Vendors
- **Verdict**: UNDETECTED / Benign
- **Associated Target Domain**: Communicating with [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk)
- **Observation**: This APK appears to be a legitimate institutional mobile utility or student portal application (e.g., timetable/time-tracking tool indicated by the naming convention "krono"). It currently poses no security risk based on vendor scanning.

### 2. Infrastructure & Target Domain Assessment
- All 11 domain targets evaluated—[candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk), [capitalccg.ac.uk](https://www.virustotal.com/gui/domain/capitalccg.ac.uk), [capitalcct.ac.uk](https://www.virustotal.com/gui/domain/capitalcct.ac.uk), [capitalcitycg.ac.uk](https://www.virustotal.com/gui/domain/capitalcitycg.ac.uk), [capitalcitycollege.ac.uk](https://www.virustotal.com/gui/domain/capitalcitycollege.ac.uk), [chenel.ac.uk](https://www.virustotal.com/gui/domain/chenel.ac.uk), [conel.ac.uk](https://www.virustotal.com/gui/domain/conel.ac.uk), [mycandi.ac.uk](https://www.virustotal.com/gui/domain/mycandi.ac.uk), [visionnaires.ac.uk](https://www.virustotal.com/gui/domain/visionnaires.ac.uk), [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk), and [wkcic.ac.uk](https://www.virustotal.com/gui/domain/wkcic.ac.uk)—maintain clean reputations across 91 security engines. 
- **Subdomain Architecture**: Extensively mapped subdomains (e.g., [vpn.westking.ac.uk](https://www.virustotal.com/gui/domain/vpn.westking.ac.uk), [autodiscover.conel.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.conel.ac.uk), [mycollege.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/mycollege.capitalccg.ac.uk)) represent normal enterprise single-sign-on, VPN, and Exchange email endpoints. Security teams should verify that access control lists (ACLs) and MFA enforcement remain active on external-facing access portals like `vpn.westking.ac.uk`.

---

## Target (DOMAIN): [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://candi.ac.uk/](https://www.virustotal.com/gui/url/9d6aea1133b4f3727a4b99047c18160b9d3507569a385b33921b7855a4416570) *(Verdict: 0/92 malicious)*
  - [https://candi.ac.uk/](https://www.virustotal.com/gui/url/f77a67190abad4833deb3a12840cadf89bb9fd900f664ba8016582d6563ed662) *(Verdict: 0/92 malicious)*
  - [http://candi.ac.uk/courses/higher-education](https://www.virustotal.com/gui/url/186b906f084706519702a3d7970b23acab35357d2e4c7fc0a4692ce17fbe92c2) *(Verdict: 0/98 malicious)*
  - [https://candi.ac.uk/adult-learners](https://www.virustotal.com/gui/url/1addeb16e359c71b85583d23e925a00ed687fdce28306de0fd31f9e2ece8c8c2) *(Verdict: 0/97 malicious)*
  - [http://www.candi.ac.uk/](https://www.virustotal.com/gui/url/140df432d67362a3da4592a5fac62b294af2c970e4b3671a381963f96724a2b5) *(Verdict: 0/97 malicious)*
  - [http://candi.ac.uk/higher-education/](https://www.virustotal.com/gui/url/f63a9d0dc2862f4c324f750068caeb0d9307b8ec90f71b70de896c6462753623) *(Verdict: 0/90 malicious)*
- **Communicating Malicious Files**:
  - [b0ber01.exe (c02c18a825dc...)](https://www.virustotal.com/gui/file/c02c18a825dc1f216df6ddda7a0078ac87b6a6000fd3c4546732381fcfa53d17) *(Verdict: 6/46 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Date: 2026-07-21)*
  - [192.124.249.162](https://www.virustotal.com/gui/ip-address/192.124.249.162) *(Date: 2020-04-13)*
  - [54.247.79.157](https://www.virustotal.com/gui/ip-address/54.247.79.157) *(Date: 2019-12-12)*
  - [195.194.71.204](https://www.virustotal.com/gui/ip-address/195.194.71.204) *(Date: 2013-06-22)*
- **Subdomains**:
  - [atlas.candi.ac.uk](https://www.virustotal.com/gui/domain/atlas.candi.ac.uk)
  - [candi.ac.uk](https://www.virustotal.com/gui/domain/candi.ac.uk)
  - [studentweb.candi.ac.uk](https://www.virustotal.com/gui/domain/studentweb.candi.ac.uk)
  - [youthbytes.candi.ac.uk](https://www.virustotal.com/gui/domain/youthbytes.candi.ac.uk)
  - [hybrid.candi.ac.uk](https://www.virustotal.com/gui/domain/hybrid.candi.ac.uk)
  - [mysendit.candi.ac.uk](https://www.virustotal.com/gui/domain/mysendit.candi.ac.uk)
  - [mytube.candi.ac.uk](https://www.virustotal.com/gui/domain/mytube.candi.ac.uk)
  - [msoid.candi.ac.uk](https://www.virustotal.com/gui/domain/msoid.candi.ac.uk)
  - [localhost.candi.ac.uk](https://www.virustotal.com/gui/domain/localhost.candi.ac.uk)
  - [enterpriseregistration.candi.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.candi.ac.uk)
  - [lyncdiscover.candi.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.candi.ac.uk)
  - [temp.candi.ac.uk](https://www.virustotal.com/gui/domain/temp.candi.ac.uk)
  - [webct.candi.ac.uk](https://www.virustotal.com/gui/domain/webct.candi.ac.uk)
  - [sendit.candi.ac.uk](https://www.virustotal.com/gui/domain/sendit.candi.ac.uk)
  - [fastpass.candi.ac.uk](https://www.virustotal.com/gui/domain/fastpass.candi.ac.uk)
---
## Target (DOMAIN): [capitalccg.ac.uk](https://www.virustotal.com/gui/domain/capitalccg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://capitalccg.ac.uk/](https://www.virustotal.com/gui/url/16fb1d8a4d7ab7cdfcd1096f894da579d712fdcaab043922b52f2c100a5c9ca3) *(Verdict: 0/92 malicious)*
  - [https://www.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/8fe3025a326ee39326d964e3eed0adfb2b29e10af4bb12497011233b94dd36cc) *(Verdict: 0/92 malicious)*
  - [http://www.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/8c123e3f54db595433c2939929b12f8d653c90adee04a76ab0b682c770ecd9bc) *(Verdict: 0/92 malicious)*
  - [http://capitalccg.ac.uk/](https://www.virustotal.com/gui/url/eaeb38e9c94bc17fe3ccf87a0013458dbc54ba00d2e53ce4ebf77f576624f6f8) *(Verdict: 0/92 malicious)*
  - [https://recruitment.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/0b5d09cc3e2bf6063dbbc4e1a377568dfd93072eb03332402daae95c4e0fcf92) *(Verdict: 0/95 malicious)*
  - [https://mycollege.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/0855c7d992ca8d1bc610952661367b52f72f9286ac6eb4358287bbb28bcb8bf6) *(Verdict: 0/97 malicious)*
  - [https://proactis.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/f76bad5bd0affa070cd46d15f98638894ed6ce0b3342b67ee070cf722fac2ed0) *(Verdict: 0/98 malicious)*
  - [https://proportalcccg.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/7f20e3fdd04f7ac444e43a3b7388a9fe06ed0a84aa7a169846b428a93d6dbc24) *(Verdict: 0/97 malicious)*
  - [http://autodiscover.student.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/876f9b4e439853fd073f64d26a2d845fc06f4f06f17439e1f62bb759227724f1) *(Verdict: 0/97 malicious)*
  - [https://learning.capitalccg.ac.uk/](https://www.virustotal.com/gui/url/85abcb0cb42e8e39c8b2386f64a3c57fe94fba840e109da5c1fe9177a26461ae) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.67](https://www.virustotal.com/gui/ip-address/192.124.249.67) *(Date: 2023-09-23)*
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Date: 2021-09-21)*
  - [212.48.73.126](https://www.virustotal.com/gui/ip-address/212.48.73.126) *(Date: 2019-11-04)*
  - [77.72.2.66](https://www.virustotal.com/gui/ip-address/77.72.2.66) *(Date: 2019-06-05)*
- **Subdomains**:
  - [failover.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/failover.capitalccg.ac.uk)
  - [c4test.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/c4test.capitalccg.ac.uk)
  - [proverify.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/proverify.capitalccg.ac.uk)
  - [hobnobs.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/hobnobs.capitalccg.ac.uk)
  - [ebsrestwebservices-live.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/ebsrestwebservices-live.capitalccg.ac.uk)
  - [payclaimstest.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/payclaimstest.capitalccg.ac.uk)
  - [mycollege.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/mycollege.capitalccg.ac.uk)
  - [mypc.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/mypc.capitalccg.ac.uk)
  - [sma-en2.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/sma-en2.capitalccg.ac.uk)
  - [sma-en1.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/sma-en1.capitalccg.ac.uk)
  - [cpanel.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/cpanel.capitalccg.ac.uk)
  - [capitalccg.ac.uk](https://www.virustotal.com/gui/domain/capitalccg.ac.uk)
  - [webdisk.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/webdisk.capitalccg.ac.uk)
  - [recruitment.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/recruitment.capitalccg.ac.uk)
  - [eduroam.capitalccg.ac.uk](https://www.virustotal.com/gui/domain/eduroam.capitalccg.ac.uk)
---
## Target (DOMAIN): [capitalcct.ac.uk](https://www.virustotal.com/gui/domain/capitalcct.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://capitalcct.ac.uk/](https://www.virustotal.com/gui/url/52e2de4dee597f893267277855e4f0f6f51161025ac7697d775aabfbb84d383c) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Date: 2026-07-17)*
  - [192.124.249.109](https://www.virustotal.com/gui/ip-address/192.124.249.109) *(Date: 2019-12-03)*
  - [54.247.79.157](https://www.virustotal.com/gui/ip-address/54.247.79.157) *(Date: 2019-03-29)*
- **Subdomains**:
  - [capitalcct.ac.uk](https://www.virustotal.com/gui/domain/capitalcct.ac.uk)
  - [enterpriseenrollment.capitalcct.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.capitalcct.ac.uk)
  - [www.capitalcct.ac.uk](https://www.virustotal.com/gui/domain/www.capitalcct.ac.uk)
---
## Target (DOMAIN): [capitalcitycg.ac.uk](https://www.virustotal.com/gui/domain/capitalcitycg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [capitalcitycollege.ac.uk](https://www.virustotal.com/gui/domain/capitalcitycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://capitalcitycollege.ac.uk/](https://www.virustotal.com/gui/url/09dc11c921e303cb66317bc8173bad22b137a6f4d8007fa2ea9e675573fbbb39) *(Verdict: 0/91 malicious)*
  - [http://capitalcitycollege.ac.uk/](https://www.virustotal.com/gui/url/65fc69fd91be0d0b6bb005de3f4b6398d51a741bb64fbef77c876396dd59d776) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [chenel.ac.uk](https://www.virustotal.com/gui/domain/chenel.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [conel.ac.uk](https://www.virustotal.com/gui/domain/conel.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://conel.ac.uk/](https://www.virustotal.com/gui/url/796f32f4f042f64961b9731e0b1b3f09392309c813867214f52002e55c2ae5ec) *(Verdict: 0/92 malicious)*
  - [http://conel.ac.uk/](https://www.virustotal.com/gui/url/aa99e95bfce8279757ebce15232dfe721a888f1c967ebda3f1aaef33fb2edad7) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Date: 2026-07-21)*
  - [192.124.249.168](https://www.virustotal.com/gui/ip-address/192.124.249.168) *(Date: 2020-05-28)*
  - [103.77.224.11](https://www.virustotal.com/gui/ip-address/103.77.224.11) *(Date: 2019-11-14)*
  - [185.156.65.74](https://www.virustotal.com/gui/ip-address/185.156.65.74) *(Date: 2018-04-10)*
  - [94.229.163.123](https://www.virustotal.com/gui/ip-address/94.229.163.123) *(Date: 2015-06-29)*
- **Subdomains**:
  - [conel.ac.uk](https://www.virustotal.com/gui/domain/conel.ac.uk)
  - [crs.conel.ac.uk](https://www.virustotal.com/gui/domain/crs.conel.ac.uk)
  - [sysaid.conel.ac.uk](https://www.virustotal.com/gui/domain/sysaid.conel.ac.uk)
  - [promonitor.conel.ac.uk](https://www.virustotal.com/gui/domain/promonitor.conel.ac.uk)
  - [janet-gw.conel.ac.uk](https://www.virustotal.com/gui/domain/janet-gw.conel.ac.uk)
  - [sip.conel.ac.uk](https://www.virustotal.com/gui/domain/sip.conel.ac.uk)
  - [msoid.conel.ac.uk](https://www.virustotal.com/gui/domain/msoid.conel.ac.uk)
  - [autodiscover.conel.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.conel.ac.uk)
  - [ns3.conel.ac.uk](https://www.virustotal.com/gui/domain/ns3.conel.ac.uk)
  - [lyncdiscover.conel.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.conel.ac.uk)
  - [localhost.conel.ac.uk](https://www.virustotal.com/gui/domain/localhost.conel.ac.uk)
  - [enterpriseregistration.conel.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.conel.ac.uk)
  - [bksb-databridge.conel.ac.uk](https://www.virustotal.com/gui/domain/bksb-databridge.conel.ac.uk)
  - [ec-radius.conel.ac.uk](https://www.virustotal.com/gui/domain/ec-radius.conel.ac.uk)
  - [proobserve.conel.ac.uk](https://www.virustotal.com/gui/domain/proobserve.conel.ac.uk)
---
## Target (DOMAIN): [mycandi.ac.uk](https://www.virustotal.com/gui/domain/mycandi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://mycourses.mycandi.ac.uk/](https://www.virustotal.com/gui/url/fb4a010260313eafb3f5794440382db6a811fccb010d6bde1d9cf32542841c22) *(Verdict: 0/97 malicious)*
  - [http://mycandi.ac.uk/](https://www.virustotal.com/gui/url/ea6fc38870c431682e8cf9eb7d8b454b4d8648fb725f518a8e9568af6033c22e) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.68.122](https://www.virustotal.com/gui/ip-address/195.194.68.122) *(Date: 2019-12-07)*
- **Subdomains**:
  - [mahara.mycandi.ac.uk](https://www.virustotal.com/gui/domain/mahara.mycandi.ac.uk)
  - [mycourses.mycandi.ac.uk](https://www.virustotal.com/gui/domain/mycourses.mycandi.ac.uk)
  - [www.mycandi.ac.uk](https://www.virustotal.com/gui/domain/www.mycandi.ac.uk)
---
## Target (DOMAIN): [visionnaires.ac.uk](https://www.virustotal.com/gui/domain/visionnaires.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Date: 2020-12-18)*
  - [212.48.73.126](https://www.virustotal.com/gui/ip-address/212.48.73.126) *(Date: 2020-04-25)*
- **Subdomains**:
  - [visionnaires.ac.uk](https://www.virustotal.com/gui/domain/visionnaires.ac.uk)
  - [www.visionnaires.ac.uk](https://www.virustotal.com/gui/domain/www.visionnaires.ac.uk)
---
## Target (DOMAIN): [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://westking.ac.uk/](https://www.virustotal.com/gui/url/fc4a0db82fe44adb044638f21bd388dc1790026a747f3398a16d64d41aef6294) *(Verdict: 0/92 malicious)*
  - [http://westking.ac.uk/](https://www.virustotal.com/gui/url/c1c03889656ec34d2d94aed96131c0a42d860de05ece196de9fd07a72f0d4063) *(Verdict: 0/92 malicious)*
  - [http://vle.westking.ac.uk/](https://www.virustotal.com/gui/url/ce0776d201df8171788de50778bab96c941adfae25bad3f03a3ac78a0c01b5d5) *(Verdict: 0/92 malicious)*
  - [http://www.westking.ac.uk/](https://www.virustotal.com/gui/url/d5bd258301e5dc3b83b94380fd85ebbb28fdb922a13bec7794e273f6358c16cf) *(Verdict: 0/92 malicious)*
  - [https://westking.ac.uk/apprenticeship/dispensing-optician-level-6-apprenticeship/6762c21a50457/](https://www.virustotal.com/gui/url/d284a8402e2c62d95d055935a171baf30ac6b22edb05a194a8fe726c067784c0) *(Verdict: 0/95 malicious)*
  - [https://www.westking.ac.uk/](https://www.virustotal.com/gui/url/db5fa762be77f980a3733c0d34aba3c44b38a67055f3c36349c5e46ab51de051) *(Verdict: 0/94 malicious)*
  - [https://westking.ac.uk/courses/?search=foundation+degree+hospitality+management++45+full+time+&searchmobile=&cat=](https://www.virustotal.com/gui/url/b88e0a47c5e21a14a487f74a9240b4a9ebfc0d417613da7f9798140ad70b2a75) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [bw_krono_real_bd9b549c8ef2b50f82ea3063bcf9c218.apk (a16a9a5f8b36...)](https://www.virustotal.com/gui/file/a16a9a5f8b36cadd7a5cebd1d315dfeda648d55022ff50239df191b637fa7cec) *(Verdict: 0/73 malicious)*
  - [ssppsvc.exe (cad8776940b6...)](https://www.virustotal.com/gui/file/cad8776940b67f196d46c2a59fa22cb421c7d22ed5198769fc05d029bc59946b) *(Verdict: 51/75 malicious)*
- **IP / Domain Resolutions**:
  - [5.134.13.94](https://www.virustotal.com/gui/ip-address/5.134.13.94) *(Date: 2026-07-21)*
  - [192.124.249.67](https://www.virustotal.com/gui/ip-address/192.124.249.67) *(Date: 2019-10-21)*
  - [37.128.186.141](https://www.virustotal.com/gui/ip-address/37.128.186.141) *(Date: 2019-07-29)*
  - [83.137.228.209](https://www.virustotal.com/gui/ip-address/83.137.228.209) *(Date: 2018-03-20)*
- **Subdomains**:
  - [westking.ac.uk](https://www.virustotal.com/gui/domain/westking.ac.uk)
  - [espirals.westking.ac.uk](https://www.virustotal.com/gui/domain/espirals.westking.ac.uk)
  - [columbus.westking.ac.uk](https://www.virustotal.com/gui/domain/columbus.westking.ac.uk)
  - [lib.westking.ac.uk](https://www.virustotal.com/gui/domain/lib.westking.ac.uk)
  - [vpn.westking.ac.uk](https://www.virustotal.com/gui/domain/vpn.westking.ac.uk)
  - [dns.westking.ac.uk](https://www.virustotal.com/gui/domain/dns.westking.ac.uk)
  - [sip.westking.ac.uk](https://www.virustotal.com/gui/domain/sip.westking.ac.uk)
  - [localhost.westking.ac.uk](https://www.virustotal.com/gui/domain/localhost.westking.ac.uk)
  - [enterpriseenrollment.westking.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.westking.ac.uk)
  - [dashboard.westking.ac.uk](https://www.virustotal.com/gui/domain/dashboard.westking.ac.uk)
  - [webmail.westking.ac.uk](https://www.virustotal.com/gui/domain/webmail.westking.ac.uk)
  - [mail.westking.ac.uk](https://www.virustotal.com/gui/domain/mail.westking.ac.uk)
  - [autodiscover.westking.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.westking.ac.uk)
  - [email.westking.ac.uk](https://www.virustotal.com/gui/domain/email.westking.ac.uk)
  - [estream.westking.ac.uk](https://www.virustotal.com/gui/domain/estream.westking.ac.uk)
---
## Target (DOMAIN): [wkcic.ac.uk](https://www.virustotal.com/gui/domain/wkcic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [webmail.wkcic.ac.uk](https://www.virustotal.com/gui/domain/webmail.wkcic.ac.uk)
  - [autodiscover.wkcic.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.wkcic.ac.uk)
---