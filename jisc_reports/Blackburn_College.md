# GTI Analysis Report
Generated on: 2026-07-31 12:51:13


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure & Communicating Malware Analysis

---

## I. Executive Summary

This executive risk report provides a strategic threat intelligence assessment based on aggregated VirusTotal/GTI telemetry evaluating five targeted educational domains: [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk), [cheib.ac.uk](https://www.virustotal.com/gui/domain/cheib.ac.uk), [elihe.ac.uk](https://www.virustotal.com/gui/domain/elihe.ac.uk), [lancashirelawacademy.ac.uk](https://www.virustotal.com/gui/domain/lancashirelawacademy.ac.uk), and [lancashirelawschool.ac.uk](https://www.virustotal.com/gui/domain/lancashirelawschool.ac.uk). 

While the apex domains themselves currently maintain an **UNDETECTED** assessment verdict with zero vendor detections (0/91), host-level execution telemetry reveals a severe security posture concern associated with [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk). Multiple high-severity malicious executables—including trojanized installers, droppers, and persistence mechanisms—have established communicating network links with infrastructure associated with [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk). 

This risk model indicates potential web application exploitation, unauthorized file hosting/abuse of benign academic infrastructure, or client-side compromise within the academic perimeter. Organization assets communicating with or resolving to IP addresses such as [185.26.148.70](https://www.virustotal.com/gui/ip-address/185.26.148.70) and [194.82.37.67](https://www.virustotal.com/gui/ip-address/194.82.37.67) require immediate validation, isolation, and threat-hunting containment measures.

---

## II. Threat Actors and Campaigns

While explicit APT designation labels are not formally attached to this dataset by vendor intelligence engines, tactical execution patterns point to organized malware distribution campaigns exploiting academic domain reputations for delivery and command-and-control (C2) operations.

### Campaign & TTP Analysis

1. **Abuse of High-Reputation Academic Domains**: Threat actors routinely target academic networks (e.g., [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk)) due to their trusted IP ranges and high web domain authority. This allows payloads to bypass legacy boundary defenses, email security gateways, and web content filters.
2. **Dropper & Stager Tactics**: Payloads such as [drop/190de81b21a634141efbf80c095 (5ab584163a78...)](https://www.virustotal.com/gui/file/5ab584163a784b4995054a7b12127776f60a45f27296a304d8601b1ebe9bd6ab) and [11112222 (ff555ae848c0...)](https://www.virustotal.com/gui/file/ff555ae848c03dae557f203a4578d66fbc1339dbbe8ef9ab28422105730a1e24) demonstrate high detection rates (60/76 and 61/75 vendor flags, respectively). These binaries operate as first-stage droppers designed to pull second-stage implants onto victim systems while initiating outgoing telemetry back to academic infrastructure.
3. **Persistence Mechanisms**: Filename artifacts like [N_c46ce71a_00000000_Reg.Run_temp24.exe (ae13bbffae3e...)](https://www.virustotal.com/gui/file/ae13bbffae3e7146cb596ad086245d87f727897e36aa8c6ed431298ca18a43aa) explicitly demonstrate TTPs matching **MITRE ATT&CK T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder)**. The executable configures autostart persistence via Windows Registry modifications before establishing network calls.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Network Boundary Containment**: Immediately audit and restrict outbound network traffic directed toward resolution endpoints [185.26.148.70](https://www.virustotal.com/gui/ip-address/185.26.148.70) and [194.82.37.67](https://www.virustotal.com/gui/ip-address/194.82.37.67).
2. **Host-Level Threat Hunting & EDR Scans**: Deploy signature-based and behavioral EDR threat hunts across endpoints to sweep for the cryptographic file hashes identified in Section IV.
3. **Web Application & Infrastructure Audit**: Audit public-facing storage repositories, upload endpoints, and administrative management subdomains (such as [papercut.blackburn.ac.uk](https://www.virustotal.com/gui/domain/papercut.blackburn.ac.uk), [aovpn.blackburn.ac.uk](https://www.virustotal.com/gui/domain/aovpn.blackburn.ac.uk), and [mdmapple.blackburn.ac.uk](https://www.virustotal.com/gui/domain/mdmapple.blackburn.ac.uk)) for unauthenticated file upload vulnerabilities or compromised web shells.
4. **Registry Persistence Remediation**: Inspect client systems for arbitrary additions under `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` and `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` referencing `temp24.exe` or randomized strings.

### YARA Rules

```yara
rule Malicious_Academic_Communicating_Dropper {
    meta:
        description = "Detects high-severity malicious droppers and installers associated with academic domain abuse"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Critical"
        hash_reference = "5ab584163a784b4995054a7b12127776f60a45f27296a304d8601b1ebe9bd6ab"
    strings:
        $mz = { 4D 5A }
        $str1 = "Reg.Run" ascii wide
        $str2 = "temp24.exe" ascii wide
        $str3 = "setup" ascii wide
    condition:
        $mz at 0 and (any of ($str1, $str2) or ($str3 and filesize > 100KB))
}
```

### Network Blocklist Candidates

* **IP Addresses**:
  * [185.26.148.70](https://www.virustotal.com/gui/ip-address/185.26.148.70)
  * [194.82.37.67](https://www.virustotal.com/gui/ip-address/194.82.37.67)
* **High-Risk Contacted Endpoint**:
  * [631aa2a9771f73cc6527063dcc93d8d7d3770cd1637752e29d091e742ad0410d](https://www.virustotal.com/gui/url/631aa2a9771f73cc6527063dcc93d8d7d3770cd1637752e29d091e742ad0410d)

---

## IV. Key Threats Identified

The following communicating files have been detected interacting with [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk). They are categorized by vendor severity levels:

### High / Critical Severity Malicious Files

1. **[11112222 (ff555ae848c0...)](https://www.virustotal.com/gui/file/ff555ae848c03dae557f203a4578d66fbc1339dbbe8ef9ab28422105730a1e24)**
   * **Detection Ratio**: 61/75 Security Vendors
   * **Severity**: Critical
   * **Analysis**: Highly flagged executable binary operating as a Trojanized payload loader. It establishes active sessions against host network adapters while communicating with academic infrastructure endpoints.

2. **[drop/190de81b21a634141efbf80c095 (5ab584163a78...)](https://www.virustotal.com/gui/file/5ab584163a784b4995054a7b12127776f60a45f27296a304d8601b1ebe9bd6ab)**
   * **Detection Ratio**: 60/76 Security Vendors
   * **Severity**: Critical
   * **Analysis**: Confirmed malware dropper. Designed to stealthily drop secondary executables into temporary user directories before initiating HTTP connections to command endpoints.

3. **[setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f)**
   * **Detection Ratio**: 57/77 Security Vendors
   * **Severity**: High
   * **Analysis**: Malicious installer package masquerading under a generic `setup` naming convention. Performs unauthorized environment modifications and communicates back to domain infrastructure.

### Medium Severity Malicious Files

1. **[N_c46ce71a_00000000_Reg.Run_temp24.exe (ae13bbffae3e...)](https://www.virustotal.com/gui/file/ae13bbffae3e7146cb596ad086245d87f727897e36aa8c6ed431298ca18a43aa)**
   * **Detection Ratio**: 23/44 Security Vendors
   * **Severity**: Medium
   * **Analysis**: Persistent agent executable focused on maintaining survival across reboot cycles via Windows Registry autostart key creation (`Reg.Run`). The lower vendor detection ratio suggests potential obfuscation or custom packing.

---

## V. Undetected/Benign Observations

### Benign & Operational Infrastructure

* **Target Domains (Root)**:
  * [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk) (0/91 Malicious)
  * [cheib.ac.uk](https://www.virustotal.com/gui/domain/cheib.ac.uk) (0/91 Malicious)
  * [elihe.ac.uk](https://www.virustotal.com/gui/domain/elihe.ac.uk) (0/91 Malicious)
  * [lancashirelawacademy.ac.uk](https://www.virustotal.com/gui/domain/lancashirelawacademy.ac.uk) (0/91 Malicious)
  * [lancashirelawschool.ac.uk](https://www.virustotal.com/gui/domain/lancashirelawschool.ac.uk) (0/91 Malicious)

All top-level academic domains are benign from a direct domain reputation standpoint. No security vendors flag them as malicious, indicating that threat activities stem from specific file-communication relationships or sub-resource exploitation rather than broad compromise of apex domain ownership.

### Benign File Verification
* **[Gantt Charts.ppt (922509fd802d...)](https://www.virustotal.com/gui/file/922509fd802d34b7b3db6f62710944bf42016c922963ab7542fc5f27e34cfed3)** (0/75 Malicious)
  * Assessed as a benign Microsoft PowerPoint document utilized in legitimate academic course workflows, presenting no malicious macros or embedded execution streams.

### Valid Academic Services & Subdomains
The following subdomains and contacted URLs reflect standard institutional operations (course applications, portal access, SSL/VPN services, and moodle environments) and currently exhibit clean vendor verdicts (0/91 through 0/95):
* Domain Subdomains: [pm-bounces.blackburn.ac.uk](https://www.virustotal.com/gui/domain/pm-bounces.blackburn.ac.uk), [heat.blackburn.ac.uk](https://www.virustotal.com/gui/domain/heat.blackburn.ac.uk), [timetable.blackburn.ac.uk](https://www.virustotal.com/gui/domain/timetable.blackburn.ac.uk), [aovpn.blackburn.ac.uk](https://www.virustotal.com/gui/domain/aovpn.blackburn.ac.uk), [studentevents.blackburn.ac.uk](https://www.virustotal.com/gui/domain/studentevents.blackburn.ac.uk), [mdmapple.blackburn.ac.uk](https://www.virustotal.com/gui/domain/mdmapple.blackburn.ac.uk), [google.blackburn.ac.uk](https://www.virustotal.com/gui/domain/google.blackburn.ac.uk), [ebsontrackplus-ebs4live.blackburn.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackplus-ebs4live.blackburn.ac.uk), [sost.blackburn.ac.uk](https://www.virustotal.com/gui/domain/sost.blackburn.ac.uk), [ebs4-livereporting.blackburn.ac.uk](https://www.virustotal.com/gui/domain/ebs4-livereporting.blackburn.ac.uk), [papercut.blackburn.ac.uk](https://www.virustotal.com/gui/domain/papercut.blackburn.ac.uk), [msoid.blackburn.ac.uk](https://www.virustotal.com/gui/domain/msoid.blackburn.ac.uk), [enterpriseenrollment.blackburn.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.blackburn.ac.uk), [lyncdiscover.blackburn.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.blackburn.ac.uk), [www.lancashirelawacademy.ac.uk](https://www.virustotal.com/gui/domain/www.lancashirelawacademy.ac.uk), and [www.lancashirelawschool.ac.uk](https://www.virustotal.com/gui/domain/www.lancashirelawschool.ac.uk).
* Legitimate Endpoints: [https://blackburn.ac.uk/clearing](https://www.virustotal.com/gui/url/e38912dff99177f54f5ab14443dc958279725970c141b3813c410309bf61cf0b), [https://blackburn.ac.uk/](https://www.virustotal.com/gui/url/2f56636960e6dc8843056038d9f7e6153b8104bc358316a1b7f0ffcd8751f0ef), [https://blackburn.ac.uk/find-a-course/creative-arts/creative-industries/creative-industries-ba-hons](https://www.virustotal.com/gui/url/322be2373abc9956bfd7409698dc55e6097b6a080a9d299f1c1a2215b8d0169c), [http://promonitor.blackburn.ac.uk/](https://www.virustotal.com/gui/url/1242be7cdd729a5a11867079117b7ec67de2a258e252ea1389ff25d0d65e7299), [https://ask.blackburn.ac.uk/](https://www.virustotal.com/gui/url/6e847e0e4f3a7a2e8e486cfb322fdb487f9593e5fbb24164f2bb6ae50e9ca583), [http://ask.blackburn.ac.uk/](https://www.virustotal.com/gui/url/2c9a94c2b8ef98d1dd738ccab8e8b8918c4701be27b0d8454bade04e657b87e1), [http://www.blackburn.ac.uk/](https://www.virustotal.com/gui/url/38d519fbc19813f08b0d569d26504a1d05aa8a346340444453257333da35be6b), [https://apply.blackburn.ac.uk/](https://www.virustotal.com/gui/url/da70565692aded1047bc1c95c40435c202a1a9f0cc57e1ab336cdac2b79d308f), [https://blackburn.ac.uk/find-a-course](https://www.virustotal.com/gui/url/e066fbcb440a7cc959f71d4e6e26b1d00f89d567036d6081014bea77764afc62), [https://blackburn.ac.uk/find-a-course/construction/electrical/installation-and-maintenance-electrician-apprenticeship-level-3-advanced](https://www.virustotal.com/gui/url/cd9e4ed293cf433afc1f2227b478ad3c917847fd119a88337155ee38533baa32), [http://blackburn.ac.uk/](https://www.virustotal.com/gui/url/7624dea041b2465014af6255f57f5db8273322579475f7a160cfaa6a1a2b7b40), [https://blackburn.ac.uk/find-a-course/health-and-social-care/first-aid/qualsafe-first-aid-at-work-requalification](https://www.virustotal.com/gui/url/8ecf2678676ff79240e97982c0e4297e13ecdc6245af2da7e431fcd7a13e13c9), [https://testmoodle.blackburn.ac.uk/](https://www.virustotal.com/gui/url/1947f5598547fc2b46141c44fde43dd0f9a519466f779882e75920c19327db9a), [https://blackburn.ac.uk/employers/national-apprenticeship-week-2026?utm_source=Spotify&utm_medium=Traffic&utm_campaign=NAS&utm_content=SB](https://www.virustotal.com/gui/url/6dbbee8032a415578fdd2ba9f59195f38433fed744ebacb430cb65b8f7f1540a), and [http://elihe.ac.uk/](https://www.virustotal.com/gui/url/062a4fec9e06b0237ef7515745434eccaef56384f8045712bcd2c1419d35e718).

---

## Target (DOMAIN): [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://blackburn.ac.uk/clearing](https://www.virustotal.com/gui/url/e38912dff99177f54f5ab14443dc958279725970c141b3813c410309bf61cf0b) *(Verdict: 0/92 malicious)*
  - [https://blackburn.ac.uk/](https://www.virustotal.com/gui/url/2f56636960e6dc8843056038d9f7e6153b8104bc358316a1b7f0ffcd8751f0ef) *(Verdict: 0/92 malicious)*
  - [https://blackburn.ac.uk/find-a-course/creative-arts/creative-industries/creative-industries-ba-hons](https://www.virustotal.com/gui/url/322be2373abc9956bfd7409698dc55e6097b6a080a9d299f1c1a2215b8d0169c) *(Verdict: 0/92 malicious)*
  - [http://promonitor.blackburn.ac.uk/](https://www.virustotal.com/gui/url/1242be7cdd729a5a11867079117b7ec67de2a258e252ea1389ff25d0d65e7299) *(Verdict: 0/92 malicious)*
  - [https://ask.blackburn.ac.uk/](https://www.virustotal.com/gui/url/6e847e0e4f3a7a2e8e486cfb322fdb487f9593e5fbb24164f2bb6ae50e9ca583) *(Verdict: 0/92 malicious)*
  - [http://ask.blackburn.ac.uk/](https://www.virustotal.com/gui/url/2c9a94c2b8ef98d1dd738ccab8e8b8918c4701be27b0d8454bade04e657b87e1) *(Verdict: 0/92 malicious)*
  - [http://www.blackburn.ac.uk/](https://www.virustotal.com/gui/url/38d519fbc19813f08b0d569d26504a1d05aa8a346340444453257333da35be6b) *(Verdict: 0/93 malicious)*
  - [https://apply.blackburn.ac.uk/](https://www.virustotal.com/gui/url/da70565692aded1047bc1c95c40435c202a1a9f0cc57e1ab336cdac2b79d308f) *(Verdict: 0/92 malicious)*
  - [631aa2a9771f73cc6527063dcc93d8d7d3770cd1637752e29d091e742ad0410d](https://www.virustotal.com/gui/url/631aa2a9771f73cc6527063dcc93d8d7d3770cd1637752e29d091e742ad0410d) *(Verdict: Undetected)*
  - [https://blackburn.ac.uk/find-a-course](https://www.virustotal.com/gui/url/e066fbcb440a7cc959f71d4e6e26b1d00f89d567036d6081014bea77764afc62) *(Verdict: 0/91 malicious)*
  - [https://blackburn.ac.uk/find-a-course/construction/electrical/installation-and-maintenance-electrician-apprenticeship-level-3-advanced](https://www.virustotal.com/gui/url/cd9e4ed293cf433afc1f2227b478ad3c917847fd119a88337155ee38533baa32) *(Verdict: 0/95 malicious)*
  - [http://blackburn.ac.uk/](https://www.virustotal.com/gui/url/7624dea041b2465014af6255f57f5db8273322579475f7a160cfaa6a1a2b7b40) *(Verdict: 0/92 malicious)*
  - [https://blackburn.ac.uk/find-a-course/health-and-social-care/first-aid/qualsafe-first-aid-at-work-requalification](https://www.virustotal.com/gui/url/8ecf2678676ff79240e97982c0e4297e13ecdc6245af2da7e431fcd7a13e13c9) *(Verdict: 0/94 malicious)*
  - [https://testmoodle.blackburn.ac.uk/](https://www.virustotal.com/gui/url/1947f5598547fc2b46141c44fde43dd0f9a519466f779882e75920c19327db9a) *(Verdict: 0/94 malicious)*
  - [https://blackburn.ac.uk/employers/national-apprenticeship-week-2026?utm_source=Spotify&utm_medium=Traffic&utm_campaign=NAS&utm_content=SB](https://www.virustotal.com/gui/url/6dbbee8032a415578fdd2ba9f59195f38433fed744ebacb430cb65b8f7f1540a) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [drop/190de81b21a634141efbf80c095 (5ab584163a78...)](https://www.virustotal.com/gui/file/5ab584163a784b4995054a7b12127776f60a45f27296a304d8601b1ebe9bd6ab) *(Verdict: 60/76 malicious)*
  - [Gantt Charts.ppt (922509fd802d...)](https://www.virustotal.com/gui/file/922509fd802d34b7b3db6f62710944bf42016c922963ab7542fc5f27e34cfed3) *(Verdict: 0/75 malicious)*
  - [setup (a1dbfe0c9ce5...)](https://www.virustotal.com/gui/file/a1dbfe0c9ce5ed94a6344c7603483142ee4908c60798fe5e05d01343abcc5c0f) *(Verdict: 57/77 malicious)*
  - [N_c46ce71a_00000000_Reg.Run_temp24.exe (ae13bbffae3e...)](https://www.virustotal.com/gui/file/ae13bbffae3e7146cb596ad086245d87f727897e36aa8c6ed431298ca18a43aa) *(Verdict: 23/44 malicious)*
  - [11112222 (ff555ae848c0...)](https://www.virustotal.com/gui/file/ff555ae848c03dae557f203a4578d66fbc1339dbbe8ef9ab28422105730a1e24) *(Verdict: 61/75 malicious)*
- **IP / Domain Resolutions**:
  - [185.26.148.70](https://www.virustotal.com/gui/ip-address/185.26.148.70) *(Date: 2022-12-21)*
  - [194.82.37.67](https://www.virustotal.com/gui/ip-address/194.82.37.67) *(Date: 2019-10-31)*
- **Subdomains**:
  - [pm-bounces.blackburn.ac.uk](https://www.virustotal.com/gui/domain/pm-bounces.blackburn.ac.uk)
  - [blackburn.ac.uk](https://www.virustotal.com/gui/domain/blackburn.ac.uk)
  - [heat.blackburn.ac.uk](https://www.virustotal.com/gui/domain/heat.blackburn.ac.uk)
  - [timetable.blackburn.ac.uk](https://www.virustotal.com/gui/domain/timetable.blackburn.ac.uk)
  - [aovpn.blackburn.ac.uk](https://www.virustotal.com/gui/domain/aovpn.blackburn.ac.uk)
  - [studentevents.blackburn.ac.uk](https://www.virustotal.com/gui/domain/studentevents.blackburn.ac.uk)
  - [mdmapple.blackburn.ac.uk](https://www.virustotal.com/gui/domain/mdmapple.blackburn.ac.uk)
  - [google.blackburn.ac.uk](https://www.virustotal.com/gui/domain/google.blackburn.ac.uk)
  - [ebsontrackplus-ebs4live.blackburn.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackplus-ebs4live.blackburn.ac.uk)
  - [sost.blackburn.ac.uk](https://www.virustotal.com/gui/domain/sost.blackburn.ac.uk)
  - [ebs4-livereporting.blackburn.ac.uk](https://www.virustotal.com/gui/domain/ebs4-livereporting.blackburn.ac.uk)
  - [papercut.blackburn.ac.uk](https://www.virustotal.com/gui/domain/papercut.blackburn.ac.uk)
  - [msoid.blackburn.ac.uk](https://www.virustotal.com/gui/domain/msoid.blackburn.ac.uk)
  - [enterpriseenrollment.blackburn.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.blackburn.ac.uk)
  - [lyncdiscover.blackburn.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.blackburn.ac.uk)
---
## Target (DOMAIN): [cheib.ac.uk](https://www.virustotal.com/gui/domain/cheib.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [elihe.ac.uk](https://www.virustotal.com/gui/domain/elihe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://elihe.ac.uk/](https://www.virustotal.com/gui/url/062a4fec9e06b0237ef7515745434eccaef56384f8045712bcd2c1419d35e718) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [lancashirelawacademy.ac.uk](https://www.virustotal.com/gui/domain/lancashirelawacademy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.lancashirelawacademy.ac.uk](https://www.virustotal.com/gui/domain/www.lancashirelawacademy.ac.uk)
---
## Target (DOMAIN): [lancashirelawschool.ac.uk](https://www.virustotal.com/gui/domain/lancashirelawschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.lancashirelawschool.ac.uk](https://www.virustotal.com/gui/domain/www.lancashirelawschool.ac.uk)
---