# GTI Analysis Report
Generated on: 2026-07-31 13:11:01


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This report provides a threat intelligence evaluation of targeted academic domains within the UK `.ac.uk` top-level domain space. The primary targets reviewed include [cayt.ac.uk](https://www.virustotal.com/gui/domain/cayt.ac.uk), [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk), [esg.ac.uk](https://www.virustotal.com/gui/domain/esg.ac.uk), [fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk), [ifs.ac.uk](https://www.virustotal.com/gui/domain/ifs.ac.uk), and [pepa.ac.uk](https://www.virustotal.com/gui/domain/pepa.ac.uk).

Across all target assets, vendor consensus indicates a verdict of **UNDETECTED** with **NONE** severity. No security vendors across VirusTotal/GTI datasets flagged any of the primary infrastructure or linked assets as directly malicious. 

However, intelligence analysis uncovered 20 file entities sharing identical favicon hashes with [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk). While currently unflagged, clustered asset identity via shared favicons represents a key vector for potential brand impersonation, spoofing campaigns, or external asset exposure that warrants ongoing operational monitoring.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No direct links to known Advanced Persistent Threat (APT) groups or cybercrime threat actors were identified within the telemetry provided for these target domains. 

### Campaign Analysis
While no explicit threat campaign was detected, the presence of 20 correlated lookalike files sharing a favicon signature with [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk) indicates potential infrastructure reuse or web template mirroring. Threat actors frequently leverage identical favicons when setting up credential harvesting portals or typosquatted lookalike sites targeting research and academic organizations. Continuous tracking of these clustered assets is recommended to prevent phishing or social engineering campaigns targeting organizational users.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Favicon & Brand Monitoring**: Implement continuous internet-wide scanning for web assets publishing identical web icons/favicons to identify lookalike or typosquatted sites early.
2. **DNS & Infrastructure Auditing**: Monitor IP resolution changes across legacy external endpoints (e.g., historical IP associations linked to [fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk)).
3. **Email & Web Gateway Controls**: Ensure inbound email filters enforce strict SPF, DKIM, and DMARC policies across all managed academic subdomains.

### Draft YARA Detection Rules
The following YARA rule is designed to hunt for potential web artifacts, mirrored site templates, or dropped files sharing asset markers or path strings related to the academic research entities analyzed:

```yara
rule Academic_Lookalike_Favicon_Hunting {
    meta:
        description = "Detects web artifacts and documents associated with academic research infrastructure clustering"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $url_cemmap = "cemmap.ac.uk" ascii wide lower
        $path_pdf = "wp-content/uploads/2025/04/CWP1025-Estimating-demand-with-recentered-instruments.pdf" ascii wide
        $subdomain_orion = "orion.cemmap.ac.uk" ascii wide
    condition:
        uint16(0) != 0x5A4D and any of ($url_cemmap, $path_pdf, $subdomain_orion)
}
```

### Network Blocklist / Watchlist Candidates
Although these network nodes are currently unflagged by security vendors, they represent historically or currently resolved IP infrastructure and associated URLs that should be monitored within network logs (SIEM/EDR):

#### IP Address Candidates
- [185.219.237.34](https://www.virustotal.com/gui/ip-address/185.219.237.34) (Resolved by [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk))
- [63.97.118.67](https://www.virustotal.com/gui/ip-address/63.97.118.67) (Resolved by [fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk))
- [209.172.193.49](https://www.virustotal.com/gui/ip-address/209.172.193.49) (Resolved by [fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk))
- [208.215.179.132](https://www.virustotal.com/gui/ip-address/208.215.179.132) (Resolved by [fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk))

#### Domain Watchlist
- [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk)
- [orion.cemmap.ac.uk](https://www.virustotal.com/gui/domain/orion.cemmap.ac.uk)
- [www.cemmap.ac.uk](https://www.virustotal.com/gui/domain/www.cemmap.ac.uk)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
*No High or Critical severity malicious files or infrastructure were identified in the analyzed dataset.*

### Medium / Low Severity Threats
*No Medium or Low severity threats were confirmed.*

### Informational / Correlated Lookalike File Entities
The following 20 file hashes were identified as sharing identical favicon assets with [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk). While currently undetected, they represent correlated visual assets that require monitoring for brand spoofing or unauthorized site duplication:

- [21a361e9b6fd3dd8dbb4dbd89b1c586727536558b777e3c4262f2995e23e33b5](https://www.virustotal.com/gui/file/21a361e9b6fd3dd8dbb4dbd89b1c586727536558b777e3c4262f2995e23e33b5)
- [d9873d6a78b30418463d3f400b152bc90d511b9eb9e06e3f5e79ac9bfb64f1c5](https://www.virustotal.com/gui/file/d9873d6a78b30418463d3f400b152bc90d511b9eb9e06e3f5e79ac9bfb64f1c5)
- [6a75f8c0edefd44079bf0dcd9528e684cb62d441b1568daf14646776acd9da81](https://www.virustotal.com/gui/file/6a75f8c0edefd44079bf0dcd9528e684cb62d441b1568daf14646776acd9da81)
- [71d759ef45f35b2eb3b2362f29cf0e882c6c7fb698c5628682758da4deca75b9](https://www.virustotal.com/gui/file/71d759ef45f35b2eb3b2362f29cf0e882c6c7fb698c5628682758da4deca75b9)
- [a7ebeb498141318c0a9d11d12d9774be22f83460448ddb107b7bb4b128dbeb87](https://www.virustotal.com/gui/file/a7ebeb498141318c0a9d11d12d9774be22f83460448ddb107b7bb4b128dbeb87)
- [59f759d4380968fa90c47f7bdb0b038310417bdea51b7271a62c36909e807b79](https://www.virustotal.com/gui/file/59f759d4380968fa90c47f7bdb0b038310417bdea51b7271a62c36909e807b79)
- [e6a76a62d8b99b577fa79985ba743c3230d718c1148f616c3362b4f6e821f70d](https://www.virustotal.com/gui/file/e6a76a62d8b99b577fa79985ba743c3230d718c1148f616c3362b4f6e821f70d)
- [24532162c63d2ff9a7b5299118ed8dafd0bbb7486903e434a96b7e451e07640e](https://www.virustotal.com/gui/file/24532162c63d2ff9a7b5299118ed8dafd0bbb7486903e434a96b7e451e07640e)
- [9be1bd701ea30de9ae3f8b22209bd00f0d7d52ec227a7b3b8561c99dfffdb4d9](https://www.virustotal.com/gui/file/9be1bd701ea30de9ae3f8b22209bd00f0d7d52ec227a7b3b8561c99dfffdb4d9)
- [2cb7f1ff7b25b07488ad729480ce6585bc9fefcb092e675a002cb92d47f4fcbb](https://www.virustotal.com/gui/file/2cb7f1ff7b25b07488ad729480ce6585bc9fefcb092e675a002cb92d47f4fcbb)
- [4aae46952a2d58ca147ac1b4e40f0c4f3f8de485292fd447a637d0f750da1864](https://www.virustotal.com/gui/file/4aae46952a2d58ca147ac1b4e40f0c4f3f8de485292fd447a637d0f750da1864)
- [7b1785fe7fea1df3c1b886288d56d1b26771d293564e5aa7f623e1fc9713979d](https://www.virustotal.com/gui/file/7b1785fe7fea1df3c1b886288d56d1b26771d293564e5aa7f623e1fc9713979d)
- [69d62dd757999ebf8877aaea7e01d0abce7c31af65de295938cc85c8ede4dd72](https://www.virustotal.com/gui/file/69d62dd757999ebf8877aaea7e01d0abce7c31af65de295938cc85c8ede4dd72)
- [968b24767b2f683752401bda8877ab6a564e4b4225da42d36dd2913711da3060](https://www.virustotal.com/gui/file/968b24767b2f683752401bda8877ab6a564e4b4225da42d36dd2913711da3060)
- [8c72c9fb2fa78f0ea233cbd1e618c50126b128ba2c77efab8adbc1acbedc325f](https://www.virustotal.com/gui/file/8c72c9fb2fa78f0ea233cbd1e618c50126b128ba2c77efab8adbc1acbedc325f)
- [20c19642e4f09ddb15113fe118a394c7e9e66c2e4c6c2d9947607e1bd37b5e93](https://www.virustotal.com/gui/file/20c19642e4f09ddb15113fe118a394c7e9e66c2e4c6c2d9947607e1bd37b5e93)
- [028169c6319fa419e7747e9061e92f66fd1015394c9d468f6fc5a1e77f9b80d1](https://www.virustotal.com/gui/file/028169c6319fa419e7747e9061e92f66fd1015394c9d468f6fc5a1e77f9b80d1)
- [535b03ed627c5e6e232d236c901e5a1d87a137ae5c1d9e7980cb677fa5aa8a97](https://www.virustotal.com/gui/file/535b03ed627c5e6e232d236c901e5a1d87a137ae5c1d9e7980cb677fa5aa8a97)
- [d952ccdd8ca8c1e7fe99c9a736dc3f52b47a9b6bf61281e07bbf1faa864a4d6d](https://www.virustotal.com/gui/file/d952ccdd8ca8c1e7fe99c9a736dc3f52b47a9b6bf61281e07bbf1faa864a4d6d)
- [696abc93a68dff34f8c47128f6c324db2b3641a020556c3ac38ac66191338f5b](https://www.virustotal.com/gui/file/696abc93a68dff34f8c47128f6c324db2b3641a020556c3ac38ac66191338f5b)

---

## V. Undetected/Benign Observations

All six targets examined returned clean vendor scan results with zero vendor detections:

1. **[cayt.ac.uk](https://www.virustotal.com/gui/domain/cayt.ac.uk)**
   - **Detection Rate**: 0/91
   - **Assessment**: Undetected / Legitimate Academic Endpoint.

2. **[cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk)**
   - **Detection Rate**: 0/91
   - **Associated Subdomains**: [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk), [orion.cemmap.ac.uk](https://www.virustotal.com/gui/domain/orion.cemmap.ac.uk), [www.cemmap.ac.uk](https://www.virustotal.com/gui/domain/www.cemmap.ac.uk)
   - **Associated URLs**: 
     - [https://cemmap.ac.uk/](https://www.virustotal.com/gui/url/b7f3bf588bfc5ffcb925755d795815114dfee8fdedf1b346e191227f0f21d861) (0/93)
     - [http://cemmap.ac.uk/](https://www.virustotal.com/gui/url/135580bbd56aa678836b624af40e66189d7636b6c96b894377bfeec0842a3acb) (0/93)
     - [https://cemmap.ac.uk/wp-content/uploads/2025/04/CWP1025-Estimating-demand-with-recentered-instruments.pdf](https://www.virustotal.com/gui/url/424b722fbb4a080394343110e127f1a9b93cec351b26d0e2c779acd415c9c816) (0/97) — Standard benign academic PDF upload resource.

3. **[esg.ac.uk](https://www.virustotal.com/gui/domain/esg.ac.uk)**
   - **Detection Rate**: 0/91
   - **Associated Subdomains**: [www.esg.ac.uk](https://www.virustotal.com/gui/domain/www.esg.ac.uk)
   - **Associated URLs**: [http://esg.ac.uk/](https://www.virustotal.com/gui/url/6bc042a621d7e0c79cc46b1d46ccd2c8dccb4476ab91cc8fed28c06fa5878446) (0/71)

4. **[fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk)**
   - **Detection Rate**: 0/91
   - **Associated Subdomains**: [www.fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/www.fiscalstudies.ac.uk)
   - **Historical IP Resolutions**: Contains historical web infrastructure resolutions including [63.97.118.67](https://www.virustotal.com/gui/ip-address/63.97.118.67), [209.172.193.49](https://www.virustotal.com/gui/ip-address/209.172.193.49), and [208.215.179.132](https://www.virustotal.com/gui/ip-address/208.215.179.132).

5. **[ifs.ac.uk](https://www.virustotal.com/gui/domain/ifs.ac.uk)**
   - **Detection Rate**: 0/91
   - **Associated Subdomains**: [www.ifs.ac.uk](https://www.virustotal.com/gui/domain/www.ifs.ac.uk)

6. **[pepa.ac.uk](https://www.virustotal.com/gui/domain/pepa.ac.uk)**
   - **Detection Rate**: 0/91
   - **Associated Subdomains**: [www.pepa.ac.uk](https://www.virustotal.com/gui/domain/www.pepa.ac.uk)

---

## Target (DOMAIN): [cayt.ac.uk](https://www.virustotal.com/gui/domain/cayt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [21a361e9b6fd3dd8dbb4dbd89b1c586727536558b777e3c4262f2995e23e33b5](https://www.virustotal.com/gui/file/21a361e9b6fd3dd8dbb4dbd89b1c586727536558b777e3c4262f2995e23e33b5) (Type: FILE)
  - [d9873d6a78b30418463d3f400b152bc90d511b9eb9e06e3f5e79ac9bfb64f1c5](https://www.virustotal.com/gui/file/d9873d6a78b30418463d3f400b152bc90d511b9eb9e06e3f5e79ac9bfb64f1c5) (Type: FILE)
  - [6a75f8c0edefd44079bf0dcd9528e684cb62d441b1568daf14646776acd9da81](https://www.virustotal.com/gui/file/6a75f8c0edefd44079bf0dcd9528e684cb62d441b1568daf14646776acd9da81) (Type: FILE)
  - [71d759ef45f35b2eb3b2362f29cf0e882c6c7fb698c5628682758da4deca75b9](https://www.virustotal.com/gui/file/71d759ef45f35b2eb3b2362f29cf0e882c6c7fb698c5628682758da4deca75b9) (Type: FILE)
  - [a7ebeb498141318c0a9d11d12d9774be22f83460448ddb107b7bb4b128dbeb87](https://www.virustotal.com/gui/file/a7ebeb498141318c0a9d11d12d9774be22f83460448ddb107b7bb4b128dbeb87) (Type: FILE)
  - [59f759d4380968fa90c47f7bdb0b038310417bdea51b7271a62c36909e807b79](https://www.virustotal.com/gui/file/59f759d4380968fa90c47f7bdb0b038310417bdea51b7271a62c36909e807b79) (Type: FILE)
  - [e6a76a62d8b99b577fa79985ba743c3230d718c1148f616c3362b4f6e821f70d](https://www.virustotal.com/gui/file/e6a76a62d8b99b577fa79985ba743c3230d718c1148f616c3362b4f6e821f70d) (Type: FILE)
  - [24532162c63d2ff9a7b5299118ed8dafd0bbb7486903e434a96b7e451e07640e](https://www.virustotal.com/gui/file/24532162c63d2ff9a7b5299118ed8dafd0bbb7486903e434a96b7e451e07640e) (Type: FILE)
  - [9be1bd701ea30de9ae3f8b22209bd00f0d7d52ec227a7b3b8561c99dfffdb4d9](https://www.virustotal.com/gui/file/9be1bd701ea30de9ae3f8b22209bd00f0d7d52ec227a7b3b8561c99dfffdb4d9) (Type: FILE)
  - [2cb7f1ff7b25b07488ad729480ce6585bc9fefcb092e675a002cb92d47f4fcbb](https://www.virustotal.com/gui/file/2cb7f1ff7b25b07488ad729480ce6585bc9fefcb092e675a002cb92d47f4fcbb) (Type: FILE)
  - [4aae46952a2d58ca147ac1b4e40f0c4f3f8de485292fd447a637d0f750da1864](https://www.virustotal.com/gui/file/4aae46952a2d58ca147ac1b4e40f0c4f3f8de485292fd447a637d0f750da1864) (Type: FILE)
  - [7b1785fe7fea1df3c1b886288d56d1b26771d293564e5aa7f623e1fc9713979d](https://www.virustotal.com/gui/file/7b1785fe7fea1df3c1b886288d56d1b26771d293564e5aa7f623e1fc9713979d) (Type: FILE)
  - [69d62dd757999ebf8877aaea7e01d0abce7c31af65de295938cc85c8ede4dd72](https://www.virustotal.com/gui/file/69d62dd757999ebf8877aaea7e01d0abce7c31af65de295938cc85c8ede4dd72) (Type: FILE)
  - [968b24767b2f683752401bda8877ab6a564e4b4225da42d36dd2913711da3060](https://www.virustotal.com/gui/file/968b24767b2f683752401bda8877ab6a564e4b4225da42d36dd2913711da3060) (Type: FILE)
  - [8c72c9fb2fa78f0ea233cbd1e618c50126b128ba2c77efab8adbc1acbedc325f](https://www.virustotal.com/gui/file/8c72c9fb2fa78f0ea233cbd1e618c50126b128ba2c77efab8adbc1acbedc325f) (Type: FILE)
  - [20c19642e4f09ddb15113fe118a394c7e9e66c2e4c6c2d9947607e1bd37b5e93](https://www.virustotal.com/gui/file/20c19642e4f09ddb15113fe118a394c7e9e66c2e4c6c2d9947607e1bd37b5e93) (Type: FILE)
  - [028169c6319fa419e7747e9061e92f66fd1015394c9d468f6fc5a1e77f9b80d1](https://www.virustotal.com/gui/file/028169c6319fa419e7747e9061e92f66fd1015394c9d468f6fc5a1e77f9b80d1) (Type: FILE)
  - [535b03ed627c5e6e232d236c901e5a1d87a137ae5c1d9e7980cb677fa5aa8a97](https://www.virustotal.com/gui/file/535b03ed627c5e6e232d236c901e5a1d87a137ae5c1d9e7980cb677fa5aa8a97) (Type: FILE)
  - [d952ccdd8ca8c1e7fe99c9a736dc3f52b47a9b6bf61281e07bbf1faa864a4d6d](https://www.virustotal.com/gui/file/d952ccdd8ca8c1e7fe99c9a736dc3f52b47a9b6bf61281e07bbf1faa864a4d6d) (Type: FILE)
  - [696abc93a68dff34f8c47128f6c324db2b3641a020556c3ac38ac66191338f5b](https://www.virustotal.com/gui/file/696abc93a68dff34f8c47128f6c324db2b3641a020556c3ac38ac66191338f5b) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cemmap.ac.uk/](https://www.virustotal.com/gui/url/b7f3bf588bfc5ffcb925755d795815114dfee8fdedf1b346e191227f0f21d861) *(Verdict: 0/93 malicious)*
  - [http://cemmap.ac.uk/](https://www.virustotal.com/gui/url/135580bbd56aa678836b624af40e66189d7636b6c96b894377bfeec0842a3acb) *(Verdict: 0/93 malicious)*
  - [https://cemmap.ac.uk/wp-content/uploads/2025/04/CWP1025-Estimating-demand-with-recentered-instruments.pdf](https://www.virustotal.com/gui/url/424b722fbb4a080394343110e127f1a9b93cec351b26d0e2c779acd415c9c816) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.219.237.34](https://www.virustotal.com/gui/ip-address/185.219.237.34) *(Date: 2025-04-22)*
- **Subdomains**:
  - [cemmap.ac.uk](https://www.virustotal.com/gui/domain/cemmap.ac.uk)
  - [orion.cemmap.ac.uk](https://www.virustotal.com/gui/domain/orion.cemmap.ac.uk)
  - [www.cemmap.ac.uk](https://www.virustotal.com/gui/domain/www.cemmap.ac.uk)
---
## Target (DOMAIN): [esg.ac.uk](https://www.virustotal.com/gui/domain/esg.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://esg.ac.uk/](https://www.virustotal.com/gui/url/6bc042a621d7e0c79cc46b1d46ccd2c8dccb4476ab91cc8fed28c06fa5878446) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.esg.ac.uk](https://www.virustotal.com/gui/domain/www.esg.ac.uk)
---
## Target (DOMAIN): [fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/fiscalstudies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [63.97.118.67](https://www.virustotal.com/gui/ip-address/63.97.118.67) *(Date: 2019-11-06)*
  - [209.172.193.49](https://www.virustotal.com/gui/ip-address/209.172.193.49) *(Date: 2019-06-29)*
  - [208.215.179.132](https://www.virustotal.com/gui/ip-address/208.215.179.132) *(Date: 2018-08-04)*
- **Subdomains**:
  - [www.fiscalstudies.ac.uk](https://www.virustotal.com/gui/domain/www.fiscalstudies.ac.uk)
---
## Target (DOMAIN): [ifs.ac.uk](https://www.virustotal.com/gui/domain/ifs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.ifs.ac.uk](https://www.virustotal.com/gui/domain/www.ifs.ac.uk)
---
## Target (DOMAIN): [pepa.ac.uk](https://www.virustotal.com/gui/domain/pepa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.pepa.ac.uk](https://www.virustotal.com/gui/domain/www.pepa.ac.uk)
---