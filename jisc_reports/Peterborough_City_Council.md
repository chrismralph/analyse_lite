# GTI Analysis Report
Generated on: 2026-07-31 13:27:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: UK Academic Infrastructure Threat Evaluation

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Data Source:** Google Threat Intelligence (GTI) / VirusTotal Aggregated Telemetry  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on key academic infrastructure assets in the United Kingdom (`.ac.uk` second-level domain space). The target domains evaluated in this analysis include:
* [cambridgeshireskills.ac.uk](https://www.virustotal.com/gui/domain/cambridgeshireskills.ac.uk)
* [citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/citycollegepeterborough.ac.uk)
* [pals.ac.uk](https://www.virustotal.com/gui/domain/pals.ac.uk)
* [pcae.ac.uk](https://www.virustotal.com/gui/domain/pcae.ac.uk)

Across all evaluated target domains, associated URLs, subdomains, and historical IP resolutions, **0 out of 91 security vendors** flagged any active malicious indicators. The overall assessment verdict across all target infrastructure is **UNDETECTED** with a **NONE** threat severity rating.

Despite the absence of active vendor detections or associated malicious file samples, an attack surface analysis reveals several exposed administrative and staging subdomains (e.g., Virtual Learning Environments [VLE], EBS OnTrack student web portals, email autodiscover services, and internal development hosts). These exposed entry points represent potential high-value targets for Initial Access Brokers (IABs) and credential-harvesting campaigns targeting the higher education sector.

---

## II. Threat Actors and Campaigns

Based on the provided threat intelligence dataset, **no active Threat Actors or specific malicious Campaigns** have been associated with these target domains or their communicating infrastructure.

### Sector-Specific Threat Landscape Context
While the current telemetry indicates a clean operational status, public sector and higher education infrastructure (`.ac.uk`) frequently fall targeted by threat actors due to the presence of sensitive student/staff Personal Identifiable Information (PII) and valuable intellectual property. Common threat vectors against educational web platforms include:
* **Initial Access via Exposed Web Apps:** Exploitation of unpatched web portals (e.g., student management platforms like EBS OnTrack or Virtual Learning Environments).
* **Credential Harvesting / Phishing:** Misuse of administrative email endpoints like `autodiscover` and `webmail` subdomains.
* **Web Shell Persistence:** Uploading malicious webshells to public file directories (such as public upload paths).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management (ASM) & Subdomain Cleanup:** Decommission or restrict external access to non-production endpoints such as staging and internal host endpoints ([stage.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/stage.citycollegepeterborough.ac.uk), [localhost.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/localhost.citycollegepeterborough.ac.uk), and [localhost.pcae.ac.uk](https://www.virustotal.com/gui/domain/localhost.pcae.ac.uk)).
2. **Access Control & Multi-Factor Authentication (MFA):** Enforce strict Multi-Factor Authentication across all administrative and remote services, specifically targeting webmail and autodiscover infrastructure ([webmail.pcae.ac.uk](https://www.virustotal.com/gui/domain/webmail.pcae.ac.uk), [autodiscover.pcae.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pcae.ac.uk), and [autodiscover.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.citycollegepeterborough.ac.uk)).
3. **Upload Directory Hardening:** Audit user file upload endpoints such as [https://citycollegepeterborough.ac.uk/uploads/files](https://www.virustotal.com/gui/url/020d718c7d254010712917ada1f8b9278766becfd572ddd1833363b57c20e413) to ensure script execution permissions (e.g., `.php`, `.aspx`) are disabled.

### Proactive YARA Detection Rule
Because no malicious binaries were present in the target telemetry, the following proactive YARA rule is engineered to monitor web directories on academic servers for web shell uploads or unauthorized code execution attempts:

```yara
rule Suspicious_Academic_Portal_Webshell {
    meta:
        description = "Detects generic web shells and unauthorized command execution scripts on web servers"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $s1 = "passthru(" nocase
        $s2 = "shell_exec(" nocase
        $s3 = "system(" nocase
        $s4 = "eval(base64_decode(" nocase
        $s5 = "cmd.exe" nocase
        $s6 = "/bin/sh" nocase
    condition:
        uint32(0) != 0x464C457F and 2 of ($s*)
}
```

### Network Monitoring & Infrastructure Candidates
The following domain and IP infrastructure should be continuously monitored within SIEM/EDR environments for unauthorized communications, DNS tunneling, or anomalous traffic spikes:

#### Monitored Domains & Subdomains
* [cambridgeshireskills.ac.uk](https://www.virustotal.com/gui/domain/cambridgeshireskills.ac.uk)
* [citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/citycollegepeterborough.ac.uk)
* [pals.ac.uk](https://www.virustotal.com/gui/domain/pals.ac.uk)
* [pcae.ac.uk](https://www.virustotal.com/gui/domain/pcae.ac.uk)
* [ebs4agentwebservices.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservices.citycollegepeterborough.ac.uk)
* [ebsontrackprospect.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect.citycollegepeterborough.ac.uk)
* [vle.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/vle.citycollegepeterborough.ac.uk)
* [stage.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/stage.citycollegepeterborough.ac.uk)
* [webmail.pcae.ac.uk](https://www.virustotal.com/gui/domain/webmail.pcae.ac.uk)
* [autodiscover.pcae.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pcae.ac.uk)

#### Historical IP Resolutions
* [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129)
* [35.177.239.116](https://www.virustotal.com/gui/ip-address/35.177.239.116)
* [5.101.107.7](https://www.virustotal.com/gui/ip-address/5.101.107.7)
* [194.66.199.91](https://www.virustotal.com/gui/ip-address/194.66.199.91)

---

## IV. Key Threats Identified

The operational risk level across all assessed entities is currently **NONE**.

* **Critical Severity Threats:** None identified.
* **High Severity Threats:** None identified.
* **Medium / Low Severity Threats:** None identified.

No malicious file payloads, executable binaries, malware hashes, or compromised direct links were observed in this dataset.

---

## V. Undetected/Benign Observations

All analyzed domains, subdomains, URLs, and historical IP resolutions returned a **0-detection baseline** across security vendors. Below is the granular breakdown of benign assets analyzed:

### 1. Cambridgeshire Skills Infrastructure
* **Domain:** [cambridgeshireskills.ac.uk](https://www.virustotal.com/gui/domain/cambridgeshireskills.ac.uk) (0/91 vendors malicious)
* **Associated Endpoint:** [http://cambridgeshireskills.ac.uk/](https://www.virustotal.com/gui/url/5a9d230309d572b9d99093e0722ab492b3097f8afd46247cfe4086b1fbd75428) (0/96 vendors malicious)

### 2. City College Peterborough Infrastructure
* **Domain:** [citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/citycollegepeterborough.ac.uk) (0/91 vendors malicious)
* **Associated Web Endpoints:**
  * Root & Main Pages: [https://citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/55b58e7b538a3d2329fce050f6f18bcf912a6bafb873962a6b4cb4138c9bd1e4) (0/92), [http://www.citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/d2c60dd875264043f918a079c6ff9219afdb2bcaf384157f23e29b3a41d497eb) (0/92), [https://www.citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/4b1853cc376ececef7943179d8f4795ac82685f1c28d2533f9283e3f4e16058c) (0/95), [http://citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/15da998d9fd7e6da60678b6df6b29d96e708b473a0c01968bfd0c611b2aad032) (0/98).
  * Academic Services & Content Pages: [https://citycollegepeterborough.ac.uk/leisure-courses](https://www.virustotal.com/gui/url/70dd5e0f3e9f30699b67d799b274735b03ff41b07e98bdb38e8ad2e9a4abe4f1) (0/94), [https://citycollegepeterborough.ac.uk/courses/astronomy-beyond-earth-spaceflight-2](https://www.virustotal.com/gui/url/8b77d124c9efc886ed4f29eb35302de195e60524f5d09d6ce25efefa75a42cc7) (0/97), [https://citycollegepeterborough.ac.uk/topic/arts-crafts](https://www.virustotal.com/gui/url/f709a6bcb1e470a5b8f2f5e3c1e540e9865d1c8f2491c35f9eb09a916f803400) (0/96), [https://citycollegepeterborough.ac.uk/about/contact](https://www.virustotal.com/gui/url/5c06818bc4d559099562fc45ba155184c4cd2882ada350744f1a791ec6c953a8) (0/90), [https://citycollegepeterborough.ac.uk/courses](https://www.virustotal.com/gui/url/bd530f9356c75eeea84b7310eedd7fbd3d97ab9d1ed32557fb9fcbc0338b901b) (0/88), [https://citycollegepeterborough.ac.uk/covid-19-update](https://www.virustotal.com/gui/url/3df164ea1084664492cd1392de27918b5ce16b24b5c5b3a00a787b15bf1767bc) (0/88), [https://citycollegepeterborough.ac.uk/post-16](https://www.virustotal.com/gui/url/2c0c2259698103e340deb7831773eb3443f56a43823950c5df391a9efe7f7bc1) (0/88), [https://citycollegepeterborough.ac.uk/courses?type=1985](https://www.virustotal.com/gui/url/4968a22ff867f8b329349076f1b18f7c279b533e48f219b3d2edb50e75bddbe8) (0/93).
  * System Portals & Files: [https://ebsontrackprospect.citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/195a5c4bee148480fb08204e1b675465de11af7781efd3908caac465a1fa54bb) (0/96), [https://citycollegepeterborough.ac.uk/uploads/files](https://www.virustotal.com/gui/url/020d718c7d254010712917ada1f8b9278766becfd572ddd1833363b57c20e413) (0/90).
* **IP Resolutions:**
  * [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129) (Observed: 2022-01-07)
  * [35.177.239.116](https://www.virustotal.com/gui/ip-address/35.177.239.116) (Observed: 2019-11-19)
  * [5.101.107.7](https://www.virustotal.com/gui/ip-address/5.101.107.7) (Observed: 2019-08-22)
* **Subdomains Identified:**
  * Primary/Web: [citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/citycollegepeterborough.ac.uk), [www.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/www.citycollegepeterborough.ac.uk)
  * Management & Learning: [ebs4agentwebservices.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservices.citycollegepeterborough.ac.uk), [ebsontrackprospect.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect.citycollegepeterborough.ac.uk), [vle.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/vle.citycollegepeterborough.ac.uk)
  * Infrastructure & Staging: [localhost.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/localhost.citycollegepeterborough.ac.uk), [stage.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/stage.citycollegepeterborough.ac.uk)
  * Email Infrastructure: [autodiscover.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.citycollegepeterborough.ac.uk), [mail1.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/mail1.citycollegepeterborough.ac.uk), [mail.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/mail.citycollegepeterborough.ac.uk)

### 3. PALS Domain
* **Domain:** [pals.ac.uk](https://www.virustotal.com/gui/domain/pals.ac.uk) (0/91 vendors malicious)

### 4. PCAE Infrastructure
* **Domain:** [pcae.ac.uk](https://www.virustotal.com/gui/domain/pcae.ac.uk) (0/91 vendors malicious)
* **Associated Endpoints:** [http://pcae.ac.uk/](https://www.virustotal.com/gui/url/4601781289c301261af22bfb0e1593ee0f45caa322d4b1482771e3684487004c) (0/92), [https://pcae.ac.uk/](https://www.virustotal.com/gui/url/ad0e4210b1c8cbe91338d6b3ea174ba4b193811c09ca3b7ee9fd4207d49580a4) (0/92).
* **IP Resolutions:** [194.66.199.91](https://www.virustotal.com/gui/ip-address/194.66.199.91) (Observed: 2019-09-12).
* **Subdomains Identified:** [pcae.ac.uk](https://www.virustotal.com/gui/domain/pcae.ac.uk), [www.pcae.ac.uk](https://www.virustotal.com/gui/domain/www.pcae.ac.uk), [localhost.pcae.ac.uk](https://www.virustotal.com/gui/domain/localhost.pcae.ac.uk), [webmail.pcae.ac.uk](https://www.virustotal.com/gui/domain/webmail.pcae.ac.uk), [mail.pcae.ac.uk](https://www.virustotal.com/gui/domain/mail.pcae.ac.uk), [mail1.pcae.ac.uk](https://www.virustotal.com/gui/domain/mail1.pcae.ac.uk), [autodiscover.pcae.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pcae.ac.uk).

---

## Target (DOMAIN): [cambridgeshireskills.ac.uk](https://www.virustotal.com/gui/domain/cambridgeshireskills.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cambridgeshireskills.ac.uk/](https://www.virustotal.com/gui/url/5a9d230309d572b9d99093e0722ab492b3097f8afd46247cfe4086b1fbd75428) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/citycollegepeterborough.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/55b58e7b538a3d2329fce050f6f18bcf912a6bafb873962a6b4cb4138c9bd1e4) *(Verdict: 0/92 malicious)*
  - [http://www.citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/d2c60dd875264043f918a079c6ff9219afdb2bcaf384157f23e29b3a41d497eb) *(Verdict: 0/92 malicious)*
  - [https://www.citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/4b1853cc376ececef7943179d8f4795ac82685f1c28d2533f9283e3f4e16058c) *(Verdict: 0/95 malicious)*
  - [https://citycollegepeterborough.ac.uk/leisure-courses](https://www.virustotal.com/gui/url/70dd5e0f3e9f30699b67d799b274735b03ff41b07e98bdb38e8ad2e9a4abe4f1) *(Verdict: 0/94 malicious)*
  - [http://citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/15da998d9fd7e6da60678b6df6b29d96e708b473a0c01968bfd0c611b2aad032) *(Verdict: 0/98 malicious)*
  - [https://citycollegepeterborough.ac.uk/courses/astronomy-beyond-earth-spaceflight-2](https://www.virustotal.com/gui/url/8b77d124c9efc886ed4f29eb35302de195e60524f5d09d6ce25efefa75a42cc7) *(Verdict: 0/97 malicious)*
  - [https://ebsontrackprospect.citycollegepeterborough.ac.uk/](https://www.virustotal.com/gui/url/195a5c4bee148480fb08204e1b675465de11af7781efd3908caac465a1fa54bb) *(Verdict: 0/96 malicious)*
  - [https://citycollegepeterborough.ac.uk/topic/arts-crafts](https://www.virustotal.com/gui/url/f709a6bcb1e470a5b8f2f5e3c1e540e9865d1c8f2491c35f9eb09a916f803400) *(Verdict: 0/96 malicious)*
  - [https://citycollegepeterborough.ac.uk/about/contact](https://www.virustotal.com/gui/url/5c06818bc4d559099562fc45ba155184c4cd2882ada350744f1a791ec6c953a8) *(Verdict: 0/90 malicious)*
  - [https://citycollegepeterborough.ac.uk/uploads/files](https://www.virustotal.com/gui/url/020d718c7d254010712917ada1f8b9278766becfd572ddd1833363b57c20e413) *(Verdict: 0/90 malicious)*
  - [https://citycollegepeterborough.ac.uk/courses](https://www.virustotal.com/gui/url/bd530f9356c75eeea84b7310eedd7fbd3d97ab9d1ed32557fb9fcbc0338b901b) *(Verdict: 0/88 malicious)*
  - [https://citycollegepeterborough.ac.uk/covid-19-update](https://www.virustotal.com/gui/url/3df164ea1084664492cd1392de27918b5ce16b24b5c5b3a00a787b15bf1767bc) *(Verdict: 0/88 malicious)*
  - [https://citycollegepeterborough.ac.uk/post-16](https://www.virustotal.com/gui/url/2c0c2259698103e340deb7831773eb3443f56a43823950c5df391a9efe7f7bc1) *(Verdict: 0/88 malicious)*
  - [https://citycollegepeterborough.ac.uk/courses?type=1985](https://www.virustotal.com/gui/url/4968a22ff867f8b329349076f1b18f7c279b533e48f219b3d2edb50e75bddbe8) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129) *(Date: 2022-01-07)*
  - [35.177.239.116](https://www.virustotal.com/gui/ip-address/35.177.239.116) *(Date: 2019-11-19)*
  - [5.101.107.7](https://www.virustotal.com/gui/ip-address/5.101.107.7) *(Date: 2019-08-22)*
- **Subdomains**:
  - [citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/citycollegepeterborough.ac.uk)
  - [ebs4agentwebservices.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/ebs4agentwebservices.citycollegepeterborough.ac.uk)
  - [ebsontrackprospect.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect.citycollegepeterborough.ac.uk)
  - [localhost.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/localhost.citycollegepeterborough.ac.uk)
  - [autodiscover.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.citycollegepeterborough.ac.uk)
  - [mail1.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/mail1.citycollegepeterborough.ac.uk)
  - [mail.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/mail.citycollegepeterborough.ac.uk)
  - [stage.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/stage.citycollegepeterborough.ac.uk)
  - [vle.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/vle.citycollegepeterborough.ac.uk)
  - [www.citycollegepeterborough.ac.uk](https://www.virustotal.com/gui/domain/www.citycollegepeterborough.ac.uk)
---
## Target (DOMAIN): [pals.ac.uk](https://www.virustotal.com/gui/domain/pals.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [pcae.ac.uk](https://www.virustotal.com/gui/domain/pcae.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://pcae.ac.uk/](https://www.virustotal.com/gui/url/4601781289c301261af22bfb0e1593ee0f45caa322d4b1482771e3684487004c) *(Verdict: 0/92 malicious)*
  - [https://pcae.ac.uk/](https://www.virustotal.com/gui/url/ad0e4210b1c8cbe91338d6b3ea174ba4b193811c09ca3b7ee9fd4207d49580a4) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [194.66.199.91](https://www.virustotal.com/gui/ip-address/194.66.199.91) *(Date: 2019-09-12)*
- **Subdomains**:
  - [pcae.ac.uk](https://www.virustotal.com/gui/domain/pcae.ac.uk)
  - [localhost.pcae.ac.uk](https://www.virustotal.com/gui/domain/localhost.pcae.ac.uk)
  - [webmail.pcae.ac.uk](https://www.virustotal.com/gui/domain/webmail.pcae.ac.uk)
  - [www.pcae.ac.uk](https://www.virustotal.com/gui/domain/www.pcae.ac.uk)
  - [mail.pcae.ac.uk](https://www.virustotal.com/gui/domain/mail.pcae.ac.uk)
  - [mail1.pcae.ac.uk](https://www.virustotal.com/gui/domain/mail1.pcae.ac.uk)
  - [autodiscover.pcae.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.pcae.ac.uk)
---