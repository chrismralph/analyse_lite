# GTI Analysis Report
Generated on: 2026-07-31 13:38:37


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Institutional Infrastructure

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the domain ecosystem tied to Trinity Laban Conservatoire of Music and Dance, encompassing primary and legacy domains: **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**, **[laban.ac.uk](https://www.virustotal.com/gui/domain/laban.ac.uk)**, **[tcm.ac.uk](https://www.virustotal.com/gui/domain/tcm.ac.uk)**, **[tl.ac.uk](https://www.virustotal.com/gui/domain/tl.ac.uk)**, and **[tlcmd.ac.uk](https://www.virustotal.com/gui/domain/tlcmd.ac.uk)**. 

### Key Findings & Trends
- **Overall Posture**: All evaluated target domains yielded a **0/91 benign verdict (UNDETECTED)** with a **NONE** threat severity level across major global security vendors.
- **Attack Surface Exposure**: Analysis of communicating infrastructure reveals multiple public-facing entry points, including remote access systems (e.g., **[remote.tcm.ac.uk](https://www.virustotal.com/gui/domain/remote.tcm.ac.uk)**, **[gateway.tcm.ac.uk](https://www.virustotal.com/gui/domain/gateway.tcm.ac.uk)**, **[https://rds.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/d1dddc90055e3f81418fa690e7640c073f11e3397eb835ccb381aaed8b52b87e)**), webmail portals (**[owa.tl.ac.uk](https://www.virustotal.com/gui/domain/owa.tl.ac.uk)**, **[owa.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/owa.trinitylaban.ac.uk)**), and administrative enrollment endpoints.
- **Communicating File Integrity**: Communicating PDF files—such as **[DL AL2 Activity Day 26 April 2025 Attendance.pdf (03cd16850b5c...)](https://www.virustotal.com/gui/file/03cd16850b5c07e627d22525bc35f3b97731f564ab5b7736d865242327c7b02a)**—showed **0 malicious vendor detections**. These artifacts represent benign administrative documents distributed via official channels.
- **Resolution Trends**: Domain resolutions indicate historic and current mappings across reputable cloud providers and hosting services (Cloudflare, AWS, Google Cloud), with no active telemetry pointing to Command and Control (C2) or malicious infrastructure hijack.

---

## II. Threat Actors and Campaigns

Based on the aggregated telemetry across all domains, subdomains, associated URLs, and communicating binary/document files:

* **Attribution**: No specific threat actors (APTs or Cybercrime Groups) are explicitly linked to the analyzed indicators. 
* **Campaign Identification**: No active threat campaigns targeting or leveraging this infrastructure were identified within the provided VirusTotal / GTI intelligence datasets. 
* **Threat Landscape Context**: Although no active threat campaigns are flagged, higher education institutions remain prime targets for opportunistic adversaries utilizing credential harvesting on Outlook Web Access (OWA) and Remote Desktop Services (RDS) infrastructure. Continued monitoring of administrative and remote login endpoints is recommended to prevent initial access exploitation.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Remote Access & Endpoint Protection**: Enforce Multi-Factor Authentication (MFA) and strict access controls on exposed endpoints such as **[remote.tcm.ac.uk](https://www.virustotal.com/gui/domain/remote.tcm.ac.uk)**, **[gateway.tcm.ac.uk](https://www.virustotal.com/gui/domain/gateway.tcm.ac.uk)**, and **[https://rds.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/d1dddc90055e3f81418fa690e7640c073f11e3397eb835ccb381aaed8b52b87e)**.
2. **Mail Server Hardening**: Audit autodiscover configurations across legacy domains (**[autodiscover.laban.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.laban.ac.uk)**, **[autodiscover.tcm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tcm.ac.uk)**, **[autodiscover.tl.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tl.ac.uk)**, **[autodiscover.tlcmd.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tlcmd.ac.uk)**) to prevent potential Autodiscover breach attacks or credential leaks.
3. **Proactive Document Inspection**: Implement automated sandbox scanning for external PDF files uploaded or communicated via **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)** to prevent document-based initial access vector attacks.

### Detection Engineering: Draft YARA Rule

The following YARA rule is drafted to hunt for potential malicious PDF files masquerading as institutional attendance activity documents or containing embedded malicious JavaScript objects targeting educational organization users.

```yara
rule Suspicious_Academic_Document_Hunt {
    meta:
        description = "Detects suspicious PDF files matching academic attendance document patterns with potential embedded scripts"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intel - Trinity Laban Analysis"

    strings:
        $pdf_header = "%PDF-"
        $str_attend = "Attendance" ascii wide nocase
        $str_activity = "Activity Day" ascii wide nocase
        $js_launch = "/JavaScript" ascii wide
        $js_action = "/JS" ascii wide
        $open_action = "/OpenAction" ascii wide

    condition:
        $pdf_header at 0 and
        (($str_attend and $str_activity) or (any of ($js_launch, $js_action, $open_action))) and
        filesize < 10MB
}
```

### Network Monitoring & Blocklist Candidates

*Note: The following IP addresses are historical domain resolutions associated with the target domain ecosystem. While current security vendor verdicts show no active maliciousness, these IPs should be reviewed in network logs for anomalous traffic patterns.*

* **[162.13.205.192](https://www.virustotal.com/gui/ip-address/162.13.205.192)** (Historical resolution for **[tl.ac.uk](https://www.virustotal.com/gui/domain/tl.ac.uk)** and **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**)
* **[18.245.162.51](https://www.virustotal.com/gui/ip-address/18.245.162.51)** (Resolution for **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**)
* **[34.105.199.75](https://www.virustotal.com/gui/ip-address/34.105.199.75)** (Resolution for **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**)
* **[35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176)** (Resolution for **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**)
* **[104.25.16.101](https://www.virustotal.com/gui/ip-address/104.25.16.101)** (Resolution for **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**)
* **[85.159.92.156](https://www.virustotal.com/gui/ip-address/85.159.92.156)** (Resolution for **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**)

---

## IV. Key Threats Identified

The infrastructure was analyzed across all threat severity tiers based on engine detection outputs, dynamic behavior, and historical telemetry:

```
+-------------------------------------------------------------------------+
|                         SEVERITY BREAKDOWN                              |
+-------------------------------------------------------------------------+
| CRITICAL  : 0 Indicators                                                |
| HIGH      : 0 Indicators                                                |
| MEDIUM    : Exposure of Remote Access Services                              |
| LOW/NONE  : All Communicating Files, URLs, & Primary Target Domains     |
+-------------------------------------------------------------------------+
```

### 1. Critical & High Severity Threats
* **None Identified**: No files, URLs, or domains met the threshold for High or Critical severity.

### 2. Medium Severity Threats (Attack Surface Vulnerabilities)
* **Exposed Remote Access Endpoints**:
  - Subdomains including **[remote.tcm.ac.uk](https://www.virustotal.com/gui/domain/remote.tcm.ac.uk)**, **[gateway.tcm.ac.uk](https://www.virustotal.com/gui/domain/gateway.tcm.ac.uk)**, and the URL **[https://rds.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/d1dddc90055e3f81418fa690e7640c073f11e3397eb835ccb381aaed8b52b87e)** represent network boundary exposure points. While uncompromised, unmonitored Remote Desktop and Gateway services are frequent targets for brute-force attacks and vulnerability exploitation.

### 3. Communicating File Analysis (Low Severity / Clean)
Analysis of files associated with **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)** confirmed zero vendor detections across all samples:

* **[DL AL2 Activity Day 26 April 2025 Attendance.pdf (03cd16850b5c...)](https://www.virustotal.com/gui/file/03cd16850b5c07e627d22525bc35f3b97731f564ab5b7736d865242327c7b02a)**
  - **Verdict**: 0/78 Security Vendors (Undetected)
  - **Type**: Portable Document Format (PDF)
  - **Context**: Administrative attendance document.

* **[DL AL1 Activity Day 11 November 2023 Attendance UK.pdf (5406728a1c2d...)](https://www.virustotal.com/gui/file/5406728a1c2d315e7fd9d13cd5bc20cbbf1d7ec05140f7283de6950a76be0002)**
  - **Verdict**: 0/76 Security Vendors (Undetected)
  - **Type**: Portable Document Format (PDF)
  - **Context**: Standard institutional record.

* **[DL AL1 Activity Day 8 June 2024 Attendance UK.pdf (58ca56e678c4...)](https://www.virustotal.com/gui/file/58ca56e678c469164aaffa3302cf1ba4bd01b6cf9f8adfbf02a6c95bec054288)**
  - **Verdict**: 0/76 Security Vendors (Undetected)
  - **Type**: Portable Document Format (PDF)
  - **Context**: Standard institutional record.

---

## V. Undetected/Benign Observations

A thorough investigation of benign assets demonstrates a clean security baseline across all sub-entities:

### Target Domain Breakdown
1. **[trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)**
   - **Verdict**: 0/91 Vendors (Clean)
   - **Associated Infrastructure**: Hosts main academic web presence along with legitimate service subdomains including **[studentportal.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/studentportal.trinitylaban.ac.uk)**, **[tickets.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/tickets.trinitylaban.ac.uk)**, **[reportandsupport.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.trinitylaban.ac.uk)**, **[events.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/events.trinitylaban.ac.uk)**, **[unitehostedservices.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/unitehostedservices.trinitylaban.ac.uk)**, and **[sip.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/sip.trinitylaban.ac.uk)**.
   - **Contacted Web Endpoints**: 
     - **[http://trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/9c18da9810456b9e35b5bac3bc4a5843c644595428bc381b923765d817433e46)** (0/92)
     - **[https://trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/720a1003cfcf5ef3c5e6b9bef033735ff98f48d00f072e04711c45aeadb45d1f)** (0/92)
     - **[https://jobs.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/ebc1db2cb2228d6086866951f614905623df8d414e3d622644415339c5fe5dff)** (0/92)
     - **[https://celcat.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/cc00910893e4b5dc9e6c99322df8914942c84d4d5c918a2481f265c55451f64a)** (0/95 - Time-tabling system)
     - **[https://trinitylaban.ac.uk/about-us/governance](https://www.virustotal.com/gui/url/960f976d1bf2bd311eff0bcd4058a3408b3fc87684a5d9b349d979d6d53b8b36)** (0/96)

2. **[tcm.ac.uk](https://www.virustotal.com/gui/domain/tcm.ac.uk)** (Trinity College of Music legacy domain)
   - **Verdict**: 0/91 Vendors (Clean)
   - **Subdomains**: Includes operational and administrative routes such as **[mail.tcm.ac.uk](https://www.virustotal.com/gui/domain/mail.tcm.ac.uk)**, **[ns0.tcm.ac.uk](https://www.virustotal.com/gui/domain/ns0.tcm.ac.uk)**, **[ns1.tcm.ac.uk](https://www.virustotal.com/gui/domain/ns1.tcm.ac.uk)**, **[sirsi3.tcm.ac.uk](https://www.virustotal.com/gui/domain/sirsi3.tcm.ac.uk)**, and **[www.tcm.ac.uk](https://www.virustotal.com/gui/domain/www.tcm.ac.uk)**.
   - **Associated URLs**: **[http://tcm.ac.uk/?entity=63541](https://www.virustotal.com/gui/url/1d14343f4ebeece0af3c11a3de6be4faf363a5c52e66a33e7e4773485998fe33)** (0/92), **[http://tcm.ac.uk/](https://www.virustotal.com/gui/url/8ab93cb0f825260ad207731711919765fceae85c738cd55fc9e76bd1552594cb)** (0/93), **[https://tcm.ac.uk/](https://www.virustotal.com/gui/url/bf3b23facfb96bcc8ae58884f7384aad08fb93c668f9587a3553763fa72e0011)** (0/90).

3. **[laban.ac.uk](https://www.virustotal.com/gui/domain/laban.ac.uk)**, **[tl.ac.uk](https://www.virustotal.com/gui/domain/tl.ac.uk)**, & **[tlcmd.ac.uk](https://www.virustotal.com/gui/domain/tlcmd.ac.uk)**
   - **Verdict**: All 0/91 Vendors (Clean)
   - **Subdomains**: Comprises supporting infrastructure services including **[admin.tl.ac.uk](https://www.virustotal.com/gui/domain/admin.tl.ac.uk)**, **[enterpriseenrollment.tl.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.tl.ac.uk)**, **[mail.laban.ac.uk](https://www.virustotal.com/gui/domain/mail.laban.ac.uk)**, and **[www.tlcmd.ac.uk](https://www.virustotal.com/gui/domain/www.tlcmd.ac.uk)**.

### Assessment Conclusion
The evaluated network perimeter displays **no active indicators of compromise (IoCs)** or malicious activity. The identified indicators represent benign institutional functions. Defensive focus should remain on maintaining routine patch management, securing authentication endpoints, and monitoring perimeter subdomains.

---

## Target (DOMAIN): [laban.ac.uk](https://www.virustotal.com/gui/domain/laban.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [autodiscover.laban.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.laban.ac.uk)
  - [mail.laban.ac.uk](https://www.virustotal.com/gui/domain/mail.laban.ac.uk)
---
## Target (DOMAIN): [tcm.ac.uk](https://www.virustotal.com/gui/domain/tcm.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://tcm.ac.uk/?entity=63541](https://www.virustotal.com/gui/url/1d14343f4ebeece0af3c11a3de6be4faf363a5c52e66a33e7e4773485998fe33) *(Verdict: 0/92 malicious)*
  - [http://tcm.ac.uk/](https://www.virustotal.com/gui/url/8ab93cb0f825260ad207731711919765fceae85c738cd55fc9e76bd1552594cb) *(Verdict: 0/93 malicious)*
  - [https://tcm.ac.uk/](https://www.virustotal.com/gui/url/bf3b23facfb96bcc8ae58884f7384aad08fb93c668f9587a3553763fa72e0011) *(Verdict: 0/90 malicious)*
- **Subdomains**:
  - [remote.tcm.ac.uk](https://www.virustotal.com/gui/domain/remote.tcm.ac.uk)
  - [gateway.tcm.ac.uk](https://www.virustotal.com/gui/domain/gateway.tcm.ac.uk)
  - [autodiscover.tcm.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tcm.ac.uk)
  - [mail.tcm.ac.uk](https://www.virustotal.com/gui/domain/mail.tcm.ac.uk)
  - [ns0.tcm.ac.uk](https://www.virustotal.com/gui/domain/ns0.tcm.ac.uk)
  - [ns1.tcm.ac.uk](https://www.virustotal.com/gui/domain/ns1.tcm.ac.uk)
  - [sirsi3.tcm.ac.uk](https://www.virustotal.com/gui/domain/sirsi3.tcm.ac.uk)
  - [www.tcm.ac.uk](https://www.virustotal.com/gui/domain/www.tcm.ac.uk)
---
## Target (DOMAIN): [tl.ac.uk](https://www.virustotal.com/gui/domain/tl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [162.13.205.192](https://www.virustotal.com/gui/ip-address/162.13.205.192) *(Date: 2019-10-28)*
- **Subdomains**:
  - [autodiscover.tl.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tl.ac.uk)
  - [admin.tl.ac.uk](https://www.virustotal.com/gui/domain/admin.tl.ac.uk)
  - [enterpriseenrollment.tl.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.tl.ac.uk)
  - [owa.tl.ac.uk](https://www.virustotal.com/gui/domain/owa.tl.ac.uk)
  - [www.tl.ac.uk](https://www.virustotal.com/gui/domain/www.tl.ac.uk)
---
## Target (DOMAIN): [tlcmd.ac.uk](https://www.virustotal.com/gui/domain/tlcmd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [autodiscover.tlcmd.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.tlcmd.ac.uk)
  - [www.tlcmd.ac.uk](https://www.virustotal.com/gui/domain/www.tlcmd.ac.uk)
---
## Target (DOMAIN): [trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/trinitylaban.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/9c18da9810456b9e35b5bac3bc4a5843c644595428bc381b923765d817433e46) *(Verdict: 0/92 malicious)*
  - [https://trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/720a1003cfcf5ef3c5e6b9bef033735ff98f48d00f072e04711c45aeadb45d1f) *(Verdict: 0/92 malicious)*
  - [http://images.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/e33dcad9a613afffd475b8611ca4ce1253a2d98597473935c18a1f7d49df34df) *(Verdict: 0/92 malicious)*
  - [https://cn.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/d9a054bf4c68dbdd14531c70df053a0c15a78fd1085a28edeb18e61bcdbf2ac3) *(Verdict: 0/92 malicious)*
  - [https://jobs.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/ebc1db2cb2228d6086866951f614905623df8d414e3d622644415339c5fe5dff) *(Verdict: 0/92 malicious)*
  - [http://jobs.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/a241278d5bf0024f9af68edd86df9a19d18a9f107c48ce7217d65ff9ba9e1f22) *(Verdict: 0/92 malicious)*
  - [http://avsupport.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/778c0cb41db701de13ef86b9df548f7cf34c5d08b87f63d211ceda50518c49e2) *(Verdict: 0/95 malicious)*
  - [https://www.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/e3e386fdd88be038fef0a9f4d90b318bf52a7b3f648924a2e0c4fcb91eb0b1b6) *(Verdict: 0/94 malicious)*
  - [https://celcat.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/cc00910893e4b5dc9e6c99322df8914942c84d4d5c918a2481f265c55451f64a) *(Verdict: 0/95 malicious)*
  - [https://rds.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/d1dddc90055e3f81418fa690e7640c073f11e3397eb835ccb381aaed8b52b87e) *(Verdict: 0/97 malicious)*
  - [http://www.trinitylaban.ac.uk/](https://www.virustotal.com/gui/url/4501ee7ab80e265efd00ef6c37501d7a3c9e11a042ba086a7101a971ff169183) *(Verdict: 0/97 malicious)*
  - [https://trinitylaban.ac.uk/about-us/governance](https://www.virustotal.com/gui/url/960f976d1bf2bd311eff0bcd4058a3408b3fc87684a5d9b349d979d6d53b8b36) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [DL AL2 Activity Day 26 April 2025 Attendance.pdf (03cd16850b5c...)](https://www.virustotal.com/gui/file/03cd16850b5c07e627d22525bc35f3b97731f564ab5b7736d865242327c7b02a) *(Verdict: 0/78 malicious)*
  - [DL AL1 Activity Day 11 November 2023 Attendance UK.pdf (5406728a1c2d...)](https://www.virustotal.com/gui/file/5406728a1c2d315e7fd9d13cd5bc20cbbf1d7ec05140f7283de6950a76be0002) *(Verdict: 0/76 malicious)*
  - [DL AL1 Activity Day 8 June 2024 Attendance UK.pdf (58ca56e678c4...)](https://www.virustotal.com/gui/file/58ca56e678c469164aaffa3302cf1ba4bd01b6cf9f8adfbf02a6c95bec054288) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [18.245.162.51](https://www.virustotal.com/gui/ip-address/18.245.162.51) *(Date: 2024-10-10)*
  - [34.105.199.75](https://www.virustotal.com/gui/ip-address/34.105.199.75) *(Date: 2023-04-02)*
  - [35.189.95.176](https://www.virustotal.com/gui/ip-address/35.189.95.176) *(Date: 2022-07-24)*
  - [104.25.16.101](https://www.virustotal.com/gui/ip-address/104.25.16.101) *(Date: 2019-11-20)*
  - [162.13.205.192](https://www.virustotal.com/gui/ip-address/162.13.205.192) *(Date: 2018-08-24)*
  - [85.159.92.156](https://www.virustotal.com/gui/ip-address/85.159.92.156) *(Date: 2013-09-11)*
- **Subdomains**:
  - [tickets.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/tickets.trinitylaban.ac.uk)
  - [121.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/121.trinitylaban.ac.uk)
  - [images.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/images.trinitylaban.ac.uk)
  - [live.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/live.trinitylaban.ac.uk)
  - [reportandsupport.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.trinitylaban.ac.uk)
  - [test.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/test.trinitylaban.ac.uk)
  - [cts.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/cts.trinitylaban.ac.uk)
  - [cn.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/cn.trinitylaban.ac.uk)
  - [unitehostedservices.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/unitehostedservices.trinitylaban.ac.uk)
  - [studentportal.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/studentportal.trinitylaban.ac.uk)
  - [takepart.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/takepart.trinitylaban.ac.uk)
  - [events.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/events.trinitylaban.ac.uk)
  - [owa.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/owa.trinitylaban.ac.uk)
  - [unitehostedservicestest.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/unitehostedservicestest.trinitylaban.ac.uk)
  - [sip.trinitylaban.ac.uk](https://www.virustotal.com/gui/domain/sip.trinitylaban.ac.uk)
---