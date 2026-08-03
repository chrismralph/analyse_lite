# GTI Analysis Report
Generated on: 2026-07-31 13:50:55


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain

## I. Executive Summary

A threat intelligence assessment was conducted on the domain target [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk). Based on aggregated security telemetry from VirusTotal and Global Threat Intelligence (GTI), the target domain presents a **NONE** threat severity verdict, with **0 out of 91 security vendors** marking the domain as malicious or suspicious.

The domain [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk) represents legitimate higher education infrastructure (utilizing the UK academic `.ac.uk` top-level domain). Associated infrastructure includes multiple subdomains dedicated to academic operations, learning management systems (LMS), digital portals, and course informational pages hosted on Amazon Web Services (AWS) infrastructure ([34.202.63.170](https://www.virustotal.com/gui/ip-address/34.202.63.170)). Across all evaluated URLs, endpoints, and sub-infrastructure, no malicious signatures, phishing indicators, or command-and-control (C2) activities were identified. 

---

## II. Threat Actors and Campaigns

Based on current telemetry and GTI data, there are **no known Threat Actors or active Threat Campaigns** associated with [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk) or its resolved IP infrastructure ([34.202.63.170](https://www.virustotal.com/gui/ip-address/34.202.63.170)). 

Educational domains are frequently targeted by threat actors for credential harvesting, phishing, or unauthorized sub-domain takeovers; however, no indicators of compromise (IOCs) or adversary attribution currently link [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk) to malicious threat groups.

---

## III. Actionable Summary

### Priority Recommendations
1. **Allowlisting & Baseline Monitoring**: Treat [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk) and its subdomains as benign infrastructure. Ensure legitimate user access to portals like [lms.xcl.ac.uk](https://www.virustotal.com/gui/domain/lms.xcl.ac.uk) and [elearning.xcl.ac.uk](https://www.virustotal.com/gui/domain/elearning.xcl.ac.uk) is permitted.
2. **DNS & Typosquatting Sentinel Monitoring**: Monitor for lookalike domain registrations targeting the `xcl.ac.uk` brand space (e.g., spoofed academic login portals used for credential harvesting).
3. **Infrastructure Monitoring**: Track dynamic DNS changes from historical IP address [34.202.63.170](https://www.virustotal.com/gui/ip-address/34.202.63.170) to ensure web infrastructure hosting remains within trusted ranges.

### YARA Detection Rule
While no malicious binaries were discovered in this dataset, the following proactive YARA rule is drafted to hunt for potential generic credential harvester phishing pages targeting academic portals (such as LMS or learning platforms):

```yara
rule Hunt_Academic_Credential_Phishing_Generic {
    meta:
        description = "Proactive threat hunting rule for spoofed academic LMS login pages"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Analysis - xcl.ac.uk"

    strings:
        $s1 = "login" ascii nocase
        $s2 = "password" ascii nocase
        $p1 = "LMS" ascii wide
        $p2 = "eLearning" ascii wide
        $p3 = "Student Portal" ascii wide

    condition:
        uint32(0) != 0x464C457F and
        all of ($s*) and
        1 of ($p*)
}
```

### Network Blocklist Candidates
* **Malicious IPs**: *None identified.* (The resolved IP [34.202.63.170](https://www.virustotal.com/gui/ip-address/34.202.63.170) is clean cloud infrastructure and should **not** be blocked).
* **Malicious Domains**: *None identified.*

---

## IV. Key Threats Identified

No malicious files, malware samples, or compromised web payloads were detected within the target dataset. 

| Severity Level | Count | Threat Description |
| :--- | :--- | :--- |
| **Critical / High** | 0 | No active threats, payloads, or C2 nodes found. |
| **Medium** | 0 | No suspicious infrastructure or suspicious flags raised. |
| **Low** | 0 | No minor policy violations or risk indicators observed. |

---

## V. Undetected/Benign Observations

All assets identified within the GTI assessment were confirmed to be undetected and assessed as benign operational infrastructure:

### 1. Root Domain & Subdomains
* [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk) *(Verdict: 0/91 Malicious)* - Primary institutional academic domain.
* [www.xcl.ac.uk](https://www.virustotal.com/gui/domain/www.xcl.ac.uk) - Web endpoint for the primary institutional portal.
* [lms.xcl.ac.uk](https://www.virustotal.com/gui/domain/lms.xcl.ac.uk) - Learning Management System web portal.
* [elearning.xcl.ac.uk](https://www.virustotal.com/gui/domain/elearning.xcl.ac.uk) - Academic e-learning platform.
* [goplat.xcl.ac.uk](https://www.virustotal.com/gui/domain/goplat.xcl.ac.uk) - Educational platform sub-node.
* [digital.xcl.ac.uk](https://www.virustotal.com/gui/domain/digital.xcl.ac.uk) - Digital services portal.
* [lp.xcl.ac.uk](https://www.virustotal.com/gui/domain/lp.xcl.ac.uk) - Landing page sub-infrastructure.

### 2. Network & IP Resolutions
* [34.202.63.170](https://www.virustotal.com/gui/ip-address/34.202.63.170) - Amazon AWS infrastructure endpoint associated with the domain resolution on 2021-10-07. Clean telemetry record.

### 3. Contacted / Associated Academic URLs
All evaluated HTTP/HTTPS endpoints yielded 0/94 to 0/98 vendor detections:
* Primary & HTTPS Endpoints:
  * [https://xcl.ac.uk/](https://www.virustotal.com/gui/url/7a2aa7ab916f04a068d076ba6b1ebe0361a7f5cae1c174195705d2d1ce9011bf) *(0/94 malicious)*
  * [http://xcl.ac.uk/](https://www.virustotal.com/gui/url/0fc071ae0dc828ac1619cd5013d554fa9fa95bccc4f8c2c6cb12cbdbeff60db4) *(0/96 malicious)*
  * [https://lms.xcl.ac.uk/](https://www.virustotal.com/gui/url/e01ec1c9f6be255459d5b918e20316fba14e69246bef44829aa9b8ee34e23804) *(0/97 malicious)*
  * [https://goplat.xcl.ac.uk/](https://www.virustotal.com/gui/url/3500c0b34dd39eb661804c9b60a3b3727f2fa6e7d41d807088faf421fe24dd91) *(0/94 malicious)*
  * [http://goplat.xcl.ac.uk/](https://www.virustotal.com/gui/url/780da4780bf544e477853dab56c456a1025eddf6aaa1653f832031d58ba48fba) *(0/96 malicious)*
  * [http://elearning.xcl.ac.uk/](https://www.virustotal.com/gui/url/b0d3c41d489bad882454c8542a0b598dcf5824de61ffd749f50fedd3f6f77416) *(0/96 malicious)*
* Academic & Course Content URLs:
  * [https://xcl.ac.uk/ma-psychology-course](https://www.virustotal.com/gui/url/f5166dd6f9f1c2492fb59860c02ecdbd9ba6ef6c7992045ccfe6ec13457727d0) *(0/95 malicious)*
  * [https://xcl.ac.uk/bsc-hons-global-management-and-international-business-course](https://www.virustotal.com/gui/url/6701daaac61daa17861e7e3df3595de56991f7cec77d2a6b36e1b5bfd75eb231) *(0/94 malicious)*
  * [https://xcl.ac.uk/msc-green-economy-sustainability-and-climate-change-management-course](https://www.virustotal.com/gui/url/dd799464015203f8079d4f4f4fd349e5bd130ac34b43dbd96484e1c214edf3e0) *(0/98 malicious)*
  * [https://xcl.ac.uk/msc-global-management-and-innovation-course-content](https://www.virustotal.com/gui/url/4bf4ac2f3d338efd5f6385549642723b22e42a6aa70e6fc32c762df6c890ea51) *(0/97 malicious)*
  * [https://xcl.ac.uk/schools](https://www.virustotal.com/gui/url/d09658c3b85a87be92d28403ce7588c5f43de8ee44d40ae903a320773f66dad4) *(0/97 malicious)*
  * [https://xcl.ac.uk/courses](https://www.virustotal.com/gui/url/2f22cee8621fec500534dd362906257aaab3098dc4da1e02547cc73e1ef370e7) *(0/96 malicious)*
  * [https://xcl.ac.uk/about-xcl](https://www.virustotal.com/gui/url/634343ceb139ce79970c7ef83e9b3f74282b77291f81bf64412c743facb8b88b) *(0/94 malicious)*
  * [https://xcl.ac.uk/study-with-us](https://www.virustotal.com/gui/url/3dde1a707593ee51613f8371aca8a3215bd01d29e90573e020e6934efa03b1f0) *(0/95 malicious)*
  * [https://xcl.ac.uk/applications](https://www.virustotal.com/gui/url/2c38fa908913a404f0f6bfb3b26261c475847fc1b86032163ca1e163892675ff) *(0/94 malicious)*

---

## Target (DOMAIN): [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://xcl.ac.uk/ma-psychology-course](https://www.virustotal.com/gui/url/f5166dd6f9f1c2492fb59860c02ecdbd9ba6ef6c7992045ccfe6ec13457727d0) *(Verdict: 0/95 malicious)*
  - [https://xcl.ac.uk/bsc-hons-global-management-and-international-business-course](https://www.virustotal.com/gui/url/6701daaac61daa17861e7e3df3595de56991f7cec77d2a6b36e1b5bfd75eb231) *(Verdict: 0/94 malicious)*
  - [https://xcl.ac.uk/](https://www.virustotal.com/gui/url/7a2aa7ab916f04a068d076ba6b1ebe0361a7f5cae1c174195705d2d1ce9011bf) *(Verdict: 0/94 malicious)*
  - [https://goplat.xcl.ac.uk/](https://www.virustotal.com/gui/url/3500c0b34dd39eb661804c9b60a3b3727f2fa6e7d41d807088faf421fe24dd91) *(Verdict: 0/94 malicious)*
  - [https://lms.xcl.ac.uk/](https://www.virustotal.com/gui/url/e01ec1c9f6be255459d5b918e20316fba14e69246bef44829aa9b8ee34e23804) *(Verdict: 0/97 malicious)*
  - [https://xcl.ac.uk/msc-green-economy-sustainability-and-climate-change-management-course](https://www.virustotal.com/gui/url/dd799464015203f8079d4f4f4fd349e5bd130ac34b43dbd96484e1c214edf3e0) *(Verdict: 0/98 malicious)*
  - [https://xcl.ac.uk/schools](https://www.virustotal.com/gui/url/d09658c3b85a87be92d28403ce7588c5f43de8ee44d40ae903a320773f66dad4) *(Verdict: 0/97 malicious)*
  - [https://xcl.ac.uk/msc-global-management-and-innovation-course-content](https://www.virustotal.com/gui/url/4bf4ac2f3d338efd5f6385549642723b22e42a6aa70e6fc32c762df6c890ea51) *(Verdict: 0/97 malicious)*
  - [http://xcl.ac.uk/](https://www.virustotal.com/gui/url/0fc071ae0dc828ac1619cd5013d554fa9fa95bccc4f8c2c6cb12cbdbeff60db4) *(Verdict: 0/96 malicious)*
  - [http://goplat.xcl.ac.uk/](https://www.virustotal.com/gui/url/780da4780bf544e477853dab56c456a1025eddf6aaa1653f832031d58ba48fba) *(Verdict: 0/96 malicious)*
  - [http://elearning.xcl.ac.uk/](https://www.virustotal.com/gui/url/b0d3c41d489bad882454c8542a0b598dcf5824de61ffd749f50fedd3f6f77416) *(Verdict: 0/96 malicious)*
  - [https://xcl.ac.uk/courses](https://www.virustotal.com/gui/url/2f22cee8621fec500534dd362906257aaab3098dc4da1e02547cc73e1ef370e7) *(Verdict: 0/96 malicious)*
  - [https://xcl.ac.uk/about-xcl](https://www.virustotal.com/gui/url/634343ceb139ce79970c7ef83e9b3f74282b77291f81bf64412c743facb8b88b) *(Verdict: 0/94 malicious)*
  - [https://xcl.ac.uk/study-with-us](https://www.virustotal.com/gui/url/3dde1a707593ee51613f8371aca8a3215bd01d29e90573e020e6934efa03b1f0) *(Verdict: 0/95 malicious)*
  - [https://xcl.ac.uk/applications](https://www.virustotal.com/gui/url/2c38fa908913a404f0f6bfb3b26261c475847fc1b86032163ca1e163892675ff) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [34.202.63.170](https://www.virustotal.com/gui/ip-address/34.202.63.170) *(Date: 2021-10-07)*
- **Subdomains**:
  - [xcl.ac.uk](https://www.virustotal.com/gui/domain/xcl.ac.uk)
  - [lp.xcl.ac.uk](https://www.virustotal.com/gui/domain/lp.xcl.ac.uk)
  - [goplat.xcl.ac.uk](https://www.virustotal.com/gui/domain/goplat.xcl.ac.uk)
  - [elearning.xcl.ac.uk](https://www.virustotal.com/gui/domain/elearning.xcl.ac.uk)
  - [digital.xcl.ac.uk](https://www.virustotal.com/gui/domain/digital.xcl.ac.uk)
  - [lms.xcl.ac.uk](https://www.virustotal.com/gui/domain/lms.xcl.ac.uk)
  - [www.xcl.ac.uk](https://www.virustotal.com/gui/domain/www.xcl.ac.uk)
---