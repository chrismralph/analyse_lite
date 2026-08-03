# GTI Analysis Report
Generated on: 2026-07-31 12:43:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence analysis based on telemetry aggregated from VirusTotal / Google Threat Intelligence (GTI) as of July 31, 2026. The scope of evaluation covers primary academic and legacy domain assets related to Arts University Bournemouth (AUB) and associated web presence, including [aub.ac.uk](https://www.virustotal.com/gui/domain/aub.ac.uk), [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk), [aib.ac.uk](https://www.virustotal.com/gui/domain/aib.ac.uk), [arts-inst-bournemouth.ac.uk](https://www.virustotal.com/gui/domain/arts-inst-bournemouth.ac.uk), and [modip.ac.uk](https://www.virustotal.com/gui/domain/modip.ac.uk).

While all evaluated domain targets maintain clean vendor verdicts (0/91 detections, UNDETECTED status), dynamic file communication intelligence reveals critical secondary risks. Specifically, legacy domain infrastructure associated with [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk) was observed actively communicating with a highly malicious executable artifact staged in a local user temporary directory: [C:\Users\<USER>\AppData\Local\Temp\zzyepdkn.exe (2736e9238da8...)](https://www.virustotal.com/gui/file/2736e9238da83ad9407f5d99f2d8cdef4f5d724d9ef5759d9b9fd886b6444927), which carries a severe detection score of **53/73 malicious vendors**. Additionally, an isolated learning management portal URL, [http://canvas.aub.ac.uk/](https://www.virustotal.com/gui/url/a7b90aa989843ce20da3f104fc78e2ca09b25c2fcd3f217083bdf85f90a5c69c), received a minor security flag (1/93 malicious). Immediate remediation is required to isolate infected endpoints, audit legacy domain communications, and deploy signature detection.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided, there are **no explicitly identified Threat Actors or designated named Campaigns** linked directly to these domain infrastructures.

However, analysis of the file pathing and dynamic communication behavior indicates an opportunistic malware execution mechanism. The staging of executables within `C:\Users\<USER>\AppData\Local\Temp\` combined with outreach to legacy academic infrastructure like [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk) is characteristic of commoditized malware loaders or drop-and-execute malware variants. Attackers often target unmonitored legacy domains for command-and-control (C2), data exfiltration, or proxying malicious web requests.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation and Incident Response**: Immediately scan endpoint management solutions for the execution or presence of [C:\Users\<USER>\AppData\Local\Temp\zzyepdkn.exe (2736e9238da8...)](https://www.virustotal.com/gui/file/2736e9238da83ad9407f5d99f2d8cdef4f5d724d9ef5759d9b9fd886b6444927). Isolate impacted systems and perform forensic triage.
2. **Legacy Domain & Traffic Auditing**: Review ingress and egress network traffic interacting with [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk) and its associated IP resolution [134.213.29.244](https://www.virustotal.com/gui/ip-address/134.213.29.244). Decommission or apply strict firewall rules to unneeded legacy subdomains.
3. **URL & Portal Audit**: Investigate [http://canvas.aub.ac.uk/](https://www.virustotal.com/gui/url/a7b90aa989843ce20da3f104fc78e2ca09b25c2fcd3f217083bdf85f90a5c69c) to identify the root cause of the 1/93 security flag (e.g., potential malicious redirect, compromised user-generated content, or false positive).

### Draft YARA Rules
The following YARA rule is crafted to detect instances of the identified malicious executable on host endpoints:

```yara
rule Win_Malware_Temp_Executable_Zzyepdkn {
    meta:
        description = "Detects malicious executable associated with legacy domain communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis"
        hash = "2736e9238da83ad9407f5d99f2d8cdef4f5d724d9ef5759d9b9fd886b6444927"
    strings:
        $exe_name = "zzyepdkn.exe" ascii wide nocase
        $temp_path = "AppData\\Local\\Temp" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and ($exe_name or $temp_path)
}
```

### Network Blocklist Candidates
Consider monitoring or applying blocklist policies for the following network indicators linked to telemetry artifacts:

* **High-Risk Communicating Domain & URLs**:
  * [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk)
  * [http://canvas.aub.ac.uk/](https://www.virustotal.com/gui/url/a7b90aa989843ce20da3f104fc78e2ca09b25c2fcd3f217083bdf85f90a5c69c)

* **Infrastructure IP Resolutions (For Monitoring/Inspection)**:
  * [134.213.29.244](https://www.virustotal.com/gui/ip-address/134.213.29.244) *(Resolved by [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk) and [aub.ac.uk](https://www.virustotal.com/gui/domain/aub.ac.uk))*
  * [104.17.125.41](https://www.virustotal.com/gui/ip-address/104.17.125.41)
  * [104.17.124.41](https://www.virustotal.com/gui/ip-address/104.17.124.41)
  * [67.207.69.9](https://www.virustotal.com/gui/ip-address/67.207.69.9)
  * [52.211.62.201](https://www.virustotal.com/gui/ip-address/52.211.62.201)
  * [134.213.2.15](https://www.virustotal.com/gui/ip-address/134.213.2.15)
  * [172.67.201.58](https://www.virustotal.com/gui/ip-address/172.67.201.58)
  * [104.21.85.28](https://www.virustotal.com/gui/ip-address/104.21.85.28)
  * [167.99.94.111](https://www.virustotal.com/gui/ip-address/167.99.94.111)
  * [139.59.189.176](https://www.virustotal.com/gui/ip-address/139.59.189.176)

---

## IV. Key Threats Identified

The analysis categorizes identified threats by severity levels based on engine consensus and threat capabilities:

### Critical / High Severity
* **Malicious File**: [C:\Users\<USER>\AppData\Local\Temp\zzyepdkn.exe (2736e9238da8...)](https://www.virustotal.com/gui/file/2736e9238da83ad9407f5d99f2d8cdef4f5d724d9ef5759d9b9fd886b6444927)
  * **Detection Ratio**: 53/73 Security Vendors
  * **File Path**: `C:\Users\<USER>\AppData\Local\Temp\zzyepdkn.exe`
  * **Impact Analysis**: This file exhibits heavy malicious detection indicators across vendor engines. It operates as an unverified binary dropping directly into user temporary directories. Dynamic behavioral monitoring demonstrates active network communications establishing contact with [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk). This poses significant risks of arbitrary code execution, lateral movement, or unauthorized remote access.

### Low Severity / Suspicious Flags
* **URL Artifact**: [http://canvas.aub.ac.uk/](https://www.virustotal.com/gui/url/a7b90aa989843ce20da3f104fc78e2ca09b25c2fcd3f217083bdf85f90a5c69c)
  * **Detection Ratio**: 1/93 Security Vendors
  * **Impact Analysis**: A single vendor flagged this Canvas LMS platform endpoint. While likely a low-confidence false positive or related to an embedded resource on the page, web resource security audits should verify content hosted on this host.

---

## V. Undetected/Benign Observations

A significant portion of the primary organizational web infrastructure returned clear, undetected results across all scanning engines. These domains represent legitimate academic, administrative, and organizational resources:

* **Primary Apex Domains**:
  * [aub.ac.uk](https://www.virustotal.com/gui/domain/aub.ac.uk) (0/91 Vendors - UNDETECTED)
  * [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk) (0/91 Vendors - UNDETECTED)
  * [aib.ac.uk](https://www.virustotal.com/gui/domain/aib.ac.uk) (0/91 Vendors - UNDETECTED)
  * [arts-inst-bournemouth.ac.uk](https://www.virustotal.com/gui/domain/arts-inst-bournemouth.ac.uk) (0/91 Vendors - UNDETECTED)
  * [modip.ac.uk](https://www.virustotal.com/gui/domain/modip.ac.uk) (0/91 Vendors - UNDETECTED)

* **Associated Legitimate Infrastructure & Subdomains**:
  * **Web URLs**: Legitimate web endpoints such as [https://aub.ac.uk/](https://www.virustotal.com/gui/url/915ad1a353d2f1090fe9adf8d78e8a7c0f72c5167afdf446ca21261b0ff8fe9b), [https://www.aub.ac.uk/](https://www.virustotal.com/gui/url/06d1606ffa0ae85f19953bd0b8c91b447839a1d937e17d529b539f5b8714e8aa), [http://halls.aub.ac.uk/](https://www.virustotal.com/gui/url/f381b06ee0b11e94e8edd2e46de191e620e0b7651c1abae2d2f6c4666d3c3387), [https://my.aub.ac.uk/](https://www.virustotal.com/gui/url/1e9ad31d6184bad5414b177b60d1780826b2f3659abdfed26f5e47a4483b1879), [https://aucb.ac.uk/](https://www.virustotal.com/gui/url/5279271f6b9a81aeb20e4468ec076dde56e26b91eb57b5f02b6b1201c143b307), [http://aib.ac.uk/](https://www.virustotal.com/gui/url/20f530dde7d5054ab61d06ed5d1aa77ca1734031653ec18fda68c247e6c7f4d3), and [https://modip.ac.uk/](https://www.virustotal.com/gui/url/48d3154fec18d6f45ac58cebe04af3468a417a7e590d1a2a2ca4b787f708df20) were tested with 0/91 to 0/97 malicious verdicts, demonstrating benign operations for general web browsing.
  * **Subdomains**: Functioning infrastructure subdomains including [www.aib.ac.uk](https://www.virustotal.com/gui/domain/www.aib.ac.uk), [www.arts-inst-bournemouth.ac.uk](https://www.virustotal.com/gui/domain/www.arts-inst-bournemouth.ac.uk), [bookings.aub.ac.uk](https://www.virustotal.com/gui/domain/bookings.aub.ac.uk), [inspired.aub.ac.uk](https://www.virustotal.com/gui/domain/inspired.aub.ac.uk), [studentservices.aub.ac.uk](https://www.virustotal.com/gui/domain/studentservices.aub.ac.uk), [mail.aucb.ac.uk](https://www.virustotal.com/gui/domain/mail.aucb.ac.uk), and [myplastic.modip.ac.uk](https://www.virustotal.com/gui/domain/myplastic.modip.ac.uk) host administrative, student services, email, and museum collection databases without malicious findings.
  * **Infrastructure Resolutions**: Historical and active IP resolutions ([104.17.125.41](https://www.virustotal.com/gui/ip-address/104.17.125.41), [172.67.201.58](https://www.virustotal.com/gui/ip-address/172.67.201.58), [167.99.94.111](https://www.virustotal.com/gui/ip-address/167.99.94.111)) align with standard cloud services, content delivery networks (Cloudflare), and hosting environments (DigitalOcean, AWS).

---

## Target (DOMAIN): [aib.ac.uk](https://www.virustotal.com/gui/domain/aib.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aib.ac.uk/](https://www.virustotal.com/gui/url/20f530dde7d5054ab61d06ed5d1aa77ca1734031653ec18fda68c247e6c7f4d3) *(Verdict: 0/92 malicious)*
  - [https://aib.ac.uk/](https://www.virustotal.com/gui/url/29ead4c2329f115551bba7521c41ff1e80b0e4b0bf0c9234af5f93e989d036a7) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.aib.ac.uk](https://www.virustotal.com/gui/domain/www.aib.ac.uk)
---
## Target (DOMAIN): [arts-inst-bournemouth.ac.uk](https://www.virustotal.com/gui/domain/arts-inst-bournemouth.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.arts-inst-bournemouth.ac.uk](https://www.virustotal.com/gui/domain/www.arts-inst-bournemouth.ac.uk)
---
## Target (DOMAIN): [aub.ac.uk](https://www.virustotal.com/gui/domain/aub.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://canvas.aub.ac.uk/](https://www.virustotal.com/gui/url/a7b90aa989843ce20da3f104fc78e2ca09b25c2fcd3f217083bdf85f90a5c69c) *(Verdict: 1/93 malicious)*
  - [https://aub.ac.uk/ba-hons-animation-production](https://www.virustotal.com/gui/url/43beaed8a3c1a0d7115a7801b4f25d7c6cfccf5cec0f9bd41be98422a1c97593) *(Verdict: 0/92 malicious)*
  - [http://aub.ac.uk/](https://www.virustotal.com/gui/url/a0ad657a8aaef4c26588825fdd01ef0c165e9beff20a5d46fa1b8c6045aba56b) *(Verdict: 0/92 malicious)*
  - [https://aub.ac.uk/](https://www.virustotal.com/gui/url/915ad1a353d2f1090fe9adf8d78e8a7c0f72c5167afdf446ca21261b0ff8fe9b) *(Verdict: 0/92 malicious)*
  - [https://aub.ac.uk/widening-participation/](https://www.virustotal.com/gui/url/a8a0ce48e82bc68c7c81f6496b958aa8192d97a3be22bf46c8a90a28ad763089) *(Verdict: 0/92 malicious)*
  - [http://halls.aub.ac.uk/](https://www.virustotal.com/gui/url/f381b06ee0b11e94e8edd2e46de191e620e0b7651c1abae2d2f6c4666d3c3387) *(Verdict: 0/93 malicious)*
  - [https://www.aub.ac.uk/](https://www.virustotal.com/gui/url/06d1606ffa0ae85f19953bd0b8c91b447839a1d937e17d529b539f5b8714e8aa) *(Verdict: 0/91 malicious)*
  - [https://aub.ac.uk/latest/this-is-menopause-exhibition-to-open-at-lighthouse-poole](https://www.virustotal.com/gui/url/5cef3095359e8fdd7e38327d107f6fe5a3ae7e70f7bb53fc4d6d3519285705d9) *(Verdict: 0/95 malicious)*
  - [https://aub.ac.uk/latest/the-times-names-aub-runner-up-specialist-university-of-the-year-2026-2](https://www.virustotal.com/gui/url/418adfe75e8db0d16c57b79d91ff9711d56485671f9db9f856082e3de4dc099b) *(Verdict: 0/95 malicious)*
  - [https://aub.ac.uk/latest/aub-ranked-best-art-and-design-specialist-outside-london](https://www.virustotal.com/gui/url/e293d8a73ff168b9d551239fc71aa59954529d37f08c69321320809246c5d096) *(Verdict: 0/95 malicious)*
  - [https://aub.ac.uk/schools-hub/dorset-boys-impact-hub](https://www.virustotal.com/gui/url/37c6da416950cb7eaab4f573200ad5c473064b064e50d3c522028924fd6d9b9c) *(Verdict: 0/94 malicious)*
  - [https://aub.ac.uk/ba-hons-fashion-communication/course-details](https://www.virustotal.com/gui/url/e6ff6e15e9b31e9f411d7fed7ffde80a632617a274f0b812cc697b3213049927) *(Verdict: 0/94 malicious)*
  - [http://inspired.aub.ac.uk/](https://www.virustotal.com/gui/url/164377243e6caa9ed472283c02e0f8a5e2d48de5c39ca6677a1c1fc699231c13) *(Verdict: 0/94 malicious)*
  - [https://bookings.aub.ac.uk/](https://www.virustotal.com/gui/url/4f38a7a467f421815b20d76d2fc8092d795033aa1f155bc1594774b806f84f3b) *(Verdict: 0/94 malicious)*
  - [https://my.aub.ac.uk/](https://www.virustotal.com/gui/url/1e9ad31d6184bad5414b177b60d1780826b2f3659abdfed26f5e47a4483b1879) *(Verdict: 0/94 malicious)*
- **IP / Domain Resolutions**:
  - [104.17.125.41](https://www.virustotal.com/gui/ip-address/104.17.125.41) *(Date: 2026-04-29)*
  - [104.17.124.41](https://www.virustotal.com/gui/ip-address/104.17.124.41) *(Date: 2026-04-27)*
  - [67.207.69.9](https://www.virustotal.com/gui/ip-address/67.207.69.9) *(Date: 2020-06-21)*
  - [52.211.62.201](https://www.virustotal.com/gui/ip-address/52.211.62.201) *(Date: 2019-11-28)*
  - [134.213.2.15](https://www.virustotal.com/gui/ip-address/134.213.2.15) *(Date: 2015-04-01)*
  - [134.213.29.244](https://www.virustotal.com/gui/ip-address/134.213.29.244) *(Date: 2014-04-03)*
- **Subdomains**:
  - [lastcallvc26.aub.ac.uk](https://www.virustotal.com/gui/domain/lastcallvc26.aub.ac.uk)
  - [rawx.aub.ac.uk](https://www.virustotal.com/gui/domain/rawx.aub.ac.uk)
  - [plastic.aub.ac.uk](https://www.virustotal.com/gui/domain/plastic.aub.ac.uk)
  - [bookings.aub.ac.uk](https://www.virustotal.com/gui/domain/bookings.aub.ac.uk)
  - [paper.aub.ac.uk](https://www.virustotal.com/gui/domain/paper.aub.ac.uk)
  - [studentservices.aub.ac.uk](https://www.virustotal.com/gui/domain/studentservices.aub.ac.uk)
  - [changetheworld.aub.ac.uk](https://www.virustotal.com/gui/domain/changetheworld.aub.ac.uk)
  - [inspired.aub.ac.uk](https://www.virustotal.com/gui/domain/inspired.aub.ac.uk)
  - [online.aub.ac.uk](https://www.virustotal.com/gui/domain/online.aub.ac.uk)
  - [residencies.aub.ac.uk](https://www.virustotal.com/gui/domain/residencies.aub.ac.uk)
  - [staff.aub.ac.uk](https://www.virustotal.com/gui/domain/staff.aub.ac.uk)
  - [sip.aub.ac.uk](https://www.virustotal.com/gui/domain/sip.aub.ac.uk)
  - [meet.aub.ac.uk](https://www.virustotal.com/gui/domain/meet.aub.ac.uk)
  - [click.aub.ac.uk](https://www.virustotal.com/gui/domain/click.aub.ac.uk)
  - [keylinks.aub.ac.uk](https://www.virustotal.com/gui/domain/keylinks.aub.ac.uk)
---
## Target (DOMAIN): [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://aucb.ac.uk/](https://www.virustotal.com/gui/url/5279271f6b9a81aeb20e4468ec076dde56e26b91eb57b5f02b6b1201c143b307) *(Verdict: 0/92 malicious)*
  - [http://aucb.ac.uk/](https://www.virustotal.com/gui/url/b0f9997d19d8b3bd84c9932a42ab3cdc5300028136acecf02902d05cf5df2d52) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\zzyepdkn.exe (2736e9238da8...)](https://www.virustotal.com/gui/file/2736e9238da83ad9407f5d99f2d8cdef4f5d724d9ef5759d9b9fd886b6444927) *(Verdict: 53/73 malicious)*
- **IP / Domain Resolutions**:
  - [134.213.29.244](https://www.virustotal.com/gui/ip-address/134.213.29.244) *(Date: 2019-10-15)*
- **Subdomains**:
  - [aucb.ac.uk](https://www.virustotal.com/gui/domain/aucb.ac.uk)
  - [idp.aucb.ac.uk](https://www.virustotal.com/gui/domain/idp.aucb.ac.uk)
  - [lync.aucb.ac.uk](https://www.virustotal.com/gui/domain/lync.aucb.ac.uk)
  - [mail.aucb.ac.uk](https://www.virustotal.com/gui/domain/mail.aucb.ac.uk)
  - [my.aucb.ac.uk](https://www.virustotal.com/gui/domain/my.aucb.ac.uk)
  - [proxy.aucb.ac.uk](https://www.virustotal.com/gui/domain/proxy.aucb.ac.uk)
  - [saturn.aucb.ac.uk](https://www.virustotal.com/gui/domain/saturn.aucb.ac.uk)
  - [saturn2.aucb.ac.uk](https://www.virustotal.com/gui/domain/saturn2.aucb.ac.uk)
  - [www.aucb.ac.uk](https://www.virustotal.com/gui/domain/www.aucb.ac.uk)
  - [xcri.aucb.ac.uk](https://www.virustotal.com/gui/domain/xcri.aucb.ac.uk)
  - [webdocs.aucb.ac.uk](https://www.virustotal.com/gui/domain/webdocs.aucb.ac.uk)
---
## Target (DOMAIN): [modip.ac.uk](https://www.virustotal.com/gui/domain/modip.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.modip.ac.uk/](https://www.virustotal.com/gui/url/dbe6c2fea67dbe62716b9891561360516975dfa15fdf0fb55355c61be0d15d2a) *(Verdict: 0/92 malicious)*
  - [http://modip.ac.uk/](https://www.virustotal.com/gui/url/4edd54393f24628f5fd599c4f92737bdfda85da0fd629d6f8361c7a717d62a39) *(Verdict: 0/93 malicious)*
  - [https://www.modip.ac.uk/](https://www.virustotal.com/gui/url/08d57013d07d53034cbd6c7cd35eba4a2b53c993a4ad3cb1c8ab7523e80c2579) *(Verdict: 0/91 malicious)*
  - [https://modip.ac.uk/](https://www.virustotal.com/gui/url/48d3154fec18d6f45ac58cebe04af3468a417a7e590d1a2a2ca4b787f708df20) *(Verdict: 0/93 malicious)*
  - [https://modip.ac.uk/collections?colu=&search=&columbo[0]=organisation:11568=&columbo[0]=colour:grey&columbo[1]=method:extruded](https://www.virustotal.com/gui/url/e6b28f734e661b327920fa3e41728781a42cb47f8378d4185abaa127b0bab122) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.201.58](https://www.virustotal.com/gui/ip-address/172.67.201.58) *(Date: 2025-07-15)*
  - [104.21.85.28](https://www.virustotal.com/gui/ip-address/104.21.85.28) *(Date: 2025-07-15)*
  - [167.99.94.111](https://www.virustotal.com/gui/ip-address/167.99.94.111) *(Date: 2020-10-02)*
  - [139.59.189.176](https://www.virustotal.com/gui/ip-address/139.59.189.176) *(Date: 2019-12-08)*
- **Subdomains**:
  - [modip.ac.uk](https://www.virustotal.com/gui/domain/modip.ac.uk)
  - [myplastic.modip.ac.uk](https://www.virustotal.com/gui/domain/myplastic.modip.ac.uk)
  - [www.modip.ac.uk](https://www.virustotal.com/gui/domain/www.modip.ac.uk)
---