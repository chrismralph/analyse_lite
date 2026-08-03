# GTI Analysis Report
Generated on: 2026-07-31 13:03:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Threat Intelligence Assessment

---

## I. Executive Summary

This Executive Risk Report provides a detailed threat intelligence assessment based on VirusTotal/GTI aggregated telemetry analyzed on July 31, 2026. The scope of evaluation encompasses seven primary educational domain targets in the UK academic sector: [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk), [eceta.ac.uk](https://www.virustotal.com/gui/domain/eceta.ac.uk), [gtyarmouthcoll.ac.uk](https://www.virustotal.com/gui/domain/gtyarmouthcoll.ac.uk), [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk), [lowestoft.ac.uk](https://www.virustotal.com/gui/domain/lowestoft.ac.uk), [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk), and [lowestoftsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsixthformcollege.ac.uk).

While all seven primary domains currently maintain an overall assessment verdict of **UNDETECTED** (0/91 security vendor detections) with a severity level of **NONE**, contextual intelligence reveals significant risk indicators stemming from associated communicating binaries and infrastructure relationships:

1. **Active Communication with High-Severity Malicious Binaries**: Domain [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk) is actively linked to two high-severity malicious payloads: [drop/32748c6078a701c6b28e8fb7690 (436217cd2954...)](https://www.virustotal.com/gui/file/436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c) (flagged by 62/77 vendors) and [tYvXXDcUjknMvR (ac0b206a7879...)](https://www.virustotal.com/gui/file/ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc) (flagged by 47/77 vendors).
2. **Suspicious Endpoint Contact**: The domain [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) hosts an associated URL, [https://proportal.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/e3026ea53fc062aedc3f96d0d2a0c6845fcd8d6ecbd222e407afbf560511cf84), which has been flagged as malicious by 1/92 security vendors.
3. **Infrastructure Overlaps**: Shared IP resolution patterns exist across disparate institutional domains (e.g., IP [151.101.2.159](https://www.virustotal.com/gui/ip-address/151.101.2.159) shared between [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) and [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk); IP [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) shared between [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) and [lowestoft.ac.uk](https://www.virustotal.com/gui/domain/lowestoft.ac.uk)), reflecting historical DNS/hosting consolidation or shared platform usage.

---

## II. Threat Actors and Campaigns

Based strictly on the provided VirusTotal dataset, **no named Advanced Persistent Threat (APT) groups, threat actors, or explicit campaign designations** are explicitly attributed to the analyzed targets or malicious payloads.

However, operational data indicates an unidentified threat vector leveraging the infrastructure of [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk) for Command and Control (C2), data exfiltration, or payload delivery via malicious executables. The existence of high-detection payloads ([drop/32748c6078a701c6b28e8fb7690 (436217cd2954...)](https://www.virustotal.com/gui/file/436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c) and [tYvXXDcUjknMvR (ac0b206a7879...)](https://www.virustotal.com/gui/file/ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc)) contacting legacy or active subdomains indicates either subverted academic network assets or targeted malware deployment campaigns utilizing compromised educational infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Host-Level Isolation and Hunting**: Search internal enterprise endpoints for execution traces or presence of file hashes [drop/32748c6078a701c6b28e8fb7690 (436217cd2954...)](https://www.virustotal.com/gui/file/436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c) and [tYvXXDcUjknMvR (ac0b206a7879...)](https://www.virustotal.com/gui/file/ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc). Isolate any matching assets immediately.
2. **Subdomain Security Inspection**: Conduct an immediate security audit of [proportal.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/proportal.eastcoast.ac.uk) and the URL [https://proportal.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/e3026ea53fc062aedc3f96d0d2a0c6845fcd8d6ecbd222e407afbf560511cf84) to verify whether unauthorized scripts, web shells, or credential-harvesting forms have been injected.
3. **Network Boundary Monitoring**: Implement egress filtering and inspection for traffic routing to historical IP resolutions linked to malicious domain communication.

### Draft YARA Rules Syntax

The following YARA rules are engineered to detect malicious binaries associated with the communicating infrastructure identified in this dataset:

```yara
rule Detect_Academic_Infrastructure_Communicating_Malware {
    meta:
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        description = "Detects malicious executable payloads observed communicating with gyc.ac.uk infrastructure"
        reference = "GTI Analysis Report"
        hash1 = "436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c"
        hash2 = "ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc"
    strings:
        $domain1 = "gyc.ac.uk" ascii wide nocase
        $file_name1 = "drop/32748c6078a701c6b28e8fb7690" ascii wide
        $file_name2 = "tYvXXDcUjknMvR" ascii wide
    condition:
        uint16(0) == 0x5A4D and (any of ($domain1, $file_name1, $file_name2))
}
```

### Network Blocklist Candidates

#### Malicious File Hashes (File Objects)
* [drop/32748c6078a701c6b28e8fb7690 (436217cd2954...)](https://www.virustotal.com/gui/file/436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c)
* [tYvXXDcUjknMvR (ac0b206a7879...)](https://www.virustotal.com/gui/file/ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc)

#### Flagged / Suspicious URLs
* [https://proportal.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/e3026ea53fc062aedc3f96d0d2a0c6845fcd8d6ecbd222e407afbf560511cf84)

#### Resolved IP Addresses (Monitoring/Blocklist Candidates)
* [95.131.67.54](https://www.virustotal.com/gui/ip-address/95.131.67.54) (Historical resolution for [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk))
* [212.48.89.69](https://www.virustotal.com/gui/ip-address/212.48.89.69) (Historical resolution for [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk))
* [212.219.118.115](https://www.virustotal.com/gui/ip-address/212.219.118.115) (Historical resolution for [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk))
* [151.101.2.159](https://www.virustotal.com/gui/ip-address/151.101.2.159) (Shared IP between [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) and [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk))
* [138.68.168.7](https://www.virustotal.com/gui/ip-address/138.68.168.7) (Shared IP between [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) and [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk))
* [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) (Shared IP between [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) and [lowestoft.ac.uk](https://www.virustotal.com/gui/domain/lowestoft.ac.uk))
* [212.219.142.179](https://www.virustotal.com/gui/ip-address/212.219.142.179) (Historical resolution for [lowestoft.ac.uk](https://www.virustotal.com/gui/domain/lowestoft.ac.uk))
* [77.72.5.243](https://www.virustotal.com/gui/ip-address/77.72.5.243) (Historical resolution for [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk))
* [144.208.75.6](https://www.virustotal.com/gui/ip-address/144.208.75.6) (Historical resolution for [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk))

---

## IV. Key Threats Identified

### High / Critical Severity Threats

#### 1. Binary Payload: [drop/32748c6078a701c6b28e8fb7690 (436217cd2954...)](https://www.virustotal.com/gui/file/436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c)
* **Detection Verdict**: **62/77 Security Vendors Flagged Malicious**
* **Communicating Domain Target**: [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk)
* **Threat Assessment**: High critical risk. This binary exhibits high vendor consensus as a malicious drop/loader file establishing direct outbound communication to the target domain [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk).

#### 2. Binary Payload: [tYvXXDcUjknMvR (ac0b206a7879...)](https://www.virustotal.com/gui/file/ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc)
* **Detection Verdict**: **47/77 Security Vendors Flagged Malicious**
* **Communicating Domain Target**: [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk)
* **Threat Assessment**: High severity risk. Represents a malicious binary payload designed to interface directly with target network infrastructure.

### Low / Medium Severity Threats

#### 1. Flagged Resource URL: [https://proportal.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/e3026ea53fc062aedc3f96d0d2a0c6845fcd8d6ecbd222e407afbf560511cf84)
* **Detection Verdict**: **1/92 Security Vendors Flagged Malicious**
* **Parent Domain**: [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk)
* **Threat Assessment**: Low/Medium suspicious rating. Requires internal review to ensure the web portal host has not been compromised or leveraged for low-volume phishing.

---

## V. Undetected/Benign Observations

### Primary Target Assessment

All primary target domains evaluated yielded zero direct security vendor engine detections across 91 scanners:
* [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)
* [eceta.ac.uk](https://www.virustotal.com/gui/domain/eceta.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)
* [gtyarmouthcoll.ac.uk](https://www.virustotal.com/gui/domain/gtyarmouthcoll.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)
* [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)
* [lowestoft.ac.uk](https://www.virustotal.com/gui/domain/lowestoft.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)
* [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)
* [lowestoftsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsixthformcollege.ac.uk) (0/91, Assessment Verdict: UNDETECTED, Severity: NONE)

### Clean Associated URLs
The following web resources returned completely clean security assessments across vendor engines:
* [https://www.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/c92f3e82ffb26c853d04b07a087c45e085dc0d81eccfc4970cca4a507c4aba41) (0/92)
* [https://eastcoast.ac.uk/](https://www.virustotal.com/gui/url/402d16547d5063cbc879d967440fd904be60e512bd984dabb125073fdf40bdb0) (0/92)
* [http://www.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/b86e694742d2322ee2859a88c7a8a860f8e137abaeac453d2984269b7c447c81) (0/93)
* [http://eastcoast.ac.uk/](https://www.virustotal.com/gui/url/81a0758131d139ce0904d465c0063225377ecf2266dab08d4f63b27fc6ad6b19) (0/92)
* [https://moodle.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/3840a309efadb238d92cfd998195bc3c1353db42787d5c9571ac37b9f4f7857a) (0/95)
* [http://gyc.ac.uk/](https://www.virustotal.com/gui/url/61a68bf706e12369210bf277a8ffe3edbce3260844fc286db175645698a3835a) (0/92)
* [https://gyc.ac.uk/](https://www.virustotal.com/gui/url/0ef9685f7344b7b072b6ed295062fa9cecb2a466d27ab74f39cf8beebecae7c4) (0/92)
* [http://www.lowestoft.ac.uk/](https://www.virustotal.com/gui/url/52dbd2b2f6098fd67d09c3d10ba94bac92bcf1cbbdd86109fadad17db089f7db) (0/97)
* [https://www.lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/0d711185fe69b03ae9d3f82bdfcabfcf9d07094369f97789869eb157868c60b2) (0/92)
* [http://www.lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/17b53479310a32fc571cf90bdfbf3021f187cda28ff1eedd6c4971f5d954c9fa) (0/97)
* [http://lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/b22709a2f36f81182ae3fa250040debdb2614bdbb3868e3f8b6ba38a53ed831f) (0/96)
* [https://lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/2457b27fcef9ed7a85c2d57fa3db3a6b9db4e960f0ca59619c8a6b7247493451) (0/79)

### Operational Subdomain Structure Analysis
Numerous subdomains associated with institutional operations show normal educational configuration patterns:
* **Learning Portals & Student Systems**: [moodle.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/moodle.eastcoast.ac.uk), [elearning.gyc.ac.uk](https://www.virustotal.com/gui/domain/elearning.gyc.ac.uk), [moodle.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/moodle.lowestoft.ac.uk), [vle.gyc.ac.uk](https://www.virustotal.com/gui/domain/vle.gyc.ac.uk), [students.gyc.ac.uk](https://www.virustotal.com/gui/domain/students.gyc.ac.uk), [student.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/student.lowestoft.ac.uk).
* **Administrative & Student Services**: [proportal.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/proportal.eastcoast.ac.uk), [promonitor.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/promonitor.eastcoast.ac.uk), [apply.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/apply.eastcoast.ac.uk), [studentfinanceportal.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/studentfinanceportal.eastcoast.ac.uk), [ipay.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/ipay.eastcoast.ac.uk), [facilitieshelpdesk.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/facilitieshelpdesk.eastcoast.ac.uk), [itsupporthelpdesk.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/itsupporthelpdesk.eastcoast.ac.uk), [helpdesk.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.eastcoast.ac.uk), [library.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/library.eastcoast.ac.uk), [imark.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/imark.eastcoast.ac.uk), [asset.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/asset.eastcoast.ac.uk), [ebsonewebservices-live.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-live.eastcoast.ac.uk), [cloud.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/cloud.eastcoast.ac.uk), [promonitor.gyc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.gyc.ac.uk), [proportal.gyc.ac.uk](https://www.virustotal.com/gui/domain/proportal.gyc.ac.uk), [services.gyc.ac.uk](https://www.virustotal.com/gui/domain/services.gyc.ac.uk), [catalogue.gyc.ac.uk](https://www.virustotal.com/gui/domain/catalogue.gyc.ac.uk), [intranet.gyc.ac.uk](https://www.virustotal.com/gui/domain/intranet.gyc.ac.uk), [library.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/library.lowestoft.ac.uk), [enterpriseregistration.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.lowestoft.ac.uk), [home.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/home.lowestoft.ac.uk), [apply.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.lowestoftsfc.ac.uk), [applyonline.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/applyonline.lowestoftsfc.ac.uk), [clickview.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/clickview.lowestoftsfc.ac.uk), [dashboard.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/dashboard.lowestoftsfc.ac.uk), [parents.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/parents.lowestoftsfc.ac.uk).
* **Identity & Gateway Infrastructure**: [adfs.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/adfs.lowestoft.ac.uk), [sso.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/sso.lowestoft.ac.uk), [vpn.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/vpn.lowestoft.ac.uk), [vdi.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/vdi.lowestoft.ac.uk), [gateway.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/gateway.lowestoft.ac.uk), [secure.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/secure.lowestoft.ac.uk), [autodiscover.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lowestoft.ac.uk), [adfs.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lowestoftsfc.ac.uk), [sslvpn.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.lowestoftsfc.ac.uk).
* **Communication & Collaboration**: [mail.gyc.ac.uk](https://www.virustotal.com/gui/domain/mail.gyc.ac.uk), [office365.gyc.ac.uk](https://www.virustotal.com/gui/domain/office365.gyc.ac.uk), [sip.gyc.ac.uk](https://www.virustotal.com/gui/domain/sip.gyc.ac.uk), [www.gyc.ac.uk](https://www.virustotal.com/gui/domain/www.gyc.ac.uk), [mail.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/mail.lowestoft.ac.uk), [sip.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/sip.lowestoft.ac.uk), [www.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/www.lowestoft.ac.uk), [mail.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/mail.lowestoftsfc.ac.uk), [sip.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.lowestoftsfc.ac.uk), [webconf.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/webconf.lowestoftsfc.ac.uk), [lyncexws.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lyncexws.lowestoftsfc.ac.uk), [dialin.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/dialin.lowestoftsfc.ac.uk), [lyncdiscover.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.lowestoftsfc.ac.uk), [meet.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/meet.lowestoftsfc.ac.uk), [ftp.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/ftp.lowestoftsfc.ac.uk).

These services support daily operational tasks and show no direct engine detections; however, critical authentication gateways (ADFS, SSO, VPN endpoints) remain high-value targets requiring persistent access controls and MFA protections.

---

## Target (DOMAIN): [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://proportal.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/e3026ea53fc062aedc3f96d0d2a0c6845fcd8d6ecbd222e407afbf560511cf84) *(Verdict: 1/92 malicious)*
  - [https://www.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/c92f3e82ffb26c853d04b07a087c45e085dc0d81eccfc4970cca4a507c4aba41) *(Verdict: 0/92 malicious)*
  - [https://eastcoast.ac.uk/](https://www.virustotal.com/gui/url/402d16547d5063cbc879d967440fd904be60e512bd984dabb125073fdf40bdb0) *(Verdict: 0/92 malicious)*
  - [http://www.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/b86e694742d2322ee2859a88c7a8a860f8e137abaeac453d2984269b7c447c81) *(Verdict: 0/93 malicious)*
  - [http://eastcoast.ac.uk/](https://www.virustotal.com/gui/url/81a0758131d139ce0904d465c0063225377ecf2266dab08d4f63b27fc6ad6b19) *(Verdict: 0/92 malicious)*
  - [https://moodle.eastcoast.ac.uk/](https://www.virustotal.com/gui/url/3840a309efadb238d92cfd998195bc3c1353db42787d5c9571ac37b9f4f7857a) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.2.159](https://www.virustotal.com/gui/ip-address/151.101.2.159) *(Date: 2022-08-10)*
  - [138.68.168.7](https://www.virustotal.com/gui/ip-address/138.68.168.7) *(Date: 2021-04-06)*
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-08-15)*
- **Subdomains**:
  - [imark.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/imark.eastcoast.ac.uk)
  - [ebsonewebservices-live.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-live.eastcoast.ac.uk)
  - [asset.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/asset.eastcoast.ac.uk)
  - [apply.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/apply.eastcoast.ac.uk)
  - [promonitor.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/promonitor.eastcoast.ac.uk)
  - [ipay.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/ipay.eastcoast.ac.uk)
  - [proportal.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/proportal.eastcoast.ac.uk)
  - [studentfinanceportal.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/studentfinanceportal.eastcoast.ac.uk)
  - [facilitieshelpdesk.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/facilitieshelpdesk.eastcoast.ac.uk)
  - [eastcoast.ac.uk](https://www.virustotal.com/gui/domain/eastcoast.ac.uk)
  - [itsupporthelpdesk.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/itsupporthelpdesk.eastcoast.ac.uk)
  - [moodle.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/moodle.eastcoast.ac.uk)
  - [library.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/library.eastcoast.ac.uk)
  - [cloud.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/cloud.eastcoast.ac.uk)
  - [helpdesk.eastcoast.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.eastcoast.ac.uk)
---
## Target (DOMAIN): [eceta.ac.uk](https://www.virustotal.com/gui/domain/eceta.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gtyarmouthcoll.ac.uk](https://www.virustotal.com/gui/domain/gtyarmouthcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gyc.ac.uk](https://www.virustotal.com/gui/domain/gyc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://gyc.ac.uk/](https://www.virustotal.com/gui/url/61a68bf706e12369210bf277a8ffe3edbce3260844fc286db175645698a3835a) *(Verdict: 0/92 malicious)*
  - [https://gyc.ac.uk/](https://www.virustotal.com/gui/url/0ef9685f7344b7b072b6ed295062fa9cecb2a466d27ab74f39cf8beebecae7c4) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/32748c6078a701c6b28e8fb7690 (436217cd2954...)](https://www.virustotal.com/gui/file/436217cd2954e160bc8bcfd8a015f0e93051d22f63280f1656e967b7ea1a455c) *(Verdict: 62/77 malicious)*
  - [tYvXXDcUjknMvR (ac0b206a7879...)](https://www.virustotal.com/gui/file/ac0b206a7879c1894d2b6887e1db5bada7abe9b9429fe413973c59e5fbc3d2fc) *(Verdict: 47/77 malicious)*
- **IP / Domain Resolutions**:
  - [95.131.67.54](https://www.virustotal.com/gui/ip-address/95.131.67.54) *(Date: 2016-10-15)*
  - [212.48.89.69](https://www.virustotal.com/gui/ip-address/212.48.89.69) *(Date: 2015-09-18)*
  - [212.219.118.115](https://www.virustotal.com/gui/ip-address/212.219.118.115) *(Date: 2015-03-08)*
- **Subdomains**:
  - [sip.gyc.ac.uk](https://www.virustotal.com/gui/domain/sip.gyc.ac.uk)
  - [elearning.gyc.ac.uk](https://www.virustotal.com/gui/domain/elearning.gyc.ac.uk)
  - [intranet.gyc.ac.uk](https://www.virustotal.com/gui/domain/intranet.gyc.ac.uk)
  - [mail.gyc.ac.uk](https://www.virustotal.com/gui/domain/mail.gyc.ac.uk)
  - [office365.gyc.ac.uk](https://www.virustotal.com/gui/domain/office365.gyc.ac.uk)
  - [promonitor.gyc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.gyc.ac.uk)
  - [proportal.gyc.ac.uk](https://www.virustotal.com/gui/domain/proportal.gyc.ac.uk)
  - [services.gyc.ac.uk](https://www.virustotal.com/gui/domain/services.gyc.ac.uk)
  - [students.gyc.ac.uk](https://www.virustotal.com/gui/domain/students.gyc.ac.uk)
  - [vle.gyc.ac.uk](https://www.virustotal.com/gui/domain/vle.gyc.ac.uk)
  - [www.gyc.ac.uk](https://www.virustotal.com/gui/domain/www.gyc.ac.uk)
  - [catalogue.gyc.ac.uk](https://www.virustotal.com/gui/domain/catalogue.gyc.ac.uk)
---
## Target (DOMAIN): [lowestoft.ac.uk](https://www.virustotal.com/gui/domain/lowestoft.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.lowestoft.ac.uk/](https://www.virustotal.com/gui/url/52dbd2b2f6098fd67d09c3d10ba94bac92bcf1cbbdd86109fadad17db089f7db) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [174.129.25.170](https://www.virustotal.com/gui/ip-address/174.129.25.170) *(Date: 2019-09-09)*
  - [212.219.142.179](https://www.virustotal.com/gui/ip-address/212.219.142.179) *(Date: 2015-06-19)*
- **Subdomains**:
  - [enterpriseregistration.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.lowestoft.ac.uk)
  - [vdi.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/vdi.lowestoft.ac.uk)
  - [sip.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/sip.lowestoft.ac.uk)
  - [gateway.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/gateway.lowestoft.ac.uk)
  - [secure.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/secure.lowestoft.ac.uk)
  - [autodiscover.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lowestoft.ac.uk)
  - [home.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/home.lowestoft.ac.uk)
  - [mail.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/mail.lowestoft.ac.uk)
  - [adfs.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/adfs.lowestoft.ac.uk)
  - [library.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/library.lowestoft.ac.uk)
  - [moodle.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/moodle.lowestoft.ac.uk)
  - [sso.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/sso.lowestoft.ac.uk)
  - [student.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/student.lowestoft.ac.uk)
  - [vpn.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/vpn.lowestoft.ac.uk)
  - [www.lowestoft.ac.uk](https://www.virustotal.com/gui/domain/www.lowestoft.ac.uk)
---
## Target (DOMAIN): [lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/0d711185fe69b03ae9d3f82bdfcabfcf9d07094369f97789869eb157868c60b2) *(Verdict: 0/92 malicious)*
  - [http://www.lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/17b53479310a32fc571cf90bdfbf3021f187cda28ff1eedd6c4971f5d954c9fa) *(Verdict: 0/97 malicious)*
  - [http://lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/b22709a2f36f81182ae3fa250040debdb2614bdbb3868e3f8b6ba38a53ed831f) *(Verdict: 0/96 malicious)*
  - [https://lowestoftsfc.ac.uk/](https://www.virustotal.com/gui/url/2457b27fcef9ed7a85c2d57fa3db3a6b9db4e960f0ca59619c8a6b7247493451) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [151.101.2.159](https://www.virustotal.com/gui/ip-address/151.101.2.159) *(Date: 2022-08-01)*
  - [138.68.168.7](https://www.virustotal.com/gui/ip-address/138.68.168.7) *(Date: 2019-11-29)*
  - [77.72.5.243](https://www.virustotal.com/gui/ip-address/77.72.5.243) *(Date: 2019-08-29)*
  - [144.208.75.6](https://www.virustotal.com/gui/ip-address/144.208.75.6) *(Date: 2018-07-13)*
- **Subdomains**:
  - [apply.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/apply.lowestoftsfc.ac.uk)
  - [sip.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/sip.lowestoftsfc.ac.uk)
  - [webconf.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/webconf.lowestoftsfc.ac.uk)
  - [lyncexws.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lyncexws.lowestoftsfc.ac.uk)
  - [dialin.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/dialin.lowestoftsfc.ac.uk)
  - [lyncdiscover.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.lowestoftsfc.ac.uk)
  - [meet.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/meet.lowestoftsfc.ac.uk)
  - [ftp.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/ftp.lowestoftsfc.ac.uk)
  - [adfs.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/adfs.lowestoftsfc.ac.uk)
  - [applyonline.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/applyonline.lowestoftsfc.ac.uk)
  - [clickview.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/clickview.lowestoftsfc.ac.uk)
  - [dashboard.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/dashboard.lowestoftsfc.ac.uk)
  - [mail.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/mail.lowestoftsfc.ac.uk)
  - [sslvpn.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/sslvpn.lowestoftsfc.ac.uk)
  - [parents.lowestoftsfc.ac.uk](https://www.virustotal.com/gui/domain/parents.lowestoftsfc.ac.uk)
---
## Target (DOMAIN): [lowestoftsixthformcollege.ac.uk](https://www.virustotal.com/gui/domain/lowestoftsixthformcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---