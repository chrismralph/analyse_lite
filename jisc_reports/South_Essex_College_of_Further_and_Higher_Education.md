# GTI Analysis Report
Generated on: 2026-07-31 13:35:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Landscape Analysis

## I. Executive Summary

This executive risk report provides a comprehensive analysis of threat intelligence telemetry targeting academic infrastructure associated with South Essex College and affiliated educational entities. The scope of evaluation encompasses 18 primary domains, including [basildon.ac.uk](https://www.virustotal.com/gui/domain/basildon.ac.uk), [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk), [procat.ac.uk](https://www.virustotal.com/gui/domain/procat.ac.uk), [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk), [southessex.ac.uk](https://www.virustotal.com/gui/domain/southessex.ac.uk), and several related web services.

While 100% of evaluated domain apexes returned a initial engine assessment verdict of **UNDETECTED** (0/91 security vendors flagging), deeper relational analysis reveals a critical security vulnerability: domain infrastructure abuse. Specifically, the domain [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk) exhibits active communication links to a confirmed high-severity malicious executable, [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917), which carries a severe vendor detection threshold of **58/78**.

The contrast between benign surface domain scores and underlying malicious communication highlights a common vector in academic threat profiles: legacy or secondary domains being leveraged by attackers for payload hosting, command-and-control (C2) callback infrastructure, or staging environments. Immediate containment, endpoint threat hunting, and infrastructure hygiene are required to mitigate potential lateral movement or persistent network intrusion.

---

## II. Threat Actors and Campaigns

### Threat Actor Profile & Attribution Analysis
While specific threat group attribution (e.g., APT or organized ransomware groups) is not explicitly tagged in the raw feed telemetry, the operational patterns observe techniques consistent with **Initial Access Brokers (IABs)** and **Commodity Malware Operators**. 

Academic institutions are prime targets for threat actors seeking low-friction entry points into regional networks, user credential harvesting, and compute resource hijacking. The presence of [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917) communicating directly with [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk) indicates one of two campaign scenarios:

1. **Infrastructure Compromise (Drive-By / C2 Staging)**: Adversaries compromised a legacy web server hosting [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk) to host or relay malware binaries. By abusing a legitimate educational domain (`.ac.uk`), threat actors bypass basic reputation-based perimeter filters.
2. **Targeted End-User Campaign**: The executable [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917) was delivered via spear-phishing or watering-hole tactics targeting institutional users, configured to beacon back to endpoints hosted on [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Isolation and Forensics**: Initiate emergency endpoint hunting for file hash `11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917` across all endpoints using EDR solutions. Isolate any device exhibiting presence or execution of [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917).
2. **Server Audit & Log Analysis**: Audit web server logs associated with [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk) for unauthorized file uploads, webshell deployment, or unusual HTTP POST/GET requests linking to [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917).
3. **DNS & Network Perimeter Hardening**: Implement internal DNS sinkholing and perimeter logging for high-risk IP resolutions associated with legacy domains.

### Draft YARA Detection Rules
The following YARA rule is designed for deployment across enterprise endpoint security controls and memory scanners to detect instances of the identified malicious binary.

```yara
rule Win_Malware_Avalon3_Compromise {
    meta:
        description = "Detects avalon3.exe binary linked to seecoll.ac.uk infrastructure compromise"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash1 = "11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917"
    strings:
        $magic = { 4D 5A }
        $s1 = "avalon3.exe" ascii wide fullword
    condition:
        $magic at 0 and filesize < 15MB and $s1
}
```

### Network Blocklist Candidates
The following network indicators should be evaluated for perimeter blocking and elevated SOC monitoring:

*   **Domains with Malicious File Associations**:
    *   [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk) (Flagged due to direct communication with malware sample [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917))
*   **IP Resolutions for Historical/Associated Tracking**:
    *   [213.246.100.60](https://www.virustotal.com/gui/ip-address/213.246.100.60) (Associated with [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk))
    *   [213.246.110.161](https://www.virustotal.com/gui/ip-address/213.246.110.161) (Associated with [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk))
    *   [139.59.179.176](https://www.virustotal.com/gui/ip-address/139.59.179.176) (Associated with [procat.ac.uk](https://www.virustotal.com/gui/domain/procat.ac.uk))
    *   [178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12) (Associated with [procat.ac.uk](https://www.virustotal.com/gui/domain/procat.ac.uk))
    *   [77.72.1.86](https://www.virustotal.com/gui/ip-address/77.72.1.86) (Associated with [thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/thelearningconsortium.ac.uk))

---

## IV. Key Threats Identified

### High/Critical Severity Threats

#### 1. File Identifier: [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917)
*   **Verdict**: **MALICIOUS** (58/78 Vendor Detections)
*   **Severity**: **CRITICAL**
*   **Infrastructure Connection**: Communicating directly with target domain [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk).
*   **Threat Analysis**: The high vendor detection ratio (58/78) indicates a well-known malicious binary, typically associated with trojanized tools, info-stealers, or backdoors. Its active link to [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk) poses severe risks of unauthorized network access, data exfiltration, or secondary payload delivery across the academic network.

---

## V. Undetected/Benign Observations

A significant portion of the analyzed infrastructure currently presents clean vendor evaluations. While no immediate malicious behavior was detected on these target domain apexes, understanding their operational layout is critical for mapping the total attack surface.

### Analyzed Target Domains (Verdict: UNDETECTED - 0/91 Vendors)
*   [basildon.ac.uk](https://www.virustotal.com/gui/domain/basildon.ac.uk)
*   [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk)
*   [procat.ac.uk](https://www.virustotal.com/gui/domain/procat.ac.uk)
*   [procatdigital.ac.uk](https://www.virustotal.com/gui/domain/procatdigital.ac.uk)
*   [procatstudent.ac.uk](https://www.virustotal.com/gui/domain/procatstudent.ac.uk)
*   [se-essex-college.ac.uk](https://www.virustotal.com/gui/domain/se-essex-college.ac.uk)
*   [seiot.ac.uk](https://www.virustotal.com/gui/domain/seiot.ac.uk)
*   [southeastessex.ac.uk](https://www.virustotal.com/gui/domain/southeastessex.ac.uk)
*   [southend.ac.uk](https://www.virustotal.com/gui/domain/southend.ac.uk)
*   [southendcollege.ac.uk](https://www.virustotal.com/gui/domain/southendcollege.ac.uk)
*   [southessex.ac.uk](https://www.virustotal.com/gui/domain/southessex.ac.uk)
*   [southessexcollege.ac.uk](https://www.virustotal.com/gui/domain/southessexcollege.ac.uk)
*   [thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/thelearningconsortium.ac.uk)
*   [thurrock.ac.uk](https://www.virustotal.com/gui/domain/thurrock.ac.uk)
*   [thurrockcampus.ac.uk](https://www.virustotal.com/gui/domain/thurrockcampus.ac.uk)
*   [tlcmoodle.ac.uk](https://www.virustotal.com/gui/domain/tlcmoodle.ac.uk)
*   [universitycentresouthend.ac.uk](https://www.virustotal.com/gui/domain/universitycentresouthend.ac.uk)
*   [universitycentrethurrock.ac.uk](https://www.virustotal.com/gui/domain/universitycentrethurrock.ac.uk)

### Infrastructure & Subdomain Analysis

1. **Legitimate Academic & Operational Services**:
   Telemetry indicates active operational subdomains supporting essential administrative and educational functions:
   * **Authentication & Mail Infrastructure**: [autodiscover.creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.creativeindustries.ac.uk), [smtps.procat.ac.uk](https://www.virustotal.com/gui/domain/smtps.procat.ac.uk), [mailsrv.procat.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.procat.ac.uk), [smtp1.procat.ac.uk](https://www.virustotal.com/gui/domain/smtp1.procat.ac.uk), [mx1.procat.ac.uk](https://www.virustotal.com/gui/domain/mx1.procat.ac.uk), [idp.southend.ac.uk](https://www.virustotal.com/gui/domain/idp.southend.ac.uk), [mail.se-essex-college.ac.uk](https://www.virustotal.com/gui/domain/mail.se-essex-college.ac.uk).
   * **Internal Portals & Remote Access**: [ras.southessex.ac.uk](https://www.virustotal.com/gui/domain/ras.southessex.ac.uk) (Remote Access Server), [onedrive.southessex.ac.uk](https://www.virustotal.com/gui/domain/onedrive.southessex.ac.uk), [https://papercut.southessex.ac.uk/](https://www.virustotal.com/gui/url/c1c32d9ab6c25b16ac0e52f49847b1fd78866b462cc8e1e20c429d040e330fad) (Print Management), [bksblive.southessex.ac.uk](https://www.virustotal.com/gui/domain/bksblive.southessex.ac.uk) (Learning Assessment Software).
   * **Library Services**: [0-library.southend.ac.uk](https://www.virustotal.com/gui/domain/0-library.southend.ac.uk), [library.southend.ac.uk](https://www.virustotal.com/gui/domain/library.southend.ac.uk), [accesslibrary.southessex.ac.uk](https://www.virustotal.com/gui/domain/accesslibrary.southessex.ac.uk), [elibrary.southessex.ac.uk](https://www.virustotal.com/gui/domain/elibrary.southessex.ac.uk).

2. **Clean Web Resources and URLs**:
   Evaluated web resources across [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk), [seiot.ac.uk](https://www.virustotal.com/gui/domain/seiot.ac.uk), [southend.ac.uk](https://www.virustotal.com/gui/domain/southend.ac.uk), and [southessex.ac.uk](https://www.virustotal.com/gui/domain/southessex.ac.uk) returned 0/71 to 0/98 malicious verdicts across security engines. Examples include legitimate organizational pages such as [https://creativeindustries.ac.uk/our-apprenticeships](https://www.virustotal.com/gui/url/94932da275f8f7a9ee88db8d6b0d90c4ff502df3fb1217f127c50e43906c90a2) (0/90) and [https://seiot.ac.uk/partner/south-essex-college/](https://www.virustotal.com/gui/url/d33b1702875e562d15760fbe74239f40e18490cd6aefcd5c29e025dad7082f06) (0/97).

3. **Hosting Infrastructure & IP Resolutions**:
   Target domains resolve across standard hosting and CDN ranges:
   * **Cloudflare Anycast IP Addresses**: [104.21.6.99](https://www.virustotal.com/gui/ip-address/104.21.6.99), [172.67.134.179](https://www.virustotal.com/gui/ip-address/172.67.134.179), [104.21.33.206](https://www.virustotal.com/gui/ip-address/104.21.33.206), [172.67.166.158](https://www.virustotal.com/gui/ip-address/172.67.166.158) (Associated with [universitycentresouthend.ac.uk](https://www.virustotal.com/gui/domain/universitycentresouthend.ac.uk) and [universitycentrethurrock.ac.uk](https://www.virustotal.com/gui/domain/universitycentrethurrock.ac.uk)).
   * **DigitalOcean & Linode Infrastructure**: [138.68.147.92](https://www.virustotal.com/gui/ip-address/138.68.147.92) ([seiot.ac.uk](https://www.virustotal.com/gui/domain/seiot.ac.uk)), [139.162.200.47](https://www.virustotal.com/gui/ip-address/139.162.200.47) ([creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk)).

---

## Target (DOMAIN): [basildon.ac.uk](https://www.virustotal.com/gui/domain/basildon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://creativeindustries.ac.uk/](https://www.virustotal.com/gui/url/01738cdf8d1024c82d786dc1731a07a948317a1a4efb9730a149fd12b87288b4) *(Verdict: 0/94 malicious)*
  - [https://creativeindustries.ac.uk/](https://www.virustotal.com/gui/url/9bc9791910286b337cbbddb25d4e98726ccd968d66a7cb5058ef5c2907fdb619) *(Verdict: 0/94 malicious)*
  - [https://creativeindustries.ac.uk/our-apprenticeships/live-event-technician-advanced](https://www.virustotal.com/gui/url/0ea3782a21cdcba09b26fe541637d4900606d25e03d43b6edbd20b5e123cd331) *(Verdict: 0/98 malicious)*
  - [https://creativeindustries.ac.uk/our-apprenticeships](https://www.virustotal.com/gui/url/94932da275f8f7a9ee88db8d6b0d90c4ff502df3fb1217f127c50e43906c90a2) *(Verdict: 0/90 malicious)*
  - [https://creativeindustries.ac.uk/about-the-national-college/our-world-class-venue/sound-stage](https://www.virustotal.com/gui/url/40657848dd4922e9d9d4cc53e03b0ca0e218f37af59b1fe957bf111795bac5cf) *(Verdict: 0/91 malicious)*
  - [https://creativeindustries.ac.uk/our-courses/the-creative-industry/careers](https://www.virustotal.com/gui/url/56555ac68d5e1e2df6262f3f23cb8f9b84b4ebe177e3aea141755f4f1b5dcc38) *(Verdict: 0/88 malicious)*
  - [https://creativeindustries.ac.uk/our-apprenticeships/help-for-redundant-apprentices](https://www.virustotal.com/gui/url/68ce1391ede2327e1633ebc1778d487ecceba6d7ed7e76c80423b371dd4d5475) *(Verdict: 0/92 malicious)*
  - [http://creativeindustries.ac.uk/uploads/files/NCCI-PROSPECTUS_2018-2019.web.pdf](https://www.virustotal.com/gui/url/f1633feaf1300cc99cd5094db4f657fb58cff882b1b60cf6a86456be5d600082) *(Verdict: 0/91 malicious)*
  - [http://creativeindustries.ac.uk/funding-information](https://www.virustotal.com/gui/url/dffbf0237c0ce23b04bb84c8a8820fda57aa2637b5333506cca97e988e52402d) *(Verdict: 0/88 malicious)*
  - [https://creativeindustries.ac.uk/about-the-national-college/jobs](https://www.virustotal.com/gui/url/994778c4076ec1e0bcff3fab90e1e5e0f2fc5f9f44eeef6f3274d491321d41b5) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [213.246.100.60](https://www.virustotal.com/gui/ip-address/213.246.100.60) *(Date: 2024-07-03)*
  - [213.246.110.161](https://www.virustotal.com/gui/ip-address/213.246.110.161) *(Date: 2019-09-12)*
  - [139.162.200.47](https://www.virustotal.com/gui/ip-address/139.162.200.47) *(Date: 2018-09-29)*
  - [83.223.106.11](https://www.virustotal.com/gui/ip-address/83.223.106.11) *(Date: 2016-11-23)*
- **Subdomains**:
  - [autodiscover.creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.creativeindustries.ac.uk)
  - [www.creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/www.creativeindustries.ac.uk)
  - [creativeindustries.ac.uk](https://www.virustotal.com/gui/domain/creativeindustries.ac.uk)
---
## Target (DOMAIN): [procat.ac.uk](https://www.virustotal.com/gui/domain/procat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://procat.ac.uk/](https://www.virustotal.com/gui/url/6234f00c64821997e7ec5ab74cc12a71085a0e19727151b9d1023f985326a8d1) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [139.59.179.176](https://www.virustotal.com/gui/ip-address/139.59.179.176) *(Date: 2019-08-15)*
  - [178.17.36.12](https://www.virustotal.com/gui/ip-address/178.17.36.12) *(Date: 2019-07-31)*
  - [178.17.36.82](https://www.virustotal.com/gui/ip-address/178.17.36.82) *(Date: 2018-11-05)*
- **Subdomains**:
  - [smtps.procat.ac.uk](https://www.virustotal.com/gui/domain/smtps.procat.ac.uk)
  - [mailsrv.procat.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.procat.ac.uk)
  - [smtp1.procat.ac.uk](https://www.virustotal.com/gui/domain/smtp1.procat.ac.uk)
  - [mx1.procat.ac.uk](https://www.virustotal.com/gui/domain/mx1.procat.ac.uk)
  - [mxs.procat.ac.uk](https://www.virustotal.com/gui/domain/mxs.procat.ac.uk)
  - [mail8.procat.ac.uk](https://www.virustotal.com/gui/domain/mail8.procat.ac.uk)
  - [mail01.procat.ac.uk](https://www.virustotal.com/gui/domain/mail01.procat.ac.uk)
  - [mailserver.procat.ac.uk](https://www.virustotal.com/gui/domain/mailserver.procat.ac.uk)
  - [mail11.procat.ac.uk](https://www.virustotal.com/gui/domain/mail11.procat.ac.uk)
  - [mail2.procat.ac.uk](https://www.virustotal.com/gui/domain/mail2.procat.ac.uk)
  - [ns2.procat.ac.uk](https://www.virustotal.com/gui/domain/ns2.procat.ac.uk)
  - [mailx.procat.ac.uk](https://www.virustotal.com/gui/domain/mailx.procat.ac.uk)
  - [mail02.procat.ac.uk](https://www.virustotal.com/gui/domain/mail02.procat.ac.uk)
  - [pop3.procat.ac.uk](https://www.virustotal.com/gui/domain/pop3.procat.ac.uk)
  - [mx.procat.ac.uk](https://www.virustotal.com/gui/domain/mx.procat.ac.uk)
---
## Target (DOMAIN): [procatdigital.ac.uk](https://www.virustotal.com/gui/domain/procatdigital.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [procatstudent.ac.uk](https://www.virustotal.com/gui/domain/procatstudent.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [se-essex-college.ac.uk](https://www.virustotal.com/gui/domain/se-essex-college.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.se-essex-college.ac.uk](https://www.virustotal.com/gui/domain/www.se-essex-college.ac.uk)
  - [mail.se-essex-college.ac.uk](https://www.virustotal.com/gui/domain/mail.se-essex-college.ac.uk)
---
## Target (DOMAIN): [seecoll.ac.uk](https://www.virustotal.com/gui/domain/seecoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [avalon3.exe (11431f8905f3...)](https://www.virustotal.com/gui/file/11431f8905f35ad9773addd40cd5a7b69cd740d6744d043d16d9e2114fe48917) *(Verdict: 58/78 malicious)*
- **Subdomains**:
  - [www.seecoll.ac.uk](https://www.virustotal.com/gui/domain/www.seecoll.ac.uk)
---
## Target (DOMAIN): [seiot.ac.uk](https://www.virustotal.com/gui/domain/seiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://seiot.ac.uk/](https://www.virustotal.com/gui/url/f9362ff6ec82b8d2af4ae656c0723eeaa310cbfe56acd05c500e91b1ad888f68) *(Verdict: 0/98 malicious)*
  - [https://seiot.ac.uk/partner/south-essex-college/](https://www.virustotal.com/gui/url/d33b1702875e562d15760fbe74239f40e18490cd6aefcd5c29e025dad7082f06) *(Verdict: 0/97 malicious)*
  - [https://seiot.ac.uk/partner/chelmsford-college/](https://www.virustotal.com/gui/url/bac1f76ec4fea55f319432a8002add0b115c0823314cd5b109401a50bb358ffb) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [138.68.147.92](https://www.virustotal.com/gui/ip-address/138.68.147.92) *(Date: 2022-11-21)*
- **Subdomains**:
  - [www.seiot.ac.uk](https://www.virustotal.com/gui/domain/www.seiot.ac.uk)
---
## Target (DOMAIN): [southeastessex.ac.uk](https://www.virustotal.com/gui/domain/southeastessex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [southend.ac.uk](https://www.virustotal.com/gui/domain/southend.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://southend.ac.uk/](https://www.virustotal.com/gui/url/dba047f98c3be8b5aed1e7c7cea1dddecc9f7c15f5b6ba692dac13ca5a55f51d) *(Verdict: 0/95 malicious)*
- **Subdomains**:
  - [idp.southend.ac.uk](https://www.virustotal.com/gui/domain/idp.southend.ac.uk)
  - [ilsapps.southend.ac.uk](https://www.virustotal.com/gui/domain/ilsapps.southend.ac.uk)
  - [0-library.southend.ac.uk](https://www.virustotal.com/gui/domain/0-library.southend.ac.uk)
  - [teleworker-1.southend.ac.uk](https://www.virustotal.com/gui/domain/teleworker-1.southend.ac.uk)
  - [library.southend.ac.uk](https://www.virustotal.com/gui/domain/library.southend.ac.uk)
  - [ichat.southend.ac.uk](https://www.virustotal.com/gui/domain/ichat.southend.ac.uk)
  - [projects.southend.ac.uk](https://www.virustotal.com/gui/domain/projects.southend.ac.uk)
  - [ibseec-3.southend.ac.uk](https://www.virustotal.com/gui/domain/ibseec-3.southend.ac.uk)
  - [www.southend.ac.uk](https://www.virustotal.com/gui/domain/www.southend.ac.uk)
---
## Target (DOMAIN): [southendcollege.ac.uk](https://www.virustotal.com/gui/domain/southendcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [southessex.ac.uk](https://www.virustotal.com/gui/domain/southessex.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://southessex.ac.uk/](https://www.virustotal.com/gui/url/c8afac1a6593a2a633b5460c4b8922a4d1f5b810f56e26a13020643c2b5c993b) *(Verdict: 0/92 malicious)*
  - [https://www.southessex.ac.uk/](https://www.virustotal.com/gui/url/2b808c6754bff859b4df9747739b39e21e7b599d554e4d4881d4ab9aad7b514d) *(Verdict: 0/92 malicious)*
  - [http://southessex.ac.uk/](https://www.virustotal.com/gui/url/083c47710202bfc08afb2bc710ba2cf85afd595a68923d5f4c010f16c0a2589e) *(Verdict: 0/92 malicious)*
  - [http://www.southessex.ac.uk/](https://www.virustotal.com/gui/url/33c42c7e9ae9fc65fe31b92ef66d8c2c20ef452fecb6cc0706f398a99acc2925) *(Verdict: 0/97 malicious)*
  - [http://onedrive.southessex.ac.uk/](https://www.virustotal.com/gui/url/19e9361ecd34fe184ee8c99622cb894bcc39f2c634c0193b67af266890e36ac5) *(Verdict: 0/98 malicious)*
  - [https://papercut.southessex.ac.uk/](https://www.virustotal.com/gui/url/c1c32d9ab6c25b16ac0e52f49847b1fd78866b462cc8e1e20c429d040e330fad) *(Verdict: 0/98 malicious)*
  - [https://southessex.ac.uk/corporate-and-management/job-vacancies](https://www.virustotal.com/gui/url/886b9dc19855b064fd2674447cf547653921ccafa2307d676af0ac1f1fea7d22) *(Verdict: 0/71 malicious)*
  - [https://southessex.ac.uk/sites/default/files/downloads/Remote%20Resources_v1_5.pdf](https://www.virustotal.com/gui/url/f94b9a9bb15ca81dc801365abd40c80e8dadf8592911dbc918ca55d90210cba6) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [104.25.242.21](https://www.virustotal.com/gui/ip-address/104.25.242.21) *(Date: 2019-12-04)*
  - [162.13.209.30](https://www.virustotal.com/gui/ip-address/162.13.209.30) *(Date: 2015-03-14)*
- **Subdomains**:
  - [lr-ns.southessex.ac.uk](https://www.virustotal.com/gui/domain/lr-ns.southessex.ac.uk)
  - [bksblive.southessex.ac.uk](https://www.virustotal.com/gui/domain/bksblive.southessex.ac.uk)
  - [bksb.southessex.ac.uk](https://www.virustotal.com/gui/domain/bksb.southessex.ac.uk)
  - [th-ns.southessex.ac.uk](https://www.virustotal.com/gui/domain/th-ns.southessex.ac.uk)
  - [knowledgeflowgov.southessex.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflowgov.southessex.ac.uk)
  - [knowledgeflow.southessex.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.southessex.ac.uk)
  - [ras.southessex.ac.uk](https://www.virustotal.com/gui/domain/ras.southessex.ac.uk)
  - [sbc2.southessex.ac.uk](https://www.virustotal.com/gui/domain/sbc2.southessex.ac.uk)
  - [sbc1.southessex.ac.uk](https://www.virustotal.com/gui/domain/sbc1.southessex.ac.uk)
  - [extwebapi2019.southessex.ac.uk](https://www.virustotal.com/gui/domain/extwebapi2019.southessex.ac.uk)
  - [extwebapi2019test.southessex.ac.uk](https://www.virustotal.com/gui/domain/extwebapi2019test.southessex.ac.uk)
  - [accesslibrary.southessex.ac.uk](https://www.virustotal.com/gui/domain/accesslibrary.southessex.ac.uk)
  - [elibrary.southessex.ac.uk](https://www.virustotal.com/gui/domain/elibrary.southessex.ac.uk)
  - [onedrive.southessex.ac.uk](https://www.virustotal.com/gui/domain/onedrive.southessex.ac.uk)
  - [sherlockaccess.southessex.ac.uk](https://www.virustotal.com/gui/domain/sherlockaccess.southessex.ac.uk)
---
## Target (DOMAIN): [southessexcollege.ac.uk](https://www.virustotal.com/gui/domain/southessexcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/thelearningconsortium.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://thelearningconsortium.ac.uk/](https://www.virustotal.com/gui/url/1ebbdd2729da6de75a9ddbcf971c67836b7f42790047cdf518dd7f4a9f83493e) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [77.72.1.86](https://www.virustotal.com/gui/ip-address/77.72.1.86) *(Date: 2019-10-18)*
  - [217.199.187.73](https://www.virustotal.com/gui/ip-address/217.199.187.73) *(Date: 2018-05-03)*
- **Subdomains**:
  - [1803507292045276433.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/1803507292045276433.thelearningconsortium.ac.uk)
  - [4484500454076433445.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/4484500454076433445.thelearningconsortium.ac.uk)
  - [3256506602658330429.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/3256506602658330429.thelearningconsortium.ac.uk)
  - [webdisk.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/webdisk.thelearningconsortium.ac.uk)
  - [www.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/www.thelearningconsortium.ac.uk)
  - [webmail.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/webmail.thelearningconsortium.ac.uk)
  - [cpanel.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/cpanel.thelearningconsortium.ac.uk)
  - [mail.thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/mail.thelearningconsortium.ac.uk)
  - [thelearningconsortium.ac.uk](https://www.virustotal.com/gui/domain/thelearningconsortium.ac.uk)
---
## Target (DOMAIN): [thurrock.ac.uk](https://www.virustotal.com/gui/domain/thurrock.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [thurrockcampus.ac.uk](https://www.virustotal.com/gui/domain/thurrockcampus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [tlcmoodle.ac.uk](https://www.virustotal.com/gui/domain/tlcmoodle.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [universitycentresouthend.ac.uk](https://www.virustotal.com/gui/domain/universitycentresouthend.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.6.99](https://www.virustotal.com/gui/ip-address/104.21.6.99) *(Date: 2021-07-12)*
  - [172.67.134.179](https://www.virustotal.com/gui/ip-address/172.67.134.179) *(Date: 2020-08-12)*
  - [104.28.12.107](https://www.virustotal.com/gui/ip-address/104.28.12.107) *(Date: 2019-11-28)*
  - [104.28.13.107](https://www.virustotal.com/gui/ip-address/104.28.13.107) *(Date: 2019-11-28)*
---
## Target (DOMAIN): [universitycentrethurrock.ac.uk](https://www.virustotal.com/gui/domain/universitycentrethurrock.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.33.206](https://www.virustotal.com/gui/ip-address/104.21.33.206) *(Date: 2021-07-07)*
  - [172.67.166.158](https://www.virustotal.com/gui/ip-address/172.67.166.158) *(Date: 2020-08-07)*
  - [104.18.46.222](https://www.virustotal.com/gui/ip-address/104.18.46.222) *(Date: 2019-12-07)*
  - [104.18.47.222](https://www.virustotal.com/gui/ip-address/104.18.47.222) *(Date: 2019-12-07)*
---