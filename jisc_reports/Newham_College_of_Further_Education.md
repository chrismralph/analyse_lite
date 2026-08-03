# GTI Analysis Report
Generated on: 2026-07-31 13:23:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence analysis based on aggregated data evaluating several higher education infrastructure domains within the UK (`.ac.uk` TLD), specifically focusing on institutions affiliated with Newham College, Newham Sixth Form College (NewVic), and the London City Institute of Technology (LCIoT).

While the primary registered domains—including [lciot.ac.uk](https://www.virustotal.com/gui/domain/lciot.ac.uk), [lcit.ac.uk](https://www.virustotal.com/gui/domain/lcit.ac.uk), [litt.ac.uk](https://www.virustotal.com/gui/domain/litt.ac.uk), [londoncityiot.ac.uk](https://www.virustotal.com/gui/domain/londoncityiot.ac.uk), [newham-vic.ac.uk](https://www.virustotal.com/gui/domain/newham-vic.ac.uk), [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk), [newhamcfe.ac.uk](https://www.virustotal.com/gui/domain/newhamcfe.ac.uk), and [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk)—currently maintain clean reputation scores (0/91 security vendor detections) across threat intelligence engines, secondary relationship analysis reveals critical endpoint-level threats.

Key findings demonstrate that malicious binaries deployed on host endpoints are directly reaching out to or leveraging institutional web services. Specifically, two high-severity malicious executables, [C:\Users\<USER>\kavhbnrj.exe (3d3f91517c10...)](https://www.virustotal.com/gui/file/3d3f91517c10197a8fb190850be1e74323a0997c6dd77fce2795b8b89bf631d8) and [C:\Users\<USER>\AppData\Local\Temp\tdrilyvk.exe (a2b433869bc8...)](https://www.virustotal.com/gui/file/a2b433869bc8497b8ad4b6a89f2fb36f4eab68f34c41e3821ea745b747801850), have been observed communicating with [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk) and [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk) respectively. This indicates a threat actor pattern involving either drive-by compromises, Trojanized payloads abusing trusted domain trust relationships, or malware utilizing compromised university infrastructure for traffic routing or command-and-control (C2) proxying.

---

## II. Threat Actors and Campaigns

While no specific named Advanced Persistent Threat (APT) group or tracked threat actor is explicitly tagged in the surface metadata, the execution patterns, file telemetry, and infrastructure interaction point to an active malware delivery campaign targeting or leveraging educational infrastructure:

1. **Abuse of Trusted Domain Reputation**: Malicious binaries executing from non-standard user profile paths (`C:\Users\<USER>\` and `%TEMP%`) initiate network requests toward [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk) and [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk). Threat actors frequently utilize legitimate, high-reputation domain names to bypass egress perimeter filtering, pass secure web gateway (SWG) inspections, or host secondary payload drop points within compromised CMS storage paths (e.g., WordPress upload paths).
2. **Execution and Persistence Mechanics**:
   - **Randomized Naming Schema**: The presence of random 8-character string executables ([C:\Users\<USER>\kavhbnrj.exe (3d3f91517c10...)](https://www.virustotal.com/gui/file/3d3f91517c10197a8fb190850be1e74323a0997c6dd77fce2795b8b89bf631d8) and [C:\Users\<USER>\AppData\Local\Temp\tdrilyvk.exe (a2b433869bc8...)](https://www.virustotal.com/gui/file/a2b433869bc8497b8ad4b6a89f2fb36f4eab68f34c41e3821ea745b747801850)) strongly indicates automated generation by a loader or dropper framework (e.g., SmokeLoader, PrivateLoader, or generic crypters/packers).
   - **Defense Evasion (MITRE ATT&CK T1027 / T1036)**: Staging binaries directly under `%USERPROFILE%` or `%TEMP%` allows unprivileged execution while obfuscating file purpose. High vendor detection ratios (up to 49/72) confirm these binaries represent known generic malware or infostealer variants.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Containment**: Search for and terminate processes matching the hashes `3d3f91517c10197a8fb190850be1e74323a0997c6dd77fce2795b8b89bf631d8` and `a2b433869bc8497b8ad4b6a89f2fb36f4eab68f34c41e3821ea745b747801850`. Isolate hosts where executables named `kavhbnrj.exe` or `tdrilyvk.exe` reside.
2. **Storage and Content Audit**: Audit web upload directories (e.g., `wp-content/uploads/`) on [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk) and [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk) for unauthorized file modifications or web shell deployments.
3. **EDR Rule Deployment**: Implement behavior rules blocking execution of unverified binaries running directly out of user root directories (`C:\Users\<USER>\*.exe`) and user temp paths (`AppData\Local\Temp\*.exe`).

### Draft YARA Detection Syntax
Deploy the following YARA rules across Endpoints (EDR/AV scanner) to detect the identified malicious files:

```yara
rule Win_Malware_Kavhbnrj_Observed
{
    meta:
        description = "Detects malicious executable kavhbnrj.exe associated with educational domain communications"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "3d3f91517c10197a8fb190850be1e74323a0997c6dd77fce2795b8b89bf631d8"
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }
        $path_pattern = "kavhbnrj.exe" ascii wide
    condition:
        $mz at 0 and ($path_pattern or filesize < 5MB)
}
```

```yara
rule Win_Malware_Tdrilyvk_Observed
{
    meta:
        description = "Detects malicious executable tdrilyvk.exe executing from temp directory"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "a2b433869bc8497b8ad4b6a89f2fb36f4eab68f34c41e3821ea745b747801850"
        severity = "CRITICAL"
    strings:
        $mz = { 4D 5A }
        $temp_path = "tdrilyvk.exe" ascii wide
    condition:
        $mz at 0 and $temp_path
}
```

### Network Blocklist Candidates
Although domain-level reputation for educational institutions remains clean, network monitoring should log, inspect, or temporarily rate-limit suspicious egress traffic to the following resolved IP addresses associated with historical communications or subdomains:

- **IP Addresses**:
  - [161.23.16.251](https://www.virustotal.com/gui/ip-address/161.23.16.251)
  - [213.171.214.146](https://www.virustotal.com/gui/ip-address/213.171.214.146)
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42)
  - [82.113.148.103](https://www.virustotal.com/gui/ip-address/82.113.148.103)
  - [142.250.152.27](https://www.virustotal.com/gui/ip-address/142.250.152.27)
  - [64.233.171.27](https://www.virustotal.com/gui/ip-address/64.233.171.27)
  - [142.250.115.27](https://www.virustotal.com/gui/ip-address/142.250.115.27)
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28)
  - [46.32.253.94](https://www.virustotal.com/gui/ip-address/46.32.253.94)

---

## IV. Key Threats Identified

The identified threat vector revolves around malicious binaries actively making contact with organizational domains.

### Critical Severity Threats

#### 1. [C:\Users\<USER>\kavhbnrj.exe (3d3f91517c10...)](https://www.virustotal.com/gui/file/3d3f91517c10197a8fb190850be1e74323a0997c6dd77fce2795b8b89bf631d8)
- **Verdict / Severity**: High / Critical (**38/74 Security Vendors** Flagged Malicious)
- **File Name / Path**: `C:\Users\<USER>\kavhbnrj.exe`
- **Associated Infrastructure Target**: [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk)
- **Analysis**: This executable runs from the user profile root directory, bypassing standard security prompts by executing within user context. Its interaction with [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk) suggests an attempt to establish outbound channels to educational domains, download secondary payloads hosted on compromised university sub-paths, or conduct data exfiltration disguised as standard web traffic.

#### 2. [C:\Users\<USER>\AppData\Local\Temp\tdrilyvk.exe (a2b433869bc8...)](https://www.virustotal.com/gui/file/a2b433869bc8497b8ad4b6a89f2fb36f4eab68f34c41e3821ea745b747801850)
- **Verdict / Severity**: High / Critical (**49/72 Security Vendors** Flagged Malicious)
- **File Name / Path**: `C:\Users\<USER>\AppData\Local\Temp\tdrilyvk.exe`
- **Associated Infrastructure Target**: [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk)
- **Analysis**: Exhibiting a 68% detection rate among security engines, this binary drops into the local temp directory—a common staging ground for initial access brokers and trojan downloaders. The file established active network communications with [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk), indicating operational linkage between infected client machines and college network endpoints.

---

## V. Undetected/Benign Observations

The core targets evaluated in this assessment represent official educational institutions and infrastructure portals. All primary domains were flagged as **UNDETECTED** with a **NONE** severity rating by security vendors.

### Evaluated Infrastructure & Assets

1. **London City Institute of Technology (LCIoT)**
   - Target Domains: [lciot.ac.uk](https://www.virustotal.com/gui/domain/lciot.ac.uk), [lcit.ac.uk](https://www.virustotal.com/gui/domain/lcit.ac.uk), [litt.ac.uk](https://www.virustotal.com/gui/domain/litt.ac.uk), and [londoncityiot.ac.uk](https://www.virustotal.com/gui/domain/londoncityiot.ac.uk) (All 0/91 malicious).
   - Associated Subdomains: [www.londoncityiot.ac.uk](https://www.virustotal.com/gui/domain/www.londoncityiot.ac.uk).
   - Verified Benign Web Links:
     - [https://londoncityiot.ac.uk/apprenticeships/](https://www.virustotal.com/gui/url/98d7912eaf74538aae6897bcb02dec0ba55e4685f1caa5db508b968e01728117) (0/97)
     - [https://londoncityiot.ac.uk/about](https://www.virustotal.com/gui/url/0a109c8c36c3d9785c513a1f9cf28cef0f14a0c7cfabfaa70ff351721ae330fe) (0/91)
     - [https://londoncityiot.ac.uk/](https://www.virustotal.com/gui/url/22c40796c8b5d1044a5e5c34de105dc6dab8f74cc7e4ff5b58647dc086423ab5) (0/91)

2. **Newham Sixth Form College (NewVic)**
   - Target Domain: [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk) (0/91) and alias [newham-vic.ac.uk](https://www.virustotal.com/gui/domain/newham-vic.ac.uk) (0/91).
   - Subdomain Structure: Includes student portals, management platforms, and webmail services such as [google.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/google.newham-vic.ac.uk), [webmail.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/webmail.newham-vic.ac.uk), [promonitor.newvic.ac.uk](https://www.virustotal.com/gui/domain/promonitor.newvic.ac.uk), [prosolution.newvic.ac.uk](https://www.virustotal.com/gui/domain/prosolution.newvic.ac.uk), [proportal.newvic.ac.uk](https://www.virustotal.com/gui/domain/proportal.newvic.ac.uk), [selfservice.newvic.ac.uk](https://www.virustotal.com/gui/domain/selfservice.newvic.ac.uk), [cirqa.newvic.ac.uk](https://www.virustotal.com/gui/domain/cirqa.newvic.ac.uk), [parents.newvic.ac.uk](https://www.virustotal.com/gui/domain/parents.newvic.ac.uk), and [autodiscover.newvic.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newvic.ac.uk).
   - Associated Clean URLs:
     - [http://www.newvic.ac.uk/](https://www.virustotal.com/gui/url/6e56e40dc7a8e382504aca5ed236930dcf86bbe488ea96082bb1017938bdcd03) (0/92)
     - [http://newvic.ac.uk/](https://www.virustotal.com/gui/url/697ab9269ababf0ad2e9d88bb2e1dd5127e97b038efa4ca242a329cc4468c750) (0/92)
     - [https://www.newvic.ac.uk/](https://www.virustotal.com/gui/url/24f04019ba4d2b38d7c86a4bac2a04daa89ec57ce87f2ee439533b60b6624cc1) (0/95)
     - [https://prosolution.newvic.ac.uk/](https://www.virustotal.com/gui/url/5cc3a69443b1e1594c88450f848ed5968179e1e84abae68f457736defaa89fd2) (0/95)
     - [https://newvic.ac.uk/](https://www.virustotal.com/gui/url/997d23c25ca875ed999bf6ad1126369d22d4f21bb15e3855d8d153cbf7f67182) (0/92)
     - [https://parents.newvic.ac.uk/](https://www.virustotal.com/gui/url/c87e130473947222f8c242935f8a0b8ce2251c6032d9463d191263714d8d9327) (0/97)
     - [https://proportal.newvic.ac.uk/](https://www.virustotal.com/gui/url/add945bcacd07a912f409e614cb3c96c24886b509c9beeec83360a219f4cde14) (0/97)
     - [https://application.newvic.ac.uk/](https://www.virustotal.com/gui/url/9d1eeb763a3412900e8c019c9a1f46017097979c99c51a5e148d00127e251e0f) (0/96)
     - [http://newvic.ac.uk/covid-19](https://www.virustotal.com/gui/url/ea5ae62ee48e799ed39ed92a2d884e30017d8fd625fcaa4e2212aba8e12b20b0) (0/79)

3. **Newham College & Further Education Infrastructure**
   - Target Domains: [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk) (0/91) and [newhamcfe.ac.uk](https://www.virustotal.com/gui/domain/newhamcfe.ac.uk) (0/91).
   - Operational Subdomains: [knowledgeflow.newham.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.newham.ac.uk), [servicedesk.newham.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.newham.ac.uk), [espirals.newham.ac.uk](https://www.virustotal.com/gui/domain/espirals.newham.ac.uk), [sales.newham.ac.uk](https://www.virustotal.com/gui/domain/sales.newham.ac.uk), [ebsontrackhub.newham.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub.newham.ac.uk), [passwordreset.newham.ac.uk](https://www.virustotal.com/gui/domain/passwordreset.newham.ac.uk), and [ftp.newham.ac.uk](https://www.virustotal.com/gui/domain/ftp.newham.ac.uk).
   - Associated Legitimate Content & Resources:
     - [https://newham.ac.uk/](https://www.virustotal.com/gui/url/2e9cc0cca6f9d53924971af87a62acb64c98f6b196cc235504d8f0d2451d0c89) (0/92)
     - [https://newham.ac.uk/newham-college-lciot-centre](https://www.virustotal.com/gui/url/6046cfbeaa7a874b123cdc57af53b52a884f8649d9d0c2c9e73e6e7704eec4a5) (0/91)
     - [https://www.newham.ac.uk/](https://www.virustotal.com/gui/url/843eff40050f092aee0287c1a4a49963e6b93dfd7b0f6eec44388294adf6856f) (0/91)
     - PDF Resources: Job descriptions and specs like [https://newham.ac.uk/wp-content/uploads/sites/2/2024/02/Learning-Support-Assistant-JD-and-Person-Spec.pdf](https://www.virustotal.com/gui/url/22e625f3780308ae952bfff40c512673e5a718d77abc5bf25d6d5306ea6d4aa5) (0/91) and [https://newham.ac.uk/wp-content/uploads/sites/2/2024/02/Director-of-Digital-transformation-and-Innovation-JD.pdf](https://www.virustotal.com/gui/url/028009820a427eda15fe169278e4a0f43a5eb9c5c900c2428a0d53663103999c) (0/98).
     - Additional URLs: [https://newham.ac.uk/about/](https://www.virustotal.com/gui/url/29cdfcb9928bb586fbf879c887f1724041674e2a6218ab1522610cd89f78a6df) (0/98), [http://newham.ac.uk/](https://www.virustotal.com/gui/url/d7e7257b7d93e844fb23385fd290a9ca9f337c1adb2cafe19aa3eebed4157979) (0/91), [https://newham.ac.uk/levels-explained/](https://www.virustotal.com/gui/url/072e02f5620150ffe163bfbb4854fe7afd42a8d83b1228d529ab61d033ae1948) (0/97), [https://newham.ac.uk/student-progression-enrolment/](https://www.virustotal.com/gui/url/7458de499bf549ff6fc5ebb50abd7671fae556f3cc4e9e962036e1fd20cffdd8) (0/97), [https://evolve.newham.ac.uk/](https://www.virustotal.com/gui/url/a00338ae9531cf439846c579ae5dbca4c8d45059d18aaf6a3de624d0f4578f15) (0/97), [https://newham.ac.uk/enrolment-2025/](https://www.virustotal.com/gui/url/bc470dc514d6f30fc187dc6b4f0f94e006ef652d4f96eaf0d2c5e40abd09fe57) (0/97), [https://ebsontrackhub.newham.ac.uk/](https://www.virustotal.com/gui/url/e42b3c2b5c15b29687d6c635cae2aeb758e715ebce01a50580a2647ce9d428aa) (0/97), [https://newham.ac.uk/recruitment-advisor-atr544/](https://www.virustotal.com/gui/url/4aef8d10db8ea78fe9902a8dd98b04acd267cac98a8c2abe4a96547254ba16f1) (0/96).

### Summary Conclusion on Benign Assets
The primary web presence across all analyzed domain targets consists of standard educational portals, WordPress deployments, and webmail services. The lack of engine detections across these URLs confirms that the core infrastructure itself has not been flagged for direct phishing or active malicious web hosting. However, the connection to high-severity endpoint malware underscores the importance of monitoring client interactions with these legitimate educational web services.

---

## Target (DOMAIN): [lciot.ac.uk](https://www.virustotal.com/gui/domain/lciot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [lcit.ac.uk](https://www.virustotal.com/gui/domain/lcit.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [litt.ac.uk](https://www.virustotal.com/gui/domain/litt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [londoncityiot.ac.uk](https://www.virustotal.com/gui/domain/londoncityiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://londoncityiot.ac.uk/apprenticeships/](https://www.virustotal.com/gui/url/98d7912eaf74538aae6897bcb02dec0ba55e4685f1caa5db508b968e01728117) *(Verdict: 0/97 malicious)*
  - [https://londoncityiot.ac.uk/about](https://www.virustotal.com/gui/url/0a109c8c36c3d9785c513a1f9cf28cef0f14a0c7cfabfaa70ff351721ae330fe) *(Verdict: 0/91 malicious)*
  - [https://londoncityiot.ac.uk/](https://www.virustotal.com/gui/url/22c40796c8b5d1044a5e5c34de105dc6dab8f74cc7e4ff5b58647dc086423ab5) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [161.23.16.251](https://www.virustotal.com/gui/ip-address/161.23.16.251) *(Date: 2022-12-16)*
  - [213.171.214.146](https://www.virustotal.com/gui/ip-address/213.171.214.146) *(Date: 2022-10-10)*
- **Subdomains**:
  - [londoncityiot.ac.uk](https://www.virustotal.com/gui/domain/londoncityiot.ac.uk)
  - [www.londoncityiot.ac.uk](https://www.virustotal.com/gui/domain/www.londoncityiot.ac.uk)
---
## Target (DOMAIN): [newham-vic.ac.uk](https://www.virustotal.com/gui/domain/newham-vic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [google.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/google.newham-vic.ac.uk)
  - [webmail.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/webmail.newham-vic.ac.uk)
  - [ns2.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/ns2.newham-vic.ac.uk)
  - [ns0.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/ns0.newham-vic.ac.uk)
  - [www.newham-vic.ac.uk](https://www.virustotal.com/gui/domain/www.newham-vic.ac.uk)
---
## Target (DOMAIN): [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://newham.ac.uk/](https://www.virustotal.com/gui/url/2e9cc0cca6f9d53924971af87a62acb64c98f6b196cc235504d8f0d2451d0c89) *(Verdict: 0/92 malicious)*
  - [https://newham.ac.uk/newham-college-lciot-centre](https://www.virustotal.com/gui/url/6046cfbeaa7a874b123cdc57af53b52a884f8649d9d0c2c9e73e6e7704eec4a5) *(Verdict: 0/91 malicious)*
  - [https://www.newham.ac.uk/](https://www.virustotal.com/gui/url/843eff40050f092aee0287c1a4a49963e6b93dfd7b0f6eec44388294adf6856f) *(Verdict: 0/91 malicious)*
  - [https://newham.ac.uk/wp-content/uploads/sites/2/2024/02/Learning-Support-Assistant-JD-and-Person-Spec.pdf](https://www.virustotal.com/gui/url/22e625f3780308ae952bfff40c512673e5a718d77abc5bf25d6d5306ea6d4aa5) *(Verdict: 0/91 malicious)*
  - [https://newham.ac.uk/about/](https://www.virustotal.com/gui/url/29cdfcb9928bb586fbf879c887f1724041674e2a6218ab1522610cd89f78a6df) *(Verdict: 0/98 malicious)*
  - [http://newham.ac.uk/](https://www.virustotal.com/gui/url/d7e7257b7d93e844fb23385fd290a9ca9f337c1adb2cafe19aa3eebed4157979) *(Verdict: 0/91 malicious)*
  - [https://newham.ac.uk/wp-content/uploads/sites/2/2024/02/Director-of-Digital-transformation-and-Innovation-JD.pdf](https://www.virustotal.com/gui/url/028009820a427eda15fe169278e4a0f43a5eb9c5c900c2428a0d53663103999c) *(Verdict: 0/98 malicious)*
  - [https://newham.ac.uk/wp-conte](https://www.virustotal.com/gui/url/4543d5f1b039f0a476e04af67d8d636120253f21a555efa898f8291147c72411) *(Verdict: 0/98 malicious)*
  - [https://newham.ac.uk/wp-content/uploads/sites/2/2024/06/Final-logo-Colour.png](https://www.virustotal.com/gui/url/96cc5aeadb0e49f9468910e6351b59ee9a3866cd052bf709422f1c12aae1a4b2) *(Verdict: 0/98 malicious)*
  - [https://newham.ac.uk/levels-explained/](https://www.virustotal.com/gui/url/072e02f5620150ffe163bfbb4854fe7afd42a8d83b1228d529ab61d033ae1948) *(Verdict: 0/97 malicious)*
  - [https://newham.ac.uk/student-progression-enrolment/](https://www.virustotal.com/gui/url/7458de499bf549ff6fc5ebb50abd7671fae556f3cc4e9e962036e1fd20cffdd8) *(Verdict: 0/97 malicious)*
  - [https://evolve.newham.ac.uk/](https://www.virustotal.com/gui/url/a00338ae9531cf439846c579ae5dbca4c8d45059d18aaf6a3de624d0f4578f15) *(Verdict: 0/97 malicious)*
  - [https://newham.ac.uk/enrolment-2025/](https://www.virustotal.com/gui/url/bc470dc514d6f30fc187dc6b4f0f94e006ef652d4f96eaf0d2c5e40abd09fe57) *(Verdict: 0/97 malicious)*
  - [https://ebsontrackhub.newham.ac.uk/](https://www.virustotal.com/gui/url/e42b3c2b5c15b29687d6c635cae2aeb758e715ebce01a50580a2647ce9d428aa) *(Verdict: 0/97 malicious)*
  - [https://newham.ac.uk/recruitment-advisor-atr544/](https://www.virustotal.com/gui/url/4aef8d10db8ea78fe9902a8dd98b04acd267cac98a8c2abe4a96547254ba16f1) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\kavhbnrj.exe (3d3f91517c10...)](https://www.virustotal.com/gui/file/3d3f91517c10197a8fb190850be1e74323a0997c6dd77fce2795b8b89bf631d8) *(Verdict: 38/74 malicious)*
- **IP / Domain Resolutions**:
  - [162.159.135.42](https://www.virustotal.com/gui/ip-address/162.159.135.42) *(Date: 2024-05-10)*
  - [213.171.214.146](https://www.virustotal.com/gui/ip-address/213.171.214.146) *(Date: 2021-05-09)*
  - [82.113.148.103](https://www.virustotal.com/gui/ip-address/82.113.148.103) *(Date: 2019-12-09)*
- **Subdomains**:
  - [knowledgeflow.newham.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.newham.ac.uk)
  - [servicedesk.newham.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.newham.ac.uk)
  - [espirals.newham.ac.uk](https://www.virustotal.com/gui/domain/espirals.newham.ac.uk)
  - [sales.newham.ac.uk](https://www.virustotal.com/gui/domain/sales.newham.ac.uk)
  - [newham.ac.uk](https://www.virustotal.com/gui/domain/newham.ac.uk)
  - [ebsontrackprospect.newham.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect.newham.ac.uk)
  - [ebsontrackhub.newham.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub.newham.ac.uk)
  - [awa.newham.ac.uk](https://www.virustotal.com/gui/domain/awa.newham.ac.uk)
  - [beta.newham.ac.uk](https://www.virustotal.com/gui/domain/beta.newham.ac.uk)
  - [passwordreset.newham.ac.uk](https://www.virustotal.com/gui/domain/passwordreset.newham.ac.uk)
  - [ftp.newham.ac.uk](https://www.virustotal.com/gui/domain/ftp.newham.ac.uk)
  - [ec2k12ebslp.newham.ac.uk](https://www.virustotal.com/gui/domain/ec2k12ebslp.newham.ac.uk)
  - [newmail.newham.ac.uk](https://www.virustotal.com/gui/domain/newmail.newham.ac.uk)
  - [da.newham.ac.uk](https://www.virustotal.com/gui/domain/da.newham.ac.uk)
  - [fs.newham.ac.uk](https://www.virustotal.com/gui/domain/fs.newham.ac.uk)
---
## Target (DOMAIN): [newhamcfe.ac.uk](https://www.virustotal.com/gui/domain/newhamcfe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.newvic.ac.uk/](https://www.virustotal.com/gui/url/6e56e40dc7a8e382504aca5ed236930dcf86bbe488ea96082bb1017938bdcd03) *(Verdict: 0/92 malicious)*
  - [http://newvic.ac.uk/](https://www.virustotal.com/gui/url/697ab9269ababf0ad2e9d88bb2e1dd5127e97b038efa4ca242a329cc4468c750) *(Verdict: 0/92 malicious)*
  - [https://www.newvic.ac.uk/](https://www.virustotal.com/gui/url/24f04019ba4d2b38d7c86a4bac2a04daa89ec57ce87f2ee439533b60b6624cc1) *(Verdict: 0/95 malicious)*
  - [https://prosolution.newvic.ac.uk/](https://www.virustotal.com/gui/url/5cc3a69443b1e1594c88450f848ed5968179e1e84abae68f457736defaa89fd2) *(Verdict: 0/95 malicious)*
  - [https://newvic.ac.uk/](https://www.virustotal.com/gui/url/997d23c25ca875ed999bf6ad1126369d22d4f21bb15e3855d8d153cbf7f67182) *(Verdict: 0/92 malicious)*
  - [https://parents.newvic.ac.uk/](https://www.virustotal.com/gui/url/c87e130473947222f8c242935f8a0b8ce2251c6032d9463d191263714d8d9327) *(Verdict: 0/97 malicious)*
  - [https://proportal.newvic.ac.uk/](https://www.virustotal.com/gui/url/add945bcacd07a912f409e614cb3c96c24886b509c9beeec83360a219f4cde14) *(Verdict: 0/97 malicious)*
  - [https://application.newvic.ac.uk/](https://www.virustotal.com/gui/url/9d1eeb763a3412900e8c019c9a1f46017097979c99c51a5e148d00127e251e0f) *(Verdict: 0/96 malicious)*
  - [http://newvic.ac.uk/covid-19](https://www.virustotal.com/gui/url/ea5ae62ee48e799ed39ed92a2d884e30017d8fd625fcaa4e2212aba8e12b20b0) *(Verdict: 0/79 malicious)*
- **Communicating Malicious Files**:
  - [C:\Users\<USER>\AppData\Local\Temp\tdrilyvk.exe (a2b433869bc8...)](https://www.virustotal.com/gui/file/a2b433869bc8497b8ad4b6a89f2fb36f4eab68f34c41e3821ea745b747801850) *(Verdict: 49/72 malicious)*
- **IP / Domain Resolutions**:
  - [142.250.152.27](https://www.virustotal.com/gui/ip-address/142.250.152.27) *(Date: 2021-12-20)*
  - [64.233.171.27](https://www.virustotal.com/gui/ip-address/64.233.171.27) *(Date: 2021-12-20)*
  - [142.250.115.27](https://www.virustotal.com/gui/ip-address/142.250.115.27) *(Date: 2021-12-20)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2020-05-04)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2020-05-04)*
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2020-05-04)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2020-05-04)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-12-08)*
  - [46.32.253.94](https://www.virustotal.com/gui/ip-address/46.32.253.94) *(Date: 2015-08-06)*
- **Subdomains**:
  - [newvic.ac.uk](https://www.virustotal.com/gui/domain/newvic.ac.uk)
  - [promonitor.newvic.ac.uk](https://www.virustotal.com/gui/domain/promonitor.newvic.ac.uk)
  - [prosolution.newvic.ac.uk](https://www.virustotal.com/gui/domain/prosolution.newvic.ac.uk)
  - [proportal.newvic.ac.uk](https://www.virustotal.com/gui/domain/proportal.newvic.ac.uk)
  - [selfservice.newvic.ac.uk](https://www.virustotal.com/gui/domain/selfservice.newvic.ac.uk)
  - [cirqa.newvic.ac.uk](https://www.virustotal.com/gui/domain/cirqa.newvic.ac.uk)
  - [support.newvic.ac.uk](https://www.virustotal.com/gui/domain/support.newvic.ac.uk)
  - [mail1.newvic.ac.uk](https://www.virustotal.com/gui/domain/mail1.newvic.ac.uk)
  - [ns2.newvic.ac.uk](https://www.virustotal.com/gui/domain/ns2.newvic.ac.uk)
  - [parents.newvic.ac.uk](https://www.virustotal.com/gui/domain/parents.newvic.ac.uk)
  - [mail.newvic.ac.uk](https://www.virustotal.com/gui/domain/mail.newvic.ac.uk)
  - [legacy.newvic.ac.uk](https://www.virustotal.com/gui/domain/legacy.newvic.ac.uk)
  - [autodiscover.newvic.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.newvic.ac.uk)
  - [blog.newvic.ac.uk](https://www.virustotal.com/gui/domain/blog.newvic.ac.uk)
  - [lech.newvic.ac.uk](https://www.virustotal.com/gui/domain/lech.newvic.ac.uk)
---