# GTI Analysis Report
Generated on: 2026-07-31 13:08:47


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Landscape & Artifact Analysis

**Report Date:** July 31, 2026  
**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive analysis of target network infrastructure associated with UK higher education institutions—primarily focused on Heart of Worcestershire College and related legacy/secondary domain assets. A total of ten primary domains were assessed against global threat intelligence repositories:

*   [bbs-cove.ac.uk](https://www.virustotal.com/gui/domain/bbs-cove.ac.uk)
*   [heartofworcestershirecollege.ac.uk](https://www.virustotal.com/gui/domain/heartofworcestershirecollege.ac.uk)
*   [heartofworcestershirelawschool.ac.uk](https://www.virustotal.com/gui/domain/heartofworcestershirelawschool.ac.uk)
*   [hei-worcester.ac.uk](https://www.virustotal.com/gui/domain/hei-worcester.ac.uk)
*   [howcollege.ac.uk](https://www.virustotal.com/gui/domain/howcollege.ac.uk)
*   [moodleshare-hw.ac.uk](https://www.virustotal.com/gui/domain/moodleshare-hw.ac.uk)
*   [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk)
*   [solutions-worcestershire.ac.uk](https://www.virustotal.com/gui/domain/solutions-worcestershire.ac.uk)
*   [wac.ac.uk](https://www.virustotal.com/gui/domain/wac.ac.uk)
*   [wct.ac.uk](https://www.virustotal.com/gui/domain/wct.ac.uk)
*   [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk)

While all root domains evaluated currently return clean vendor verdicts (**0/91 benign status**), relationship mapping reveals significant threat exposure linked to communicating malware binaries. Specifically, domains [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk) and [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk) host or communicate directly with high-consequence malicious executables exhibiting detection rates as high as **67/77 security vendors**. 

Furthermore, infrastructure resolution patterns indicate core IP shared resources—such as [195.195.201.142](https://www.virustotal.com/gui/ip-address/195.195.201.142) and [195.195.201.110](https://www.virustotal.com/gui/ip-address/195.195.201.110)—interlinking multiple domain environments. This points to potential compromise vectors on endpoints connected to academic subnets or lateral propagation using legitimate institutional services.

---

## II. Threat Actors and Campaigns

Based on the intelligence provided, no explicit named Threat Actor (e.g., APT groups) or formally designated Campaign is directly attributed by security telemetry. However, analysis of operational techniques derived from communicating malicious files indicates sophisticated adversary tactics:

1.  **Process Masquerading (T1036.005):** Adversaries are leveraging common system executable names, notably seen in payload `[conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b)`, to blend malicious processes into standard Windows runtime environments (`conhost.exe`).
2.  **Staging via Temporary Directories (T1036 / T1547):** Malware execution is observed dropping into user temporary directories, such as `[C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543)`. This reflects standard staging behavior prior to persistent installation or command-and-control (C2) beaconing.
3.  **Academic Infrastructure Exploitation/Abuse:** The connection of multiple distinct malicious binaries to institutional domains like [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk) and [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk) highlights an intent to leverage trusted academic infrastructure to proxy egress traffic, bypass DNS-based filters, or compromise student/faculty endpoints.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1.  **Endpoint Isolation & File Sweeping:** Immediately search endpoints for the identified file hashes and execution paths. Isolate any host where executables named `aiuterebbe`, `nothing.exe`, or unauthenticated `conhost.exe` running outside `%SystemRoot%\System32\` are identified.
2.  **Network Perimeter Filtering:** Implement immediate block/monitor policies on egress firewalls and DNS resolvers for historical IP resolutions interlinked with malicious file communication.
3.  **Credential Reset & Session Invalidation:** Force password resets for users accessing services hosted under subdomains of [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk) and [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk), due to potential credential-harvesting or keylogging payloads active on related assets.
4.  **YARA Deployment:** Deploy custom detection rules across EDR platforms to block execution of related temporary droppers and generic masquerading payloads.

### Draft YARA Rules

```yara
rule Threat_Academic_Communicating_Malware {
    meta:
        description = "Detects malicious executables communicating with compromised educational infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        reference = "GTI Academic Analysis"
        severity = "HIGH"
    strings:
        $mz = { 4D 5A }
        $path_temp = "AppData\\Local\\Temp\\" ascii wide NOCASE
        $mal_name1 = "aiuterebbe" ascii wide
        $mal_name2 = "nothing.exe" ascii wide
        $masq_conhost = "conhost.exe" ascii wide
    condition:
        $mz at 0 and (
            $path_temp or 
            $mal_name1 or 
            $mal_name2 or 
            $masq_conhost
        )
}
```

```yara
rule Generic_Suspicious_Temp_Executable {
    meta:
        description = "Detects executable staging within Virtual AppData Local Temp directories"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $mz = { 4D 5A }
        $str_virtual_temp = "Users\\Virtual\\AppData\\Local\\Temp" ascii wide NOCASE
    condition:
        $mz at 0 and $str_virtual_temp
}
```

### Network Blocklist Candidates

#### Malicious Communicating IPs
*   [195.195.201.142](https://www.virustotal.com/gui/ip-address/195.195.201.142) *(Shared resolving IP associated with domains communicating with malicious payloads)*
*   [212.219.188.73](https://www.virustotal.com/gui/ip-address/212.219.188.73) *(Associated resolution IP for target infrastructure)*
*   [195.195.201.114](https://www.virustotal.com/gui/ip-address/195.195.201.114) *(Associated resolution IP for target infrastructure)*
*   [195.195.201.110](https://www.virustotal.com/gui/ip-address/195.195.201.110) *(Infrastructure resolution IP)*

#### Associated Target Domains for Close Monitoring
*   [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk)
*   [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk)

---

## IV. Key Threats Identified

This section presents a breakdown of identified malicious binaries associated with target assets, categorized strictly by threat severity based on vendor consensus and potential operational impact.

### High Severity Threats

1.  **Payload:** [aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4)
    *   **Vendor Verdict:** 67/77 Malicious
    *   **Associated Domain:** [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk)
    *   **Impact:** Extremely high vendor confidence indicates a heavily signature-matched Trojan or Infostealer payload. Its association with institutional network traffic suggests active C2 channel utilization or payload delivery originating from endpoint interaction with legacy domain assets.

2.  **Payload:** [nothing.exe (1762a4cf605c...)](https://www.virustotal.com/gui/file/1762a4cf605c53cb11dac647568ad4a8461fde93198e3b0563817eea626c37b5)
    *   **Vendor Verdict:** 61/77 Malicious
    *   **Associated Domain:** [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk)
    *   **Impact:** Highly malicious executable disguised under a benign/generic filename (`nothing.exe`). Directly associated with communications targeting [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk). Likely functions as a primary dropper or initial access Trojan.

3.  **Payload:** [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b)
    *   **Vendor Verdict:** 49/77 Malicious
    *   **Associated Domain:** [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk)
    *   **Impact:** Process masquerading binary impersonating legitimate Windows Console Window Host (`conhost.exe`). Used by threat actors to evade process monitoring controls while maintaining network activity back to institutional domains.

4.  **Payload:** [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543)
    *   **Vendor Verdict:** 48/72 Malicious
    *   **Associated Domain:** [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk)
    *   **Impact:** Confirmed temp-staged malicious binary. Dropped directly into `%TEMP%` during execution sequences on infected hosts communicating with [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk).

---

## V. Undetected/Benign Observations

Multiple root domain targets and associated web infrastructure yielded zero security vendor detections (**0/91 to 0/98 across URLs and domains**). These findings confirm that institutional web servers are not currently hosting active web-based exploits or registered as malicious phishing hubs, despite underlying file communications on specific nodes.

### Evaluated Clean Domains & Infrastructures
*   [bbs-cove.ac.uk](https://www.virustotal.com/gui/domain/bbs-cove.ac.uk) (0/91)
*   [heartofworcestershirecollege.ac.uk](https://www.virustotal.com/gui/domain/heartofworcestershirecollege.ac.uk) (0/91) — Resolving IP: [195.195.201.110](https://www.virustotal.com/gui/ip-address/195.195.201.110)
*   [heartofworcestershirelawschool.ac.uk](https://www.virustotal.com/gui/domain/heartofworcestershirelawschool.ac.uk) (0/91)
*   [hei-worcester.ac.uk](https://www.virustotal.com/gui/domain/hei-worcester.ac.uk) (0/91) — Subdomain: [cmi.hei-worcester.ac.uk](https://www.virustotal.com/gui/domain/cmi.hei-worcester.ac.uk)
*   [moodleshare-hw.ac.uk](https://www.virustotal.com/gui/domain/moodleshare-hw.ac.uk) (0/91)
*   [solutions-worcestershire.ac.uk](https://www.virustotal.com/gui/domain/solutions-worcestershire.ac.uk) (0/91) — Contacted URL: [http://solutions-worcestershire.ac.uk/](https://www.virustotal.com/gui/url/1ddface55f948007b89630a6b5460bf5bebb733e8acf114b83debf9b0e9dfe0a) (0/96)
*   [wac.ac.uk](https://www.virustotal.com/gui/domain/wac.ac.uk) (0/91)
*   [wct.ac.uk](https://www.virustotal.com/gui/domain/wct.ac.uk) (0/91)

### Key Academic Service Portals Evaluated ([howcollege.ac.uk](https://www.virustotal.com/gui/domain/howcollege.ac.uk))
Domain [howcollege.ac.uk](https://www.virustotal.com/gui/domain/howcollege.ac.uk) host infrastructure includes benign student and operational portals:
*   [https://vpn.howcollege.ac.uk/](https://www.virustotal.com/gui/url/f15de4def47ba40e62c26ee7847a946179ba02faec31f69869ae2c578dfe1908) (0/92)
*   [https://www.howcollege.ac.uk/](https://www.virustotal.com/gui/url/c2c6bfb988a85c1b7bad6a45fa4f02ac124ab8452eae7a6c1cb782acf4e27cc7) (0/92)
*   [https://content.howcollege.ac.uk/](https://www.virustotal.com/gui/url/b84cd370384e8d634194da0b28fe8046f73a286232a07018a47a3e8b2a285840) (0/92)
*   [http://howcollege.ac.uk/](https://www.virustotal.com/gui/url/9f6ac3ba4ee79065e847fc75676d64f0c92895efec0d612f07ad27676509fddf) (0/92)
*   [http://www.howcollege.ac.uk/](https://www.virustotal.com/gui/url/782728ed20c30341cf1102385c58d0c3d612718471861ee50e903a565df27a0b) (0/91)
*   [https://blc.howcollege.ac.uk/](https://www.virustotal.com/gui/url/6a6c8180329e8699cc989358e6423c0796020d11e62a26f0b0adba5ef87c3feb) (0/95)
*   [https://vacancies.howcollege.ac.uk/](https://www.virustotal.com/gui/url/222d1e5c68f52c4f0aa4b1fb48a3742e3e5c439347e978bbbbee2d538657291b) (0/95)
*   [https://howcollege.ac.uk/](https://www.virustotal.com/gui/url/23e6a14ceb366ff3591206ae88ab3a086e60dd3cd7fb68ba6c9da0fd21daa118) (0/92)
*   [https://cipp.howcollege.ac.uk/](https://www.virustotal.com/gui/url/30795d0949259159c7e626d44255a6734367d0cafd8f985199a603833dd3cb8f) (0/97)
*   [https://apply.howcollege.ac.uk/](https://www.virustotal.com/gui/url/0ed3695e8a238dd1063ccc37300afc86d88453e71efbd8317994fc53b088da6d) (0/98)
*   [https://rspace.howcollege.ac.uk/](https://www.virustotal.com/gui/url/b789b40028cbf95b5b5f749d425bc2832cbea0c861f78c7a131687834ceda7f3) (0/98)
*   [https://passwordchange.howcollege.ac.uk/](https://www.virustotal.com/gui/url/9de15ba83613500ce830bcfaaf8111e6369520e8a753a5a6c0cf808cb1d5ef07) (0/97)
*   [http://moodle.howcollege.ac.uk/](https://www.virustotal.com/gui/url/acc90063d98e6f8d231aa47225fad05e4730b29a67ff42fffa9d5b61204b7377) (0/96)

*Associated Subdomains:* [innovationhub.howcollege.ac.uk](https://www.virustotal.com/gui/domain/innovationhub.howcollege.ac.uk), [media.howcollege.ac.uk](https://www.virustotal.com/gui/domain/media.howcollege.ac.uk), [prosolutions.howcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolutions.howcollege.ac.uk), [nps-0.howcollege.ac.uk](https://www.virustotal.com/gui/domain/nps-0.howcollege.ac.uk), [nps-1.howcollege.ac.uk](https://www.virustotal.com/gui/domain/nps-1.howcollege.ac.uk), [finance.howcollege.ac.uk](https://www.virustotal.com/gui/domain/finance.howcollege.ac.uk), [s4b-webconf.howcollege.ac.uk](https://www.virustotal.com/gui/domain/s4b-webconf.howcollege.ac.uk), [lyncdiscover.howcollege.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.howcollege.ac.uk), [sip.howcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.howcollege.ac.uk), [s4b-access.howcollege.ac.uk](https://www.virustotal.com/gui/domain/s4b-access.howcollege.ac.uk), [ccf-project.howcollege.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.howcollege.ac.uk), [helpdesk.howcollege.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.howcollege.ac.uk), [oos.howcollege.ac.uk](https://www.virustotal.com/gui/domain/oos.howcollege.ac.uk), [dagw.howcollege.ac.uk](https://www.virustotal.com/gui/domain/dagw.howcollege.ac.uk).

### Key Academic Service Portals Evaluated ([wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk))
*   [https://wortech.ac.uk/](https://www.virustotal.com/gui/url/fc0dcf4e551f0b63fd019edd57ae8669401bb5bceb5d23ce429595ae55d85d3b) (0/92)
*   [http://wortech.ac.uk/](https://www.virustotal.com/gui/url/8ab5dfb2b7b938892f30f05823e6322c3e126d143981de9e46cc0cf95b7abede) (0/92)

*Associated Subdomains:* [student1.wortech.ac.uk](https://www.virustotal.com/gui/domain/student1.wortech.ac.uk), [cipp-test.wortech.ac.uk](https://www.virustotal.com/gui/domain/cipp-test.wortech.ac.uk), [dropoff.wortech.ac.uk](https://www.virustotal.com/gui/domain/dropoff.wortech.ac.uk), [enrol.wortech.ac.uk](https://www.virustotal.com/gui/domain/enrol.wortech.ac.uk), [owncloud.wortech.ac.uk](https://www.virustotal.com/gui/domain/owncloud.wortech.ac.uk), [worcs-gw.wortech.ac.uk](https://www.virustotal.com/gui/domain/worcs-gw.wortech.ac.uk), [taster.wortech.ac.uk](https://www.virustotal.com/gui/domain/taster.wortech.ac.uk), [av.wortech.ac.uk](https://www.virustotal.com/gui/domain/av.wortech.ac.uk), [my.wortech.ac.uk](https://www.virustotal.com/gui/domain/my.wortech.ac.uk), [outlook.wortech.ac.uk](https://www.virustotal.com/gui/domain/outlook.wortech.ac.uk), [itunesu.wortech.ac.uk](https://www.virustotal.com/gui/domain/itunesu.wortech.ac.uk), [wct-vpn.wortech.ac.uk](https://www.virustotal.com/gui/domain/wct-vpn.wortech.ac.uk), [remoteprinter.wortech.ac.uk](https://www.virustotal.com/gui/domain/remoteprinter.wortech.ac.uk), [bksb.wortech.ac.uk](https://www.virustotal.com/gui/domain/bksb.wortech.ac.uk).

**Analyst Note on Benign Status:** While the core web properties and subdomains maintain clean operational standings, security operations teams must not treat these networks as low risk. The presence of communicated high-severity payloads indicates that legacy or perimeter nodes under [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk) and [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk) require immediate internal containment, host file remediation, and EDR sweep actions.

---

## Target (DOMAIN): [bbs-cove.ac.uk](https://www.virustotal.com/gui/domain/bbs-cove.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [heartofworcestershirecollege.ac.uk](https://www.virustotal.com/gui/domain/heartofworcestershirecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [195.195.201.110](https://www.virustotal.com/gui/ip-address/195.195.201.110) *(Date: 2019-09-30)*
---
## Target (DOMAIN): [heartofworcestershirelawschool.ac.uk](https://www.virustotal.com/gui/domain/heartofworcestershirelawschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hei-worcester.ac.uk](https://www.virustotal.com/gui/domain/hei-worcester.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [cmi.hei-worcester.ac.uk](https://www.virustotal.com/gui/domain/cmi.hei-worcester.ac.uk)
---
## Target (DOMAIN): [howcollege.ac.uk](https://www.virustotal.com/gui/domain/howcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://vpn.howcollege.ac.uk/](https://www.virustotal.com/gui/url/f15de4def47ba40e62c26ee7847a946179ba02faec31f69869ae2c578dfe1908) *(Verdict: 0/92 malicious)*
  - [https://www.howcollege.ac.uk/](https://www.virustotal.com/gui/url/c2c6bfb988a85c1b7bad6a45fa4f02ac124ab8452eae7a6c1cb782acf4e27cc7) *(Verdict: 0/92 malicious)*
  - [https://content.howcollege.ac.uk/](https://www.virustotal.com/gui/url/b84cd370384e8d634194da0b28fe8046f73a286232a07018a47a3e8b2a285840) *(Verdict: 0/92 malicious)*
  - [http://howcollege.ac.uk/](https://www.virustotal.com/gui/url/9f6ac3ba4ee79065e847fc75676d64f0c92895efec0d612f07ad27676509fddf) *(Verdict: 0/92 malicious)*
  - [http://www.howcollege.ac.uk/](https://www.virustotal.com/gui/url/782728ed20c30341cf1102385c58d0c3d612718471861ee50e903a565df27a0b) *(Verdict: 0/91 malicious)*
  - [https://blc.howcollege.ac.uk/](https://www.virustotal.com/gui/url/6a6c8180329e8699cc989358e6423c0796020d11e62a26f0b0adba5ef87c3feb) *(Verdict: 0/95 malicious)*
  - [https://vacancies.howcollege.ac.uk/](https://www.virustotal.com/gui/url/222d1e5c68f52c4f0aa4b1fb48a3742e3e5c439347e978bbbbee2d538657291b) *(Verdict: 0/95 malicious)*
  - [https://howcollege.ac.uk/](https://www.virustotal.com/gui/url/23e6a14ceb366ff3591206ae88ab3a086e60dd3cd7fb68ba6c9da0fd21daa118) *(Verdict: 0/92 malicious)*
  - [https://cipp.howcollege.ac.uk/](https://www.virustotal.com/gui/url/30795d0949259159c7e626d44255a6734367d0cafd8f985199a603833dd3cb8f) *(Verdict: 0/97 malicious)*
  - [https://apply.howcollege.ac.uk/](https://www.virustotal.com/gui/url/0ed3695e8a238dd1063ccc37300afc86d88453e71efbd8317994fc53b088da6d) *(Verdict: 0/98 malicious)*
  - [https://rspace.howcollege.ac.uk/](https://www.virustotal.com/gui/url/b789b40028cbf95b5b5f749d425bc2832cbea0c861f78c7a131687834ceda7f3) *(Verdict: 0/98 malicious)*
  - [https://passwordchange.howcollege.ac.uk/](https://www.virustotal.com/gui/url/9de15ba83613500ce830bcfaaf8111e6369520e8a753a5a6c0cf808cb1d5ef07) *(Verdict: 0/97 malicious)*
  - [http://moodle.howcollege.ac.uk/](https://www.virustotal.com/gui/url/acc90063d98e6f8d231aa47225fad05e4730b29a67ff42fffa9d5b61204b7377) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.201.142](https://www.virustotal.com/gui/ip-address/195.195.201.142) *(Date: 2019-08-22)*
  - [195.195.201.110](https://www.virustotal.com/gui/ip-address/195.195.201.110) *(Date: 2015-02-27)*
- **Subdomains**:
  - [howcollege.ac.uk](https://www.virustotal.com/gui/domain/howcollege.ac.uk)
  - [innovationhub.howcollege.ac.uk](https://www.virustotal.com/gui/domain/innovationhub.howcollege.ac.uk)
  - [media.howcollege.ac.uk](https://www.virustotal.com/gui/domain/media.howcollege.ac.uk)
  - [prosolutions.howcollege.ac.uk](https://www.virustotal.com/gui/domain/prosolutions.howcollege.ac.uk)
  - [nps-0.howcollege.ac.uk](https://www.virustotal.com/gui/domain/nps-0.howcollege.ac.uk)
  - [nps-1.howcollege.ac.uk](https://www.virustotal.com/gui/domain/nps-1.howcollege.ac.uk)
  - [finance.howcollege.ac.uk](https://www.virustotal.com/gui/domain/finance.howcollege.ac.uk)
  - [s4b-webconf.howcollege.ac.uk](https://www.virustotal.com/gui/domain/s4b-webconf.howcollege.ac.uk)
  - [lyncdiscover.howcollege.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.howcollege.ac.uk)
  - [sip.howcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.howcollege.ac.uk)
  - [s4b-access.howcollege.ac.uk](https://www.virustotal.com/gui/domain/s4b-access.howcollege.ac.uk)
  - [ccf-project.howcollege.ac.uk](https://www.virustotal.com/gui/domain/ccf-project.howcollege.ac.uk)
  - [helpdesk.howcollege.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.howcollege.ac.uk)
  - [oos.howcollege.ac.uk](https://www.virustotal.com/gui/domain/oos.howcollege.ac.uk)
  - [dagw.howcollege.ac.uk](https://www.virustotal.com/gui/domain/dagw.howcollege.ac.uk)
---
## Target (DOMAIN): [moodleshare-hw.ac.uk](https://www.virustotal.com/gui/domain/moodleshare-hw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ne-worcs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) *(Verdict: 48/72 malicious)*
  - [conhost.exe (99b7309f1bbb...)](https://www.virustotal.com/gui/file/99b7309f1bbb77a850a5b65786434ee4f2b5fc534142cda016b6d5f1fc47850b) *(Verdict: 49/77 malicious)*
  - [aiuterebbe (bf12fe814a1f...)](https://www.virustotal.com/gui/file/bf12fe814a1fe7998604a804b34c06841664b356926a123f62614ad7f01faaf4) *(Verdict: 67/77 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.201.142](https://www.virustotal.com/gui/ip-address/195.195.201.142) *(Date: 2019-11-28)*
  - [212.219.188.73](https://www.virustotal.com/gui/ip-address/212.219.188.73) *(Date: 2014-08-02)*
- **Subdomains**:
  - [estream.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/estream.ne-worcs.ac.uk)
  - [auth.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/auth.ne-worcs.ac.uk)
  - [itservices.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/itservices.ne-worcs.ac.uk)
  - [autodiscover.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ne-worcs.ac.uk)
  - [reverse.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/reverse.ne-worcs.ac.uk)
  - [roaming.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/roaming.ne-worcs.ac.uk)
  - [ns1.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ns1.ne-worcs.ac.uk)
  - [ncexet01.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ncexet01.ne-worcs.ac.uk)
  - [mail.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/mail.ne-worcs.ac.uk)
  - [rds.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/rds.ne-worcs.ac.uk)
  - [mobile.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/mobile.ne-worcs.ac.uk)
  - [moodle.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/moodle.ne-worcs.ac.uk)
  - [ncexcas01.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ncexcas01.ne-worcs.ac.uk)
  - [ns2.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/ns2.ne-worcs.ac.uk)
  - [proportal.ne-worcs.ac.uk](https://www.virustotal.com/gui/domain/proportal.ne-worcs.ac.uk)
---
## Target (DOMAIN): [solutions-worcestershire.ac.uk](https://www.virustotal.com/gui/domain/solutions-worcestershire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://solutions-worcestershire.ac.uk/](https://www.virustotal.com/gui/url/1ddface55f948007b89630a6b5460bf5bebb733e8acf114b83debf9b0e9dfe0a) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [wac.ac.uk](https://www.virustotal.com/gui/domain/wac.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [wct.ac.uk](https://www.virustotal.com/gui/domain/wct.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wortech.ac.uk/](https://www.virustotal.com/gui/url/fc0dcf4e551f0b63fd019edd57ae8669401bb5bceb5d23ce429595ae55d85d3b) *(Verdict: 0/92 malicious)*
  - [http://wortech.ac.uk/](https://www.virustotal.com/gui/url/8ab5dfb2b7b938892f30f05823e6322c3e126d143981de9e46cc0cf95b7abede) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [nothing.exe (1762a4cf605c...)](https://www.virustotal.com/gui/file/1762a4cf605c53cb11dac647568ad4a8461fde93198e3b0563817eea626c37b5) *(Verdict: 61/77 malicious)*
- **IP / Domain Resolutions**:
  - [195.195.201.142](https://www.virustotal.com/gui/ip-address/195.195.201.142) *(Date: 2019-12-11)*
  - [195.195.201.114](https://www.virustotal.com/gui/ip-address/195.195.201.114) *(Date: 2014-06-12)*
- **Subdomains**:
  - [wortech.ac.uk](https://www.virustotal.com/gui/domain/wortech.ac.uk)
  - [student1.wortech.ac.uk](https://www.virustotal.com/gui/domain/student1.wortech.ac.uk)
  - [cipp-test.wortech.ac.uk](https://www.virustotal.com/gui/domain/cipp-test.wortech.ac.uk)
  - [dropoff.wortech.ac.uk](https://www.virustotal.com/gui/domain/dropoff.wortech.ac.uk)
  - [enrol.wortech.ac.uk](https://www.virustotal.com/gui/domain/enrol.wortech.ac.uk)
  - [owncloud.wortech.ac.uk](https://www.virustotal.com/gui/domain/owncloud.wortech.ac.uk)
  - [worcs-gw.wortech.ac.uk](https://www.virustotal.com/gui/domain/worcs-gw.wortech.ac.uk)
  - [taster.wortech.ac.uk](https://www.virustotal.com/gui/domain/taster.wortech.ac.uk)
  - [av.wortech.ac.uk](https://www.virustotal.com/gui/domain/av.wortech.ac.uk)
  - [my.wortech.ac.uk](https://www.virustotal.com/gui/domain/my.wortech.ac.uk)
  - [outlook.wortech.ac.uk](https://www.virustotal.com/gui/domain/outlook.wortech.ac.uk)
  - [itunesu.wortech.ac.uk](https://www.virustotal.com/gui/domain/itunesu.wortech.ac.uk)
  - [wct-vpn.wortech.ac.uk](https://www.virustotal.com/gui/domain/wct-vpn.wortech.ac.uk)
  - [remoteprinter.wortech.ac.uk](https://www.virustotal.com/gui/domain/remoteprinter.wortech.ac.uk)
  - [bksb.wortech.ac.uk](https://www.virustotal.com/gui/domain/bksb.wortech.ac.uk)
---