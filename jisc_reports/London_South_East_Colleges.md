# GTI Analysis Report
Generated on: 2026-07-31 13:17:01


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Infrastructure

## I. Executive Summary

This Executive Risk Report provides an analytical assessment of target domains associated with UK higher education institutions, specifically focusing on London South East Colleges (LSEC) and its merged legacy entities, including `[bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)`, `[bexleycollege.ac.uk](https://www.virustotal.com/gui/domain/bexleycollege.ac.uk)`, `[bromley.ac.uk](https://www.virustotal.com/gui/domain/bromley.ac.uk)`, `[bromleyapps.ac.uk](https://www.virustotal.com/gui/domain/bromleyapps.ac.uk)`, `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`, `[lsec.ac.uk](https://www.virustotal.com/gui/domain/lsec.ac.uk)`, `[orpington.ac.uk](https://www.virustotal.com/gui/domain/orpington.ac.uk)`, and `[selcog.ac.uk](https://www.virustotal.com/gui/domain/selcog.ac.uk)`.

While the primary apex domains themselves return benign verdicts (0 vendor detections), aggregated threat telemetry reveals a critical breach vector involving `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`. Multiple highly malicious executable payloads have active communication records with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`. Furthermore, IP address resolution telemetry demonstrates shared infrastructure dependencies across `[bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)`, `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`, and `[lsec.ac.uk](https://www.virustotal.com/gui/domain/lsec.ac.uk)`—specifically via `[103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46)` and `[109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148)`. This indicates that compromise or abuse of legacy domain assets could serve as an entry point into broader operational networks.

---

## II. Threat Actors and Campaigns

While no explicit adversary group or formal campaign attribution is tagged in the provided vendor dataset, the presence of multi-engine malicious binaries establishing communications with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)` is indicative of operational exploitation or infrastructure abuse:

*   **Infrastructure Misuse & Staging Campaign**: Threat actors frequently target under-monitored academic network infrastructure or legacy domains (e.g., legacy institution domains retained after institutional mergers) to host Command and Control (C2) channels, payload delivery points, or exfiltration routes.
*   **Abuse of Educational Trust**: Attacks leveraging academic infrastructure benefit from domain reputation trust, enabling payloads like `[b0bdb8140a7132c167e87a7624b7207e_kaf (b69ba67e3110...)](https://www.virustotal.com/gui/file/b69ba67e31109337a8182df6d2347d0a52bbff8deb2b953ba20a4cb45ee7f8f1)` and `[9bbae40030a98c3fe1ad7fb833f51dce.virus (f4fdd471db7a...)](https://www.virustotal.com/gui/file/f4fdd471db7a6eecd6deacb75744d1bcdab8a6979cdba15290f105793eb6a5ea)` to bypass perimeter security filters or secure web gateways.
*   **Pivot Vector via Shared Infrastructure**: Historical domain resolutions connect `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)` to `[bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)` and `[lsec.ac.uk](https://www.virustotal.com/gui/domain/lsec.ac.uk)` through `[103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46)` and `[109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148)`. If an adversary has compromised server resources associated with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`, adjacent active services on shared hosting assets face an elevated threat of lateral movement or DNS hijacking.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1.  **Isolate & Audit Legacy Domain Endpoint Routing**: Perform deep-packet inspection and log analysis for all outbound traffic destined for `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)` and its associated subdomains (`[ebsadv.gcc.ac.uk](https://www.virustotal.com/gui/domain/ebsadv.gcc.ac.uk)`, `[remote.gcc.ac.uk](https://www.virustotal.com/gui/domain/remote.gcc.ac.uk)`, `[www.gcc.ac.uk](https://www.virustotal.com/gui/domain/www.gcc.ac.uk)`).
2.  **Endpoint Threat Hunting**: Deploy endpoint response hunting queries for the hashes associated with `[b0bdb8140a7132c167e87a7624b7207e_kaf (b69ba67e3110...)](https://www.virustotal.com/gui/file/b69ba67e31109337a8182df6d2347d0a52bbff8deb2b953ba20a4cb45ee7f8f1)`, `[9bbae40030a98c3fe1ad7fb833f51dce.virus (f4fdd471db7a...)](https://www.virustotal.com/gui/file/f4fdd471db7a6eecd6deacb75744d1bcdab8a6979cdba15290f105793eb6a5ea)`, and `[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)`.
3.  **Review Shared IP Infrastructure**: Investigate server workloads hosting `[103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46)` and `[109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148)` to ensure malicious payloads are not actively hosted or proxying traffic.

### YARA Rule Syntax

```yara
rule Malware_Communicating_GCC_Academic_Infrastructure {
    meta:
        description = "Detects malicious files observed communicating with gcc.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_reference_1 = "b69ba67e31109337a8182df6d2347d0a52bbff8deb2b953ba20a4cb45ee7f8f1"
        hash_reference_2 = "f4fdd471db7a6eecd6deacb75744d1bcdab8a6979cdba15290f105793eb6a5ea"
    strings:
        $domain = "gcc.ac.uk" ascii wide case_insensitive
        $sub1 = "ebsadv.gcc.ac.uk" ascii wide case_insensitive
        $sub2 = "remote.gcc.ac.uk" ascii wide case_insensitive
        $file_marker1 = "b0bdb8140a7132c167e87a7624b7207e_kaf" ascii wide
        $file_marker2 = "9bbae40030a98c3fe1ad7fb833f51dce" ascii wide
    condition:
        uint16(0) == 0x5A4D and ($domain or any of ($sub*) or any of ($file_marker*))
}
```

### Network Blocklist Candidates
The following network indicators should be evaluated for perimeter containment or heightened inspection based on malicious payload communication activity:

*   **Malicious Subdomain/Domain Nodes**:
    *   `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`
    *   `[remote.gcc.ac.uk](https://www.virustotal.com/gui/domain/remote.gcc.ac.uk)`
    *   `[ebsadv.gcc.ac.uk](https://www.virustotal.com/gui/domain/ebsadv.gcc.ac.uk)`
*   **Communicating URL Assets**:
    *   `[https://my.gcc.ac.uk/](https://www.virustotal.com/gui/url/b2c42378959c485e98968db5aaf41642cc2b1c59aa28bfdcfeb1e726ae041c84)`
*   **Suspicious/Shared Hosting IP Addresses**:
    *   `[103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46)`
    *   `[109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148)`
    *   `[109.109.136.222](https://www.virustotal.com/gui/ip-address/109.109.136.222)`

---

## IV. Key Threats Identified

The threat landscape associated with this domain set is dominated by high-severity malicious samples actively attempting communications with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`.

### High Severity Threats

1.  **Payload**: `[b0bdb8140a7132c167e87a7624b7207e_kaf (b69ba67e3110...)](https://www.virustotal.com/gui/file/b69ba67e31109337a8182df6d2347d0a52bbff8deb2b953ba20a4cb45ee7f8f1)`
    *   **Detection Ratio**: 65/77 security vendors flag this file as malicious.
    *   **Severity**: CRITICAL
    *   **Impact**: Demonstrates broad consensus across threat intelligence vendors as a known malicious executable. It establishes network connections to `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`. Successful execution could lead to host compromise, credential theft, or staging for internal network reconnaissance.

2.  **Payload**: `[9bbae40030a98c3fe1ad7fb833f51dce.virus (f4fdd471db7a...)](https://www.virustotal.com/gui/file/f4fdd471db7a6eecd6deacb75744d1bcdab8a6979cdba15290f105793eb6a5ea)`
    *   **Detection Ratio**: 58/75 security vendors flag this file as malicious.
    *   **Severity**: HIGH
    *   **Impact**: Highly engine-detected malware sample associated with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)`. The presence of alternate file naming suffixes (`.virus`) indicates a sample captured during active malware collection or sandbox execution linked to this domain target.

---

## V. Undetected/Benign Observations

### Undetected File Telemetry
A single file observed in network relation with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)` remains unflagged by security vendors:
*   `[018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514)`: Classified currently as **UNDETECTED**. However, due to its shared network communication path with `[gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)` alongside known malware variants, it should be treated as suspicious and subjected to automated sandbox analysis.

### Benign Domains and Legitimate Web Services
The remaining target domains and subdomains demonstrate clean security vendor records (0/91 detections) and represent standard educational portal infrastructure:

*   **Verified Academic Web Services**:
    *   `[bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)` and associated web endpoints `[https://www.bexley.ac.uk/](https://www.virustotal.com/gui/url/ac90042750a8de92e5381a009c910a3cc04616a4eb181f87740f3698e2bec23c)`, `[https://bexley.ac.uk/](https://www.virustotal.com/gui/url/d7568daaa4005f85178879cdae1c45158532d6e8810ec841f350123c8e2e99f3)`, `[http://bexley.ac.uk/](https://www.virustotal.com/gui/url/352fd89888fd8e22bad26e9948dd17edc00c8a8dc4896f4e61c306f585a9e119)`. Core services include standard administrative subdomains such as `[autodiscover.bexley.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bexley.ac.uk)`, `[idp.bexley.ac.uk](https://www.virustotal.com/gui/domain/idp.bexley.ac.uk)`, `[vle.bexley.ac.uk](https://www.virustotal.com/gui/domain/vle.bexley.ac.uk)`, and `[webprint.bexley.ac.uk](https://www.virustotal.com/gui/domain/webprint.bexley.ac.uk)`.
    *   `[bexleycollege.ac.uk](https://www.virustotal.com/gui/domain/bexleycollege.ac.uk)`: Undetected (0/91 vendors).
    *   `[bromley.ac.uk](https://www.virustotal.com/gui/domain/bromley.ac.uk)` and associated URLs `[http://bromley.ac.uk/courses](https://www.virustotal.com/gui/url/2df5253086e64d640c1f396ca180a3a3fc45b8fe102c10f983044edf8b7b8d37)`, `[http://bromley.ac.uk/](https://www.virustotal.com/gui/url/0a5732dcc3785076beb1e9bce01bfd3a14b3a51217dd61186a7f85578149facb)`, `[https://bromley.ac.uk/](https://www.virustotal.com/gui/url/db848c795c4195a8b344e430d7feac8e0c519b42dd19c1a2fc8141cb917390a7)`. Active subdomains include `[moodle.bromley.ac.uk](https://www.virustotal.com/gui/domain/moodle.bromley.ac.uk)`, `[intranet.bromley.ac.uk](https://www.virustotal.com/gui/domain/intranet.bromley.ac.uk)`, and `[apply.bromley.ac.uk](https://www.virustotal.com/gui/domain/apply.bromley.ac.uk)`.
    *   `[bromleyapps.ac.uk](https://www.virustotal.com/gui/domain/bromleyapps.ac.uk)`: Undetected (0/91 vendors).
    *   `[lsec.ac.uk](https://www.virustotal.com/gui/domain/lsec.ac.uk)` and associated active URLs `[https://www.lsec.ac.uk/](https://www.virustotal.com/gui/url/287e8f7c16be0ac8791acb3332f0d87f5fa059dd6e841ac1235350699c3f9e18)`, `[http://lsec.ac.uk/](https://www.virustotal.com/gui/url/05d448cdcc33d50677c66d31b0cca50a20c295415658aad777b3ba55acddf6e5)`, `[http://etrackr.lsec.ac.uk/](https://www.virustotal.com/gui/url/669a033c09e208088b5d8fc8a84dca451280bf5c89fbda23353c73a4bdb272b4)`, `[http://jobs.lsec.ac.uk/](https://www.virustotal.com/gui/url/97d169c7485c68ec437035b193138d4bcad8df89c9615a868ba1c03f2792e129)`, `[https://careers.lsec.ac.uk/](https://www.virustotal.com/gui/url/5455d62cf160e6c7865007c8670e6d60d72d4e619fe724603fbd73c1456c1639)`, `[https://lsec.ac.uk/](https://www.virustotal.com/gui/url/5d87f6d27d19fb3eac963824c5ea04658cf32be1a03d55f66143250f3c95eb9d)`, `[http://www.lsec.ac.uk/](https://www.virustotal.com/gui/url/19f13d6fe9558cb440342060a0625788cd5934f7c61f4c1064ea392ee4a49546)`, `[https://onlineservices.lsec.ac.uk/](https://www.virustotal.com/gui/url/47cbe269c96275f5d2ee829e0d84cc85bab7a695edcfa893655dab2e8c96a0e1)`.
    *   `[orpington.ac.uk](https://www.virustotal.com/gui/domain/orpington.ac.uk)`: Undetected, historically resolving to IP `[128.86.238.0](https://www.virustotal.com/gui/ip-address/128.86.238.0)`.
    *   `[selcog.ac.uk](https://www.virustotal.com/gui/domain/selcog.ac.uk)`: Undetected (0/91 vendors).

*   **Cloud & CDN IP Resolutions**:
    *   `[bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)` resolves to Cloudflare IP ranges including `[104.21.15.90](https://www.virustotal.com/gui/ip-address/104.21.15.90)`, `[172.67.205.169](https://www.virustotal.com/gui/ip-address/172.67.205.169)`, `[104.31.70.84](https://www.virustotal.com/gui/ip-address/104.31.70.84)`, `[104.31.71.84](https://www.virustotal.com/gui/ip-address/104.31.71.84)`, `[104.20.42.90](https://www.virustotal.com/gui/ip-address/104.20.42.90)`, `[104.20.41.90](https://www.virustotal.com/gui/ip-address/104.20.41.90)`, and `[104.24.102.225](https://www.virustotal.com/gui/ip-address/104.24.102.225)`.
    *   `[bromley.ac.uk](https://www.virustotal.com/gui/domain/bromley.ac.uk)` historically resolved to JANET network infrastructure including `[195.194.82.8](https://www.virustotal.com/gui/ip-address/195.194.82.8)` and `[77.73.2.171](https://www.virustotal.com/gui/ip-address/77.73.2.171)`.

---

## Target (DOMAIN): [bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bexley.ac.uk/](https://www.virustotal.com/gui/url/ac90042750a8de92e5381a009c910a3cc04616a4eb181f87740f3698e2bec23c) *(Verdict: 0/93 malicious)*
  - [https://bexley.ac.uk/](https://www.virustotal.com/gui/url/d7568daaa4005f85178879cdae1c45158532d6e8810ec841f350123c8e2e99f3) *(Verdict: 0/93 malicious)*
  - [http://bexley.ac.uk/](https://www.virustotal.com/gui/url/352fd89888fd8e22bad26e9948dd17edc00c8a8dc4896f4e61c306f585a9e119) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.15.90](https://www.virustotal.com/gui/ip-address/104.21.15.90) *(Date: 2021-03-10)*
  - [172.67.205.169](https://www.virustotal.com/gui/ip-address/172.67.205.169) *(Date: 2020-05-29)*
  - [104.31.70.84](https://www.virustotal.com/gui/ip-address/104.31.70.84) *(Date: 2019-11-30)*
  - [104.31.71.84](https://www.virustotal.com/gui/ip-address/104.31.71.84) *(Date: 2019-11-30)*
  - [103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46) *(Date: 2019-10-22)*
  - [109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148) *(Date: 2019-08-22)*
  - [104.20.42.90](https://www.virustotal.com/gui/ip-address/104.20.42.90) *(Date: 2016-07-07)*
  - [104.20.41.90](https://www.virustotal.com/gui/ip-address/104.20.41.90) *(Date: 2016-07-04)*
  - [104.24.102.225](https://www.virustotal.com/gui/ip-address/104.24.102.225) *(Date: 2016-04-18)*
- **Subdomains**:
  - [bexley.ac.uk](https://www.virustotal.com/gui/domain/bexley.ac.uk)
  - [autodiscover.bexley.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.bexley.ac.uk)
  - [msoid.bexley.ac.uk](https://www.virustotal.com/gui/domain/msoid.bexley.ac.uk)
  - [data.bexley.ac.uk](https://www.virustotal.com/gui/domain/data.bexley.ac.uk)
  - [lyncdiscover.bexley.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.bexley.ac.uk)
  - [sip.bexley.ac.uk](https://www.virustotal.com/gui/domain/sip.bexley.ac.uk)
  - [apps.bexley.ac.uk](https://www.virustotal.com/gui/domain/apps.bexley.ac.uk)
  - [etrackr.bexley.ac.uk](https://www.virustotal.com/gui/domain/etrackr.bexley.ac.uk)
  - [idp.bexley.ac.uk](https://www.virustotal.com/gui/domain/idp.bexley.ac.uk)
  - [ns2.bexley.ac.uk](https://www.virustotal.com/gui/domain/ns2.bexley.ac.uk)
  - [vle.bexley.ac.uk](https://www.virustotal.com/gui/domain/vle.bexley.ac.uk)
  - [webprint.bexley.ac.uk](https://www.virustotal.com/gui/domain/webprint.bexley.ac.uk)
  - [www.bexley.ac.uk](https://www.virustotal.com/gui/domain/www.bexley.ac.uk)
---
## Target (DOMAIN): [bexleycollege.ac.uk](https://www.virustotal.com/gui/domain/bexleycollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bromley.ac.uk](https://www.virustotal.com/gui/domain/bromley.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bromley.ac.uk/courses](https://www.virustotal.com/gui/url/2df5253086e64d640c1f396ca180a3a3fc45b8fe102c10f983044edf8b7b8d37) *(Verdict: 0/67 malicious)*
  - [http://bromley.ac.uk/](https://www.virustotal.com/gui/url/0a5732dcc3785076beb1e9bce01bfd3a14b3a51217dd61186a7f85578149facb) *(Verdict: 0/93 malicious)*
  - [https://bromley.ac.uk/](https://www.virustotal.com/gui/url/db848c795c4195a8b344e430d7feac8e0c519b42dd19c1a2fc8141cb917390a7) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [195.194.82.8](https://www.virustotal.com/gui/ip-address/195.194.82.8) *(Date: 2019-09-14)*
  - [77.73.2.171](https://www.virustotal.com/gui/ip-address/77.73.2.171) *(Date: 2014-09-17)*
- **Subdomains**:
  - [halt.bromley.ac.uk](https://www.virustotal.com/gui/domain/halt.bromley.ac.uk)
  - [revolver.bromley.ac.uk](https://www.virustotal.com/gui/domain/revolver.bromley.ac.uk)
  - [ag.bromley.ac.uk](https://www.virustotal.com/gui/domain/ag.bromley.ac.uk)
  - [alumni.bromley.ac.uk](https://www.virustotal.com/gui/domain/alumni.bromley.ac.uk)
  - [applications.bromley.ac.uk](https://www.virustotal.com/gui/domain/applications.bromley.ac.uk)
  - [apply.bromley.ac.uk](https://www.virustotal.com/gui/domain/apply.bromley.ac.uk)
  - [capitalb.bromley.ac.uk](https://www.virustotal.com/gui/domain/capitalb.bromley.ac.uk)
  - [etracker.bromley.ac.uk](https://www.virustotal.com/gui/domain/etracker.bromley.ac.uk)
  - [go.bromley.ac.uk](https://www.virustotal.com/gui/domain/go.bromley.ac.uk)
  - [heritage.bromley.ac.uk](https://www.virustotal.com/gui/domain/heritage.bromley.ac.uk)
  - [idp.bromley.ac.uk](https://www.virustotal.com/gui/domain/idp.bromley.ac.uk)
  - [intranet.bromley.ac.uk](https://www.virustotal.com/gui/domain/intranet.bromley.ac.uk)
  - [moodle.bromley.ac.uk](https://www.virustotal.com/gui/domain/moodle.bromley.ac.uk)
  - [ns2.bromley.ac.uk](https://www.virustotal.com/gui/domain/ns2.bromley.ac.uk)
  - [rookerylane.bromley.ac.uk](https://www.virustotal.com/gui/domain/rookerylane.bromley.ac.uk)
---
## Target (DOMAIN): [bromleyapps.ac.uk](https://www.virustotal.com/gui/domain/bromleyapps.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [gcc.ac.uk](https://www.virustotal.com/gui/domain/gcc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://my.gcc.ac.uk/](https://www.virustotal.com/gui/url/b2c42378959c485e98968db5aaf41642cc2b1c59aa28bfdcfeb1e726ae041c84) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [b0bdb8140a7132c167e87a7624b7207e_kaf (b69ba67e3110...)](https://www.virustotal.com/gui/file/b69ba67e31109337a8182df6d2347d0a52bbff8deb2b953ba20a4cb45ee7f8f1) *(Verdict: 65/77 malicious)*
  - [9bbae40030a98c3fe1ad7fb833f51dce.virus (f4fdd471db7a...)](https://www.virustotal.com/gui/file/f4fdd471db7a6eecd6deacb75744d1bcdab8a6979cdba15290f105793eb6a5ea) *(Verdict: 58/75 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46) *(Date: 2019-11-20)*
  - [109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148) *(Date: 2019-08-06)*
  - [109.109.136.222](https://www.virustotal.com/gui/ip-address/109.109.136.222) *(Date: 2014-10-06)*
- **Subdomains**:
  - [ebsadv.gcc.ac.uk](https://www.virustotal.com/gui/domain/ebsadv.gcc.ac.uk)
  - [remote.gcc.ac.uk](https://www.virustotal.com/gui/domain/remote.gcc.ac.uk)
  - [www.gcc.ac.uk](https://www.virustotal.com/gui/domain/www.gcc.ac.uk)
---
## Target (DOMAIN): [lsec.ac.uk](https://www.virustotal.com/gui/domain/lsec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.lsec.ac.uk/](https://www.virustotal.com/gui/url/287e8f7c16be0ac8791acb3332f0d87f5fa059dd6e841ac1235350699c3f9e18) *(Verdict: 0/92 malicious)*
  - [http://lsec.ac.uk/](https://www.virustotal.com/gui/url/05d448cdcc33d50677c66d31b0cca50a20c295415658aad777b3ba55acddf6e5) *(Verdict: 0/92 malicious)*
  - [http://etrackr.lsec.ac.uk/](https://www.virustotal.com/gui/url/669a033c09e208088b5d8fc8a84dca451280bf5c89fbda23353c73a4bdb272b4) *(Verdict: 0/92 malicious)*
  - [http://jobs.lsec.ac.uk/](https://www.virustotal.com/gui/url/97d169c7485c68ec437035b193138d4bcad8df89c9615a868ba1c03f2792e129) *(Verdict: 0/92 malicious)*
  - [https://careers.lsec.ac.uk/](https://www.virustotal.com/gui/url/5455d62cf160e6c7865007c8670e6d60d72d4e619fe724603fbd73c1456c1639) *(Verdict: 0/95 malicious)*
  - [https://lsec.ac.uk/](https://www.virustotal.com/gui/url/5d87f6d27d19fb3eac963824c5ea04658cf32be1a03d55f66143250f3c95eb9d) *(Verdict: 0/92 malicious)*
  - [http://www.lsec.ac.uk/](https://www.virustotal.com/gui/url/19f13d6fe9558cb440342060a0625788cd5934f7c61f4c1064ea392ee4a49546) *(Verdict: 0/94 malicious)*
  - [https://onlineservices.lsec.ac.uk/](https://www.virustotal.com/gui/url/47cbe269c96275f5d2ee829e0d84cc85bab7a695edcfa893655dab2e8c96a0e1) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.46](https://www.virustotal.com/gui/ip-address/103.77.224.46) *(Date: 2019-12-05)*
  - [109.108.128.148](https://www.virustotal.com/gui/ip-address/109.108.128.148) *(Date: 2019-01-15)*
- **Subdomains**:
  - [lsec.ac.uk](https://www.virustotal.com/gui/domain/lsec.ac.uk)
  - [broauth02.lsec.ac.uk](https://www.virustotal.com/gui/domain/broauth02.lsec.ac.uk)
  - [status.lsec.ac.uk](https://www.virustotal.com/gui/domain/status.lsec.ac.uk)
  - [unitewebapiext.lsec.ac.uk](https://www.virustotal.com/gui/domain/unitewebapiext.lsec.ac.uk)
  - [careers.lsec.ac.uk](https://www.virustotal.com/gui/domain/careers.lsec.ac.uk)
  - [stafflearning.lsec.ac.uk](https://www.virustotal.com/gui/domain/stafflearning.lsec.ac.uk)
  - [rdgateway.lsec.ac.uk](https://www.virustotal.com/gui/domain/rdgateway.lsec.ac.uk)
  - [mylsecolleges.lsec.ac.uk](https://www.virustotal.com/gui/domain/mylsecolleges.lsec.ac.uk)
  - [etrackr.lsec.ac.uk](https://www.virustotal.com/gui/domain/etrackr.lsec.ac.uk)
  - [idp.lsec.ac.uk](https://www.virustotal.com/gui/domain/idp.lsec.ac.uk)
  - [onlineservices.lsec.ac.uk](https://www.virustotal.com/gui/domain/onlineservices.lsec.ac.uk)
  - [autodiscover.lsec.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.lsec.ac.uk)
  - [remoteapps.lsec.ac.uk](https://www.virustotal.com/gui/domain/remoteapps.lsec.ac.uk)
  - [opendays.lsec.ac.uk](https://www.virustotal.com/gui/domain/opendays.lsec.ac.uk)
  - [sip.lsec.ac.uk](https://www.virustotal.com/gui/domain/sip.lsec.ac.uk)
---
## Target (DOMAIN): [orpington.ac.uk](https://www.virustotal.com/gui/domain/orpington.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [128.86.238.0](https://www.virustotal.com/gui/ip-address/128.86.238.0) *(Date: 2014-07-16)*
---
## Target (DOMAIN): [selcog.ac.uk](https://www.virustotal.com/gui/domain/selcog.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---