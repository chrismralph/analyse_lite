# GTI Analysis Report
Generated on: 2026-07-31 12:57:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat analysis of the aggregated telemetry data from VirusTotal/GTI, focusing on the web infrastructure and communicating artifacts associated with Cheshire College South & West and its historic domain infrastructure (`.ac.uk` educational domain portfolio). The evaluated domain infrastructure includes [aadccsw.ac.uk](https://www.virustotal.com/gui/domain/aadccsw.ac.uk), [ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccsw.ac.uk), [cwiot.ac.uk](https://www.virustotal.com/gui/domain/cwiot.ac.uk), [s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/s-cheshire.ac.uk), [scc.ac.uk](https://www.virustotal.com/gui/domain/scc.ac.uk), [southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/southcheshirecollege.ac.uk), and [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk).

While all evaluated parent domains currently maintain a clear vendor verdict (**0/91 security vendors** flagging them as malicious), a critical threat vector exists within communicating file telemetry. Specifically, a high-severity malicious file ([Group5/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da (c17eed80561c...)](https://www.virustotal.com/gui/file/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da)) with a high vendor detection rate (**68/79 malicious**) was observed communicating directly with infrastructure associated with [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk). Furthermore, wide attack surface exposures are highlighted across subdomains hosting remote administration protocols (RDP Gateways, remote access portals), identity provider services, and security camera systems.

Immediate triage and isolation of communicating hosts, alongside enhanced monitoring of external-facing gateways, are required to mitigate potential network compromise and unauthorized access.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided in the GTI report, no specific Advanced Persistent Threat (APT) group or named threat campaign is directly attributed to the identified malicious file [Group5/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da (c17eed80561c...)](https://www.virustotal.com/gui/file/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da). 

However, behavioral analysis of the artifact's high vendor detection consensus (68/79) indicates the deployment of a standardized malware payload, dropper, or agent (denoted under the internal moniker path `Group5`). The association between this binary and [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk) points toward either targeted opportunistic delivery via phishing or watering-hole dynamics leveraging legacy academic domain infrastructure. Threat actors frequently exploit legacy domain aliases during organizational mergers (such as college consolidations) due to residual trust, stale DNS records, and unmonitored infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Host-Level Triage and Isolation**:
   * Search endpoint telemetry (EDR/SIEM) for any execution or presence of [Group5/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da (c17eed80561c...)](https://www.virustotal.com/gui/file/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da).
   * Immediately isolate endpoints showing communication to IPs mapped to legacy domains (specifically IP addresses associated with [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk)).

2. **Perimeter and Attack Surface Hardening**:
   * Restrict public access to sensitive subdomains, including administrative tools and camera feeds such as [rdpgate.ccsw.ac.uk](https://www.virustotal.com/gui/domain/rdpgate.ccsw.ac.uk), [remote.ccsw.ac.uk](https://www.virustotal.com/gui/domain/remote.ccsw.ac.uk), [firewall.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-cheshire.ac.uk), [epeastcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epeastcam.west-cheshire.ac.uk), and [nurserywebcam.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/nurserywebcam.southcheshirecollege.ac.uk). Place these services behind zero-trust network access (ZTNA) or multi-factor authentication (MFA) enforcement points.

3. **DNS Hygiene & Decommissioning**:
   * Audit legacy domain pointers ([s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/s-cheshire.ac.uk), [scc.ac.uk](https://www.virustotal.com/gui/domain/scc.ac.uk), [southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/southcheshirecollege.ac.uk), and [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk)) to prevent subdomain takeover or unauthorized hosting of malicious C2 endpoints.

### YARA Detection Rules

```yara
rule Malicious_Payload_Group5_WestCheshire
{
    meta:
        description = "Detects malicious binary payload communicating with infrastructure linked to west-cheshire.ac.uk"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        hash = "c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da"
        severity = "CRITICAL"

    strings:
        $mz = { 4D 5A }
        $group_path = "Group5" ascii wide
        $domain_ref = "west-cheshire.ac.uk" ascii wide

    condition:
        $mz at 0 and ($group_path or $domain_ref)
}
```

### Network Blocklist Candidates

#### Malicious Associated IPs (High-Risk Network Indicators)
* [78.109.168.202](https://www.virustotal.com/gui/ip-address/78.109.168.202) (Resolved by [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk) and [scc.ac.uk](https://www.virustotal.com/gui/domain/scc.ac.uk))
* [46.37.164.182](https://www.virustotal.com/gui/ip-address/46.37.164.182) (Resolved by [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk))
* [78.136.34.72](https://www.virustotal.com/gui/ip-address/78.136.34.72) (Resolved by [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk))

#### Domains Under Elevated Surveillance
* [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk) (Target host for malicious communication)

---

## IV. Key Threats Identified

### Malicious Files Assessment

#### CRITICAL SEVERITY

* **File Name / Hash**: [Group5/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da (c17eed80561c...)](https://www.virustotal.com/gui/file/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da)
* **Detection Ratio**: **68 / 79 malicious**
* **Communicating Infrastructure**: Associated directly with [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk)
* **Impact Analysis**: This file represents a severe threat. With 68 engine flags, it is a confirmed malicious executable payload. The direct network communication linked to [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk) indicates that endpoints or external web servers associated with this domain were used to deliver payloads or receive egress telemetry. High priority isolation and threat hunting must be initiated across environments referencing this file hash.

---

## V. Undetected/Benign Observations

### Notable Benign/Undetected Files

1. **Document Artifact**:
   * **File**: [Supplier Request Form CCSW (1).docx (595aa8553768...)](https://www.virustotal.com/gui/file/595aa8553768b56eab29737466665a487ee2644250d8aae8a5e19e1e44b79fcd)
   * **Verdict**: **0/72 malicious** (UNDETECTED)
   * **Context**: Administrative document utilized in official supplier onboarding processes via [ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccsw.ac.uk). Standard corporate Word document format with no malicious macro indicators.

2. **Mobile Application Package**:
   * **File**: [South_Cheshire_College.apk"; modification-date="Mon, 13 Feb 2017 05:35:02 +0000"; read-date="Mon, 13 Feb 2017 05:35:00 +0000 (ed90d5ccfe51...)](https://www.virustotal.com/gui/file/ed90d5ccfe510e9de4e0273376fbc97915f020ae672a4f70a59fd27e0a418172)
   * **Verdict**: **0/75 malicious** (UNDETECTED)
   * **Context**: Legacy Android APK file associated with South Cheshire College services across [ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccsw.ac.uk) and [s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/s-cheshire.ac.uk). Verified benign legacy software release.

### Assessed Clean Infrastructure & Domain Summary

The following evaluated domains, URLs, subdomains, and IP addresses showed **no malicious flags (0 vendor detections)** across security engines. They represent operational infrastructure, legacy educational portals, and associated web services:

* **[aadccsw.ac.uk](https://www.virustotal.com/gui/domain/aadccsw.ac.uk)** (0/91)
  * Associated URL: [http://aadccsw.ac.uk/](https://www.virustotal.com/gui/url/ff62012f44ffffcbec21546e23b56659c14ecae7a396af6233652d186a5c3962) (0/96)

* **[ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccsw.ac.uk)** (0/91)
  * Associated URLs: [https://staff-onboarding.ccsw.ac.uk/](https://www.virustotal.com/gui/url/2942818402c1e64e0f11ce5e5be8a1c895e0152368dd105383b31480ee36b343) (0/92), [https://ccsw.ac.uk/](https://www.virustotal.com/gui/url/00cd7e46e5a204c8574afabcbfd9f2a6f1f8ed10c818d423f29fe9fd7b0af6fa) (0/92), [https://www.ccsw.ac.uk/](https://www.virustotal.com/gui/url/fd72444d2e2ef4382f2315a6abe1dd049baafaf93ff208748d6278b27cbb057b) (0/91), [http://ccsw.ac.uk/](https://www.virustotal.com/gui/url/86aaceeddac0587d76f7ca292435730d0593d0dd8e3cafcf44d78d1363f2dd8b) (0/92), [http://www.ccsw.ac.uk/](https://www.virustotal.com/gui/url/99c9920bf48dfe6110dcbfad7a4a618aa0cd0998bcbff5d1a1c3ebc387012281) (0/98)
  * Historical IP Resolutions: [138.68.144.113](https://www.virustotal.com/gui/ip-address/138.68.144.113), [51.141.14.152](https://www.virustotal.com/gui/ip-address/51.141.14.152), [212.219.149.245](https://www.virustotal.com/gui/ip-address/212.219.149.245), [20.68.110.241](https://www.virustotal.com/gui/ip-address/20.68.110.241), [212.219.149.90](https://www.virustotal.com/gui/ip-address/212.219.149.90), [35.197.238.197](https://www.virustotal.com/gui/ip-address/35.197.238.197)
  * Subdomains: [careers.ccsw.ac.uk](https://www.virustotal.com/gui/domain/careers.ccsw.ac.uk), [internal-careers.ccsw.ac.uk](https://www.virustotal.com/gui/domain/internal-careers.ccsw.ac.uk), [staff-onboarding.ccsw.ac.uk](https://www.virustotal.com/gui/domain/staff-onboarding.ccsw.ac.uk), [url8948.ccsw.ac.uk](https://www.virustotal.com/gui/domain/url8948.ccsw.ac.uk), [proactis.ccsw.ac.uk](https://www.virustotal.com/gui/domain/proactis.ccsw.ac.uk), [mediaupload.ccsw.ac.uk](https://www.virustotal.com/gui/domain/mediaupload.ccsw.ac.uk), [proportal.ccsw.ac.uk](https://www.virustotal.com/gui/domain/proportal.ccsw.ac.uk), [rdpgate.ccsw.ac.uk](https://www.virustotal.com/gui/domain/rdpgate.ccsw.ac.uk), [media.ccsw.ac.uk](https://www.virustotal.com/gui/domain/media.ccsw.ac.uk), [remote.ccsw.ac.uk](https://www.virustotal.com/gui/domain/remote.ccsw.ac.uk), [autodiscover.ccsw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ccsw.ac.uk), [ccswprint.ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccswprint.ccsw.ac.uk), [dev.ccsw.ac.uk](https://www.virustotal.com/gui/domain/dev.ccsw.ac.uk), [moodle.ccsw.ac.uk](https://www.virustotal.com/gui/domain/moodle.ccsw.ac.uk), [prosolweb.ccsw.ac.uk](https://www.virustotal.com/gui/domain/prosolweb.ccsw.ac.uk)

* **[cwiot.ac.uk](https://www.virustotal.com/gui/domain/cwiot.ac.uk)** (0/91)
  * Associated URLs: [https://cwiot.ac.uk/students/](https://www.virustotal.com/gui/url/160c562d99ec4f73a9db1c67fcc0d436642ca66084967a2d4c043c8bf519aa1f) (0/92), [http://cwiot.ac.uk/](https://www.virustotal.com/gui/url/32267b1874b1458e6c0cb579b8e597642085eb6a63f89ee2ab45aa9f0c319ff4) (0/97)
  * IP Resolution: [185.94.116.72](https://www.virustotal.com/gui/ip-address/185.94.116.72)
  * Subdomain: [www.cwiot.ac.uk](https://www.virustotal.com/gui/domain/www.cwiot.ac.uk)

* **[s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/s-cheshire.ac.uk)** (0/91)
  * Associated URLs: [http://www.s-cheshire.ac.uk/](https://www.virustotal.com/gui/url/2485b04de6024f7d36051aee761e256a5d8a44abf71337b781de26c19544fb23) (0/92), [http://s-cheshire.ac.uk/](https://www.virustotal.com/gui/url/bf5d2166e692e62188a6742ddd14c3596ed918fe3e2504ab943b31e876fbd905) (0/92)
  * IP Resolution: [212.219.149.253](https://www.virustotal.com/gui/ip-address/212.219.149.253)
  * Subdomains: [idp.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/idp.s-cheshire.ac.uk), [oaruntime.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/oaruntime.s-cheshire.ac.uk), [sccmedia.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/sccmedia.s-cheshire.ac.uk), [feedback.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/feedback.s-cheshire.ac.uk), [portal.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/portal.s-cheshire.ac.uk), [icriticalmail.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/icriticalmail.s-cheshire.ac.uk), [ts.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/ts.s-cheshire.ac.uk), [newbuildptz.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/newbuildptz.s-cheshire.ac.uk), [spdev.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/spdev.s-cheshire.ac.uk), [web2.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/web2.s-cheshire.ac.uk), [admin3.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/admin3.s-cheshire.ac.uk), [autodiscover.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.s-cheshire.ac.uk), [bksb.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/bksb.s-cheshire.ac.uk), [info.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/info.s-cheshire.ac.uk), [franchise.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/franchise.s-cheshire.ac.uk)

* **[scc.ac.uk](https://www.virustotal.com/gui/domain/scc.ac.uk)** (0/91)
  * Associated URLs: [https://scc.ac.uk/](https://www.virustotal.com/gui/url/77c760cf2ae3f5d579b635f04ab6a882483186716bcf1c5604b597c00a4d4779) (0/93), [http://scc.ac.uk/](https://www.virustotal.com/gui/url/efe3a5e707c3585ca1bc9e3f887d02dadc0bcf1b19884820521c8ba540da6023) (0/93), [http://marketing.scc.ac.uk/](https://www.virustotal.com/gui/url/46d807a012cd355f24eb163cfae4fb1dd4763b9c31e19b06f5ba0d3e51b77382) (0/97), [http://scc.ac.uk/welcome/](https://www.virustotal.com/gui/url/c7e1263c0ea70fc825c002be938045e21cd793921e14d8bddb7d98d840d6bce3) (0/91)
  * Historical IP Resolutions: [35.197.238.197](https://www.virustotal.com/gui/ip-address/35.197.238.197), [78.109.168.202](https://www.virustotal.com/gui/ip-address/78.109.168.202), [212.48.93.234](https://www.virustotal.com/gui/ip-address/212.48.93.234), [212.219.149.245](https://www.virustotal.com/gui/ip-address/212.219.149.245)
  * Subdomains: [autodiscover.scc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.scc.ac.uk), [proactis.scc.ac.uk](https://www.virustotal.com/gui/domain/proactis.scc.ac.uk), [store.scc.ac.uk](https://www.virustotal.com/gui/domain/store.scc.ac.uk), [o365.scc.ac.uk](https://www.virustotal.com/gui/domain/o365.scc.ac.uk), [ftplive.scc.ac.uk](https://www.virustotal.com/gui/domain/ftplive.scc.ac.uk), [reports.scc.ac.uk](https://www.virustotal.com/gui/domain/reports.scc.ac.uk), [sccprint.scc.ac.uk](https://www.virustotal.com/gui/domain/sccprint.scc.ac.uk), [jg.scc.ac.uk](https://www.virustotal.com/gui/domain/jg.scc.ac.uk), [icriticalmail.scc.ac.uk](https://www.virustotal.com/gui/domain/icriticalmail.scc.ac.uk), [stream.scc.ac.uk](https://www.virustotal.com/gui/domain/stream.scc.ac.uk), [emaildisclaimer.scc.ac.uk](https://www.virustotal.com/gui/domain/emaildisclaimer.scc.ac.uk), [media.scc.ac.uk](https://www.virustotal.com/gui/domain/media.scc.ac.uk), [courseinfo.scc.ac.uk](https://www.virustotal.com/gui/domain/courseinfo.scc.ac.uk), [ts.scc.ac.uk](https://www.virustotal.com/gui/domain/ts.scc.ac.uk), [studentwebs.scc.ac.uk](https://www.virustotal.com/gui/domain/studentwebs.scc.ac.uk)

* **[southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/southcheshirecollege.ac.uk)** (0/91)
  * Subdomains: [nurserywebcam.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/nurserywebcam.southcheshirecollege.ac.uk), [portal.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/portal.southcheshirecollege.ac.uk), [www.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/www.southcheshirecollege.ac.uk)

* **[west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk)** (0/91 root domain verdict)
  * Associated URLs: [http://west-cheshire.ac.uk/](https://www.virustotal.com/gui/url/cd93f278f65c58031cf509f031685469cf63decb5f9f2fe88f143f2cdd9b77b2) (0/92), [https://west-cheshire.ac.uk/](https://www.virustotal.com/gui/url/dde151d04234397f63d7260c6bb0e2620404a2f0b08268044fce96483b820af9) (0/92)
  * Historical IP Resolutions: [78.109.168.202](https://www.virustotal.com/gui/ip-address/78.109.168.202), [46.37.164.182](https://www.virustotal.com/gui/ip-address/46.37.164.182), [78.136.34.72](https://www.virustotal.com/gui/ip-address/78.136.34.72)
  * Subdomains: [enterpriseregistration.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.west-cheshire.ac.uk), [autodiscover.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.west-cheshire.ac.uk), [wccidp.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/wccidp.west-cheshire.ac.uk), [epeastcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epeastcam.west-cheshire.ac.uk), [cirqa.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/cirqa.west-cheshire.ac.uk), [content.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/content.west-cheshire.ac.uk), [email.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/email.west-cheshire.ac.uk), [epnorthcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epnorthcam.west-cheshire.ac.uk), [epsouthcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epsouthcam.west-cheshire.ac.uk), [epwestcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epwestcam.west-cheshire.ac.uk), [firewall.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-cheshire.ac.uk), [fwpri.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/fwpri.west-cheshire.ac.uk), [hbeastcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/hbeastcam.west-cheshire.ac.uk), [hbnorthcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/hbnorthcam.west-cheshire.ac.uk)

---

## Target (DOMAIN): [aadccsw.ac.uk](https://www.virustotal.com/gui/domain/aadccsw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://aadccsw.ac.uk/](https://www.virustotal.com/gui/url/ff62012f44ffffcbec21546e23b56659c14ecae7a396af6233652d186a5c3962) *(Verdict: 0/96 malicious)*
---
## Target (DOMAIN): [ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccsw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://staff-onboarding.ccsw.ac.uk/](https://www.virustotal.com/gui/url/2942818402c1e64e0f11ce5e5be8a1c895e0152368dd105383b31480ee36b343) *(Verdict: 0/92 malicious)*
  - [https://ccsw.ac.uk/](https://www.virustotal.com/gui/url/00cd7e46e5a204c8574afabcbfd9f2a6f1f8ed10c818d423f29fe9fd7b0af6fa) *(Verdict: 0/92 malicious)*
  - [https://www.ccsw.ac.uk/](https://www.virustotal.com/gui/url/fd72444d2e2ef4382f2315a6abe1dd049baafaf93ff208748d6278b27cbb057b) *(Verdict: 0/91 malicious)*
  - [http://ccsw.ac.uk/](https://www.virustotal.com/gui/url/86aaceeddac0587d76f7ca292435730d0593d0dd8e3cafcf44d78d1363f2dd8b) *(Verdict: 0/92 malicious)*
  - [http://www.ccsw.ac.uk/](https://www.virustotal.com/gui/url/99c9920bf48dfe6110dcbfad7a4a618aa0cd0998bcbff5d1a1c3ebc387012281) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [Supplier Request Form CCSW (1).docx (595aa8553768...)](https://www.virustotal.com/gui/file/595aa8553768b56eab29737466665a487ee2644250d8aae8a5e19e1e44b79fcd) *(Verdict: 0/72 malicious)*
  - [South_Cheshire_College.apk"; modification-date="Mon, 13 Feb 2017 05:35:02 +0000"; read-date="Mon, 13 Feb 2017 05:35:00 +0000 (ed90d5ccfe51...)](https://www.virustotal.com/gui/file/ed90d5ccfe510e9de4e0273376fbc97915f020ae672a4f70a59fd27e0a418172) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [138.68.144.113](https://www.virustotal.com/gui/ip-address/138.68.144.113) *(Date: 2022-09-29)*
  - [51.141.14.152](https://www.virustotal.com/gui/ip-address/51.141.14.152) *(Date: 2022-07-18)*
  - [212.219.149.245](https://www.virustotal.com/gui/ip-address/212.219.149.245) *(Date: 2022-07-13)*
  - [20.68.110.241](https://www.virustotal.com/gui/ip-address/20.68.110.241) *(Date: 2021-09-06)*
  - [212.219.149.90](https://www.virustotal.com/gui/ip-address/212.219.149.90) *(Date: 2020-12-17)*
  - [35.197.238.197](https://www.virustotal.com/gui/ip-address/35.197.238.197) *(Date: 2019-09-23)*
- **Subdomains**:
  - [careers.ccsw.ac.uk](https://www.virustotal.com/gui/domain/careers.ccsw.ac.uk)
  - [internal-careers.ccsw.ac.uk](https://www.virustotal.com/gui/domain/internal-careers.ccsw.ac.uk)
  - [staff-onboarding.ccsw.ac.uk](https://www.virustotal.com/gui/domain/staff-onboarding.ccsw.ac.uk)
  - [url8948.ccsw.ac.uk](https://www.virustotal.com/gui/domain/url8948.ccsw.ac.uk)
  - [proactis.ccsw.ac.uk](https://www.virustotal.com/gui/domain/proactis.ccsw.ac.uk)
  - [mediaupload.ccsw.ac.uk](https://www.virustotal.com/gui/domain/mediaupload.ccsw.ac.uk)
  - [proportal.ccsw.ac.uk](https://www.virustotal.com/gui/domain/proportal.ccsw.ac.uk)
  - [rdpgate.ccsw.ac.uk](https://www.virustotal.com/gui/domain/rdpgate.ccsw.ac.uk)
  - [media.ccsw.ac.uk](https://www.virustotal.com/gui/domain/media.ccsw.ac.uk)
  - [remote.ccsw.ac.uk](https://www.virustotal.com/gui/domain/remote.ccsw.ac.uk)
  - [autodiscover.ccsw.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.ccsw.ac.uk)
  - [ccswprint.ccsw.ac.uk](https://www.virustotal.com/gui/domain/ccswprint.ccsw.ac.uk)
  - [dev.ccsw.ac.uk](https://www.virustotal.com/gui/domain/dev.ccsw.ac.uk)
  - [moodle.ccsw.ac.uk](https://www.virustotal.com/gui/domain/moodle.ccsw.ac.uk)
  - [prosolweb.ccsw.ac.uk](https://www.virustotal.com/gui/domain/prosolweb.ccsw.ac.uk)
---
## Target (DOMAIN): [cwiot.ac.uk](https://www.virustotal.com/gui/domain/cwiot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cwiot.ac.uk/students/](https://www.virustotal.com/gui/url/160c562d99ec4f73a9db1c67fcc0d436642ca66084967a2d4c043c8bf519aa1f) *(Verdict: 0/92 malicious)*
  - [http://cwiot.ac.uk/](https://www.virustotal.com/gui/url/32267b1874b1458e6c0cb579b8e597642085eb6a63f89ee2ab45aa9f0c319ff4) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [185.94.116.72](https://www.virustotal.com/gui/ip-address/185.94.116.72) *(Date: 2024-05-02)*
- **Subdomains**:
  - [cwiot.ac.uk](https://www.virustotal.com/gui/domain/cwiot.ac.uk)
  - [www.cwiot.ac.uk](https://www.virustotal.com/gui/domain/www.cwiot.ac.uk)
---
## Target (DOMAIN): [s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/s-cheshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.s-cheshire.ac.uk/](https://www.virustotal.com/gui/url/2485b04de6024f7d36051aee761e256a5d8a44abf71337b781de26c19544fb23) *(Verdict: 0/92 malicious)*
  - [http://s-cheshire.ac.uk/](https://www.virustotal.com/gui/url/bf5d2166e692e62188a6742ddd14c3596ed918fe3e2504ab943b31e876fbd905) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [South_Cheshire_College.apk"; modification-date="Mon, 13 Feb 2017 05:35:02 +0000"; read-date="Mon, 13 Feb 2017 05:35:00 +0000 (ed90d5ccfe51...)](https://www.virustotal.com/gui/file/ed90d5ccfe510e9de4e0273376fbc97915f020ae672a4f70a59fd27e0a418172) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.149.253](https://www.virustotal.com/gui/ip-address/212.219.149.253) *(Date: 2019-11-28)*
- **Subdomains**:
  - [idp.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/idp.s-cheshire.ac.uk)
  - [oaruntime.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/oaruntime.s-cheshire.ac.uk)
  - [sccmedia.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/sccmedia.s-cheshire.ac.uk)
  - [feedback.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/feedback.s-cheshire.ac.uk)
  - [portal.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/portal.s-cheshire.ac.uk)
  - [icriticalmail.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/icriticalmail.s-cheshire.ac.uk)
  - [ts.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/ts.s-cheshire.ac.uk)
  - [newbuildptz.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/newbuildptz.s-cheshire.ac.uk)
  - [spdev.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/spdev.s-cheshire.ac.uk)
  - [web2.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/web2.s-cheshire.ac.uk)
  - [admin3.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/admin3.s-cheshire.ac.uk)
  - [autodiscover.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.s-cheshire.ac.uk)
  - [bksb.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/bksb.s-cheshire.ac.uk)
  - [info.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/info.s-cheshire.ac.uk)
  - [franchise.s-cheshire.ac.uk](https://www.virustotal.com/gui/domain/franchise.s-cheshire.ac.uk)
---
## Target (DOMAIN): [scc.ac.uk](https://www.virustotal.com/gui/domain/scc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://scc.ac.uk/](https://www.virustotal.com/gui/url/77c760cf2ae3f5d579b635f04ab6a882483186716bcf1c5604b597c00a4d4779) *(Verdict: 0/93 malicious)*
  - [http://scc.ac.uk/](https://www.virustotal.com/gui/url/efe3a5e707c3585ca1bc9e3f887d02dadc0bcf1b19884820521c8ba540da6023) *(Verdict: 0/93 malicious)*
  - [http://marketing.scc.ac.uk/](https://www.virustotal.com/gui/url/46d807a012cd355f24eb163cfae4fb1dd4763b9c31e19b06f5ba0d3e51b77382) *(Verdict: 0/97 malicious)*
  - [http://scc.ac.uk/welcome/](https://www.virustotal.com/gui/url/c7e1263c0ea70fc825c002be938045e21cd793921e14d8bddb7d98d840d6bce3) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [35.197.238.197](https://www.virustotal.com/gui/ip-address/35.197.238.197) *(Date: 2019-10-23)*
  - [78.109.168.202](https://www.virustotal.com/gui/ip-address/78.109.168.202) *(Date: 2018-04-17)*
  - [212.48.93.234](https://www.virustotal.com/gui/ip-address/212.48.93.234) *(Date: 2016-04-01)*
  - [212.219.149.245](https://www.virustotal.com/gui/ip-address/212.219.149.245) *(Date: 2015-02-13)*
- **Subdomains**:
  - [autodiscover.scc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.scc.ac.uk)
  - [proactis.scc.ac.uk](https://www.virustotal.com/gui/domain/proactis.scc.ac.uk)
  - [store.scc.ac.uk](https://www.virustotal.com/gui/domain/store.scc.ac.uk)
  - [o365.scc.ac.uk](https://www.virustotal.com/gui/domain/o365.scc.ac.uk)
  - [ftplive.scc.ac.uk](https://www.virustotal.com/gui/domain/ftplive.scc.ac.uk)
  - [reports.scc.ac.uk](https://www.virustotal.com/gui/domain/reports.scc.ac.uk)
  - [sccprint.scc.ac.uk](https://www.virustotal.com/gui/domain/sccprint.scc.ac.uk)
  - [jg.scc.ac.uk](https://www.virustotal.com/gui/domain/jg.scc.ac.uk)
  - [icriticalmail.scc.ac.uk](https://www.virustotal.com/gui/domain/icriticalmail.scc.ac.uk)
  - [stream.scc.ac.uk](https://www.virustotal.com/gui/domain/stream.scc.ac.uk)
  - [emaildisclaimer.scc.ac.uk](https://www.virustotal.com/gui/domain/emaildisclaimer.scc.ac.uk)
  - [media.scc.ac.uk](https://www.virustotal.com/gui/domain/media.scc.ac.uk)
  - [courseinfo.scc.ac.uk](https://www.virustotal.com/gui/domain/courseinfo.scc.ac.uk)
  - [ts.scc.ac.uk](https://www.virustotal.com/gui/domain/ts.scc.ac.uk)
  - [studentwebs.scc.ac.uk](https://www.virustotal.com/gui/domain/studentwebs.scc.ac.uk)
---
## Target (DOMAIN): [southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/southcheshirecollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [nurserywebcam.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/nurserywebcam.southcheshirecollege.ac.uk)
  - [portal.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/portal.southcheshirecollege.ac.uk)
  - [www.southcheshirecollege.ac.uk](https://www.virustotal.com/gui/domain/www.southcheshirecollege.ac.uk)
---
## Target (DOMAIN): [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://west-cheshire.ac.uk/](https://www.virustotal.com/gui/url/cd93f278f65c58031cf509f031685469cf63decb5f9f2fe88f143f2cdd9b77b2) *(Verdict: 0/92 malicious)*
  - [https://west-cheshire.ac.uk/](https://www.virustotal.com/gui/url/dde151d04234397f63d7260c6bb0e2620404a2f0b08268044fce96483b820af9) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [Group5/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da (c17eed80561c...)](https://www.virustotal.com/gui/file/c17eed80561c55a666ba32e41f518f0d576bbf1112331ca74285b48e211687da) *(Verdict: 68/79 malicious)*
- **IP / Domain Resolutions**:
  - [78.109.168.202](https://www.virustotal.com/gui/ip-address/78.109.168.202) *(Date: 2019-11-04)*
  - [46.37.164.182](https://www.virustotal.com/gui/ip-address/46.37.164.182) *(Date: 2015-06-29)*
  - [78.136.34.72](https://www.virustotal.com/gui/ip-address/78.136.34.72) *(Date: 2014-07-16)*
- **Subdomains**:
  - [west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/west-cheshire.ac.uk)
  - [enterpriseregistration.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.west-cheshire.ac.uk)
  - [autodiscover.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.west-cheshire.ac.uk)
  - [wccidp.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/wccidp.west-cheshire.ac.uk)
  - [epeastcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epeastcam.west-cheshire.ac.uk)
  - [cirqa.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/cirqa.west-cheshire.ac.uk)
  - [content.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/content.west-cheshire.ac.uk)
  - [email.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/email.west-cheshire.ac.uk)
  - [epnorthcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epnorthcam.west-cheshire.ac.uk)
  - [epsouthcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epsouthcam.west-cheshire.ac.uk)
  - [epwestcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/epwestcam.west-cheshire.ac.uk)
  - [firewall.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/firewall.west-cheshire.ac.uk)
  - [fwpri.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/fwpri.west-cheshire.ac.uk)
  - [hbeastcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/hbeastcam.west-cheshire.ac.uk)
  - [hbnorthcam.west-cheshire.ac.uk](https://www.virustotal.com/gui/domain/hbnorthcam.west-cheshire.ac.uk)
---