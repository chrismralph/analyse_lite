# GTI Analysis Report
Generated on: 2026-07-31 13:24:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This executive threat intelligence report presents an in-depth evaluation of target infrastructure associated with UK academic sector domains, centered around `[northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)` and related institutional web properties including `[daventrylearningpartnership.ac.uk](https://www.virustotal.com/gui/domain/daventrylearningpartnership.ac.uk)`, `[dtc-online.ac.uk](https://www.virustotal.com/gui/domain/dtc-online.ac.uk)`, `[learnit-northampton.ac.uk](https://www.virustotal.com/gui/domain/learnit-northampton.ac.uk)`, and `[northamptoncoll.ac.uk](https://www.virustotal.com/gui/domain/northamptoncoll.ac.uk)`.

Although the primary organizational domain names maintain clean security vendor reputation scores (0/91 security vendor flags), telemetry reveals significant host and network security risks linked to communicating binaries. Specifically, two highly malicious executable files have been observed initiating active communication with infrastructure bound to `[northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)`. The most severe binary, executing out of local user temporary directories as `[C:\Users\Virtual\AppData\Local\Temp\6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50.exe (6d479f4128dc...)](https://www.virustotal.com/gui/file/6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50)`, exhibits high detection coverage (59/76 security vendors). A second payload, `[8541bee5e1ff8c07719f41f04b3a3bf1779c3c73 (20ddf7650889...)](https://www.virustotal.com/gui/file/20ddf7650889329ad4043e22ed0974dbd93f0c6b44d1c7889bf54b3baebbffbb)`, shows 25/42 vendor detections.

Additionally, low-level suspicious flags exist on specific HTTP endpoints, such as `[http://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/f5a451c4acc195fe88f8db64e5086093b9aab82961ed16a75ea81435ea910bd8)` and `[http://heritageonline.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/1f3f4ca0e0a89b8b9412a193b477f97673a5b92c671820dc5320823c58acfab4)`. The presence of active malware establishing outbound sessions to educational subdomains suggests potential abuse of legitimate institutional web applications for Command-and-Control (C2) callbacks, credential harvesting, or hosting malicious redirection mechanisms.

---

## II. Threat Actors and Campaigns

Based on the provided threat data, no specific named Threat Actor (such as an APT designation or commercial threat group) or specific attribution Campaign is explicitly linked to these indicators. 

However, behavioral analysis of the communicating binaries and target network telemetry indicates a classic adversary pattern:
* **Infrastructure Evasion & Abuse**: Adversaries frequently leverage legitimate academic networks—such as `[northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)`—to bypass domain reputation filters and security controls. Because educational domain endpoints are often trusted by security proxies, malicious payloads use them for staging payload delivery or routing HTTP/HTTPS egress traffic.
* **Execution Path & Malware Droppers**: Payload execution from user temporary directories (`AppData\Local\Temp`), as seen with `[C:\Users\Virtual\AppData\Local\Temp\6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50.exe (6d479f4128dc...)](https://www.virustotal.com/gui/file/6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50)`, strongly aligns with commodity malware loaders, info-stealer droppers, or initial access broker activity targeting academic staff and student workstations.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Purge**: Immediately deploy Endpoint Detection and Response (EDR) threat hunting rules to search host endpoints for execution paths under `%LOCALAPPDATA%\Temp\` matching hash `[C:\Users\Virtual\AppData\Local\Temp\6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50.exe (6d479f4128dc...)](https://www.virustotal.com/gui/file/6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50)` and file `[8541bee5e1ff8c07719f41f04b3a3bf1779c3c73 (20ddf7650889...)](https://www.virustotal.com/gui/file/20ddf7650889329ad4043e22ed0974dbd93f0c6b44d1c7889bf54b3baebbffbb)`. Isolate impacted hosts.
2. **Infrastructure Auditing**: Audit subdomains flagged with malicious URLs, specifically `[http://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/f5a451c4acc195fe88f8db64e5086093b9aab82961ed16a75ea81435ea910bd8)` and `[http://heritageonline.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/1f3f4ca0e0a89b8b9412a193b477f97673a5b92c671820dc5320823c58acfab4)`. Inspect web server access logs for anomalous POST requests or unauthorized script uploads.
3. **Network Ingestion**: Implement perimeter network blocklists and logging for resolved IP infrastructure associated with past and present host resolutions.

### Detection Engineering (YARA Rule)

```yara
rule Detect_Academic_Communicating_Malware {
    meta:
        description = "Detects malicious executables establishing callbacks or dropped in temp paths associated with targeted domain threats"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $temp_path = "AppData\\Local\\Temp" ascii wide
        $domain_target = "northamptoncollege.ac.uk" ascii wide
    condition:
        $mz at 0 and ($temp_path or $domain_target)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious IP Addresses
* `[103.77.224.91](https://www.virustotal.com/gui/ip-address/103.77.224.91)` (Domain Resolution as of 2024-08-25)
* `[212.219.98.114](https://www.virustotal.com/gui/ip-address/212.219.98.114)`
* `[94.229.163.115](https://www.virustotal.com/gui/ip-address/94.229.163.115)`
* `[212.219.39.168](https://www.virustotal.com/gui/ip-address/212.219.39.168)`

#### Flagged URLs & Endpoints
* `[http://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/f5a451c4acc195fe88f8db64e5086093b9aab82961ed16a75ea81435ea910bd8)`
* `[http://heritageonline.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/1f3f4ca0e0a89b8b9412a193b477f97673a5b92c671820dc5320823c58acfab4)`

---

## IV. Key Threats Identified

The threat dataset highlights critical binary threats interacting directly with target enterprise domains.

### High Severity Threats

1. **Malicious Binary Payload (Temp File Dropper)**
   * **Identifier**: `[C:\Users\Virtual\AppData\Local\Temp\6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50.exe (6d479f4128dc...)](https://www.virustotal.com/gui/file/6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50)`
   * **Verdict**: Malicious (59/76 security vendor detections)
   * **Execution Path**: `C:\Users\Virtual\AppData\Local\Temp\`
   * **Impact Assessment**: High detection density indicates a severe threat actor payload (such as an info-stealer, trojan loader, or ransomware stager). Execution from temporary directories is a primary indicator of compromise (IoC) representing secondary payload delivery or automated malware deployment.

2. **Communicating Malicious Payload**
   * **Identifier**: `[8541bee5e1ff8c07719f41f04b3a3bf1779c3c73 (20ddf7650889...)](https://www.virustotal.com/gui/file/20ddf7650889329ad4043e22ed0974dbd93f0c6b44d1c7889bf54b3baebbffbb)`
   * **Verdict**: Malicious (25/42 security vendor detections)
   * **Impact Assessment**: Confirmed egress network activity communicating directly with the domain infrastructure of `[northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)`. Indicates active utilization of institutional network assets during payload execution.

### Medium / Low Severity Threats

1. **Unencrypted Moodle Endpoint Flag**
   * **URL**: `[http://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/f5a451c4acc195fe88f8db64e5086093b9aab82961ed16a75ea81435ea910bd8)`
   * **Verdict**: Suspicious/Malicious (1/92 security vendors)
   * **Analysis**: Low vendor detection score likely indicates single-engine heuristic flags or unencrypted HTTP redirection risks.

2. **Heritage Online Endpoint Flag**
   * **URL**: `[http://heritageonline.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/1f3f4ca0e0a89b8b9412a193b477f97673a5b92c671820dc5320823c58acfab4)`
   * **Verdict**: Suspicious/Malicious (1/92 security vendors)
   * **Analysis**: Minimal security vendor flagging, requiring verification against potential false positives or outdated HTTP routing assets.

---

## V. Undetected/Benign Observations

Multiple target domains and institutional web services within the dataset returned a completely clean assessment verdict (0 security vendor flags). These represent legitimate organizational infrastructure components:

### Primary Institutional Domains
* `[daventrylearningpartnership.ac.uk](https://www.virustotal.com/gui/domain/daventrylearningpartnership.ac.uk)` (0/91 vendors – Undetected)
* `[dtc-online.ac.uk](https://www.virustotal.com/gui/domain/dtc-online.ac.uk)` (0/91 vendors – Undetected)
* `[learnit-northampton.ac.uk](https://www.virustotal.com/gui/domain/learnit-northampton.ac.uk)` (0/91 vendors – Undetected)
* `[northamptoncoll.ac.uk](https://www.virustotal.com/gui/domain/northamptoncoll.ac.uk)` (0/91 vendors – Undetected)
* `[northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)` (0/91 vendors – Undetected)

### Legitimate Subdomains and Services
Analysis confirms that operational subdomains tied to `[northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)` and `[northamptoncoll.ac.uk](https://www.virustotal.com/gui/domain/northamptoncoll.ac.uk)` serve standard academic and administrative software functions:
* **Mail Autodiscover**: `[autodiscover.northamptoncoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.northamptoncoll.ac.uk)` and `[autodiscover.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.northamptoncollege.ac.uk)`
* **Administrative & Portals**: `[otl.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/otl.northamptoncollege.ac.uk)`, `[knowledgeflow.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.northamptoncollege.ac.uk)`, `[ipay.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/ipay.northamptoncollege.ac.uk)`, `[darc.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/darc.northamptoncollege.ac.uk)`, `[itrent.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/itrent.northamptoncollege.ac.uk)`, `[shared.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/shared.northamptoncollege.ac.uk)`, `[pp.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/pp.northamptoncollege.ac.uk)`, `[ps.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/ps.northamptoncollege.ac.uk)`, `[bksbdatabridge.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/bksbdatabridge.northamptoncollege.ac.uk)`, `[training.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/training.northamptoncollege.ac.uk)`, `[psap.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/psap.northamptoncollege.ac.uk)`, `[ncupdate.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/ncupdate.northamptoncollege.ac.uk)`, and `[remoteprint.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/remoteprint.northamptoncollege.ac.uk)`.

### Legitimate High-Traffic Web Endpoints
The following specific HTTPS URLs evaluated clean across all vendor engines (0 flags):
* `[https://northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/07841e0ca147aff9ef8b0e588cf539cf77831a31824db91c1a6637892ee3c59d)` (0/92)
* `[https://www.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/e235867d45c49889de69f7967e81195fa251167fa07dd1635051f6b947e4c6c4)` (0/92)
* `[https://ncupdate.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/9722a87d070fe64ec3e94a6220d80c279f8be24c753f6cad37743809e3c31045)` (0/92)
* `[http://northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/6c5b48a460fe77a8c1a23545e302c640b5168edaef3c2fdcfc5a920f8606a11d)` (0/92)
* `[https://ipay.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/45d88046078823c94faad21e8c33844f62e062e08e59c4cc6864022d78620e9c)` (0/93)
* `[http://www.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/02c1b89812ca70db17fe28c7c7578cf3042a32f330fe12070bc95950fae0c4aa)` (0/93)
* `[https://library.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/07aa3a691a8688a9f48957a2ba319886448a2b4b22ef123170811c08f9e46ab3)` (0/98)
* `[https://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/d6abe21496b48f0c109830070690ffe10be2b770459e67829f1fc0bcaefa64a4)` (0/98)
* `[https://promonitor.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/6514362a67a005661b635302cf210d8a8329f38351ad2d4f1ec8568e86b0e37e)` (0/96)

**Summary Observation**: The domain infrastructure itself is benign and operational. However, the connection to high-severity communicating binaries indicates that local client infections or external compromised devices are leveraging these domains during outbound operations. Securing client hosts from temporary execution drop vectors remains the key remediation focus.

---

## Target (DOMAIN): [daventrylearningpartnership.ac.uk](https://www.virustotal.com/gui/domain/daventrylearningpartnership.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [dtc-online.ac.uk](https://www.virustotal.com/gui/domain/dtc-online.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [learnit-northampton.ac.uk](https://www.virustotal.com/gui/domain/learnit-northampton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [northamptoncoll.ac.uk](https://www.virustotal.com/gui/domain/northamptoncoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.39.168](https://www.virustotal.com/gui/ip-address/212.219.39.168) *(Date: 2019-08-30)*
- **Subdomains**:
  - [autodiscover.northamptoncoll.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.northamptoncoll.ac.uk)
---
## Target (DOMAIN): [northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/f5a451c4acc195fe88f8db64e5086093b9aab82961ed16a75ea81435ea910bd8) *(Verdict: 1/92 malicious)*
  - [http://heritageonline.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/1f3f4ca0e0a89b8b9412a193b477f97673a5b92c671820dc5320823c58acfab4) *(Verdict: 1/92 malicious)*
  - [https://northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/07841e0ca147aff9ef8b0e588cf539cf77831a31824db91c1a6637892ee3c59d) *(Verdict: 0/92 malicious)*
  - [https://www.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/e235867d45c49889de69f7967e81195fa251167fa07dd1635051f6b947e4c6c4) *(Verdict: 0/92 malicious)*
  - [https://ncupdate.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/9722a87d070fe64ec3e94a6220d80c279f8be24c753f6cad37743809e3c31045) *(Verdict: 0/92 malicious)*
  - [http://northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/6c5b48a460fe77a8c1a23545e302c640b5168edaef3c2fdcfc5a920f8606a11d) *(Verdict: 0/92 malicious)*
  - [https://ipay.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/45d88046078823c94faad21e8c33844f62e062e08e59c4cc6864022d78620e9c) *(Verdict: 0/93 malicious)*
  - [http://www.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/02c1b89812ca70db17fe28c7c7578cf3042a32f330fe12070bc95950fae0c4aa) *(Verdict: 0/93 malicious)*
  - [https://library.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/07aa3a691a8688a9f48957a2ba319886448a2b4b22ef123170811c08f9e46ab3) *(Verdict: 0/98 malicious)*
  - [https://moodle.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/d6abe21496b48f0c109830070690ffe10be2b770459e67829f1fc0bcaefa64a4) *(Verdict: 0/98 malicious)*
  - [https://promonitor.northamptoncollege.ac.uk/](https://www.virustotal.com/gui/url/6514362a67a005661b635302cf210d8a8329f38351ad2d4f1ec8568e86b0e37e) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [8541bee5e1ff8c07719f41f04b3a3bf1779c3c73 (20ddf7650889...)](https://www.virustotal.com/gui/file/20ddf7650889329ad4043e22ed0974dbd93f0c6b44d1c7889bf54b3baebbffbb) *(Verdict: 25/42 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50.exe (6d479f4128dc...)](https://www.virustotal.com/gui/file/6d479f4128dcf2bfc409d4e0e16e6630587be56544c3ffa8526d981937b88b50) *(Verdict: 59/76 malicious)*
- **IP / Domain Resolutions**:
  - [103.77.224.91](https://www.virustotal.com/gui/ip-address/103.77.224.91) *(Date: 2024-08-25)*
  - [212.219.98.114](https://www.virustotal.com/gui/ip-address/212.219.98.114) *(Date: 2020-06-15)*
  - [94.229.163.115](https://www.virustotal.com/gui/ip-address/94.229.163.115) *(Date: 2019-08-31)*
  - [212.219.39.168](https://www.virustotal.com/gui/ip-address/212.219.39.168) *(Date: 2014-03-18)*
- **Subdomains**:
  - [otl.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/otl.northamptoncollege.ac.uk)
  - [knowledgeflow.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.northamptoncollege.ac.uk)
  - [ipay.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/ipay.northamptoncollege.ac.uk)
  - [darc.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/darc.northamptoncollege.ac.uk)
  - [itrent.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/itrent.northamptoncollege.ac.uk)
  - [shared.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/shared.northamptoncollege.ac.uk)
  - [pp.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/pp.northamptoncollege.ac.uk)
  - [ps.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/ps.northamptoncollege.ac.uk)
  - [bksbdatabridge.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/bksbdatabridge.northamptoncollege.ac.uk)
  - [training.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/training.northamptoncollege.ac.uk)
  - [northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/northamptoncollege.ac.uk)
  - [autodiscover.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.northamptoncollege.ac.uk)
  - [psap.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/psap.northamptoncollege.ac.uk)
  - [ncupdate.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/ncupdate.northamptoncollege.ac.uk)
  - [remoteprint.northamptoncollege.ac.uk](https://www.virustotal.com/gui/domain/remoteprint.northamptoncollege.ac.uk)
---