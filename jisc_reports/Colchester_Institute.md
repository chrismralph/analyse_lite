# GTI Analysis Report
Generated on: 2026-07-31 12:59:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Infrastructure

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on telemetry collected across connected UK academic infrastructure, specifically targeting domains linked to Colchester Institute and its affiliated campuses: [braintree.ac.uk](https://www.virustotal.com/gui/domain/braintree.ac.uk), [clacton.ac.uk](https://www.virustotal.com/gui/domain/clacton.ac.uk), [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk), and [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk).

While the primary registered domains maintain clean overall reputation verdicts (0/91 security vendors flagging them as malicious), deep-tier relational analysis reveals notable threat activity and shared infrastructure risks:
1. **High-Severity Malware Communication**: A highly malicious executable payload, [%TEMP%\e6fa.tmp.exe (4642ff6365e5...)](https://www.virustotal.com/gui/file/4642ff6365e53491098571b8298440c3dfa209e8cae1367a24c6d0655778dd06) (58/71 detection ratio), was observed actively communicating with [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk).
2. **Infrastructure Overlap**: A shared web-hosting footprint links [braintree.ac.uk](https://www.virustotal.com/gui/domain/braintree.ac.uk), [clacton.ac.uk](https://www.virustotal.com/gui/domain/clacton.ac.uk), and [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk) across historical IP resolutions including [77.68.80.112](https://www.virustotal.com/gui/ip-address/77.68.80.112) and [109.228.1.141](https://www.virustotal.com/gui/ip-address/109.228.1.141).
3. **Subdomain Suspicion**: A secondary web portal, [http://ebsontrackplus.colchester.ac.uk/](https://www.virustotal.com/gui/url/06781678ab37a8375779ddd134e7cf0ca3755a374c97ee45d4a2cf16a1a80dc9), registered an initial malicious flag (1/91 vendor), indicating potential sub-domain exposure or localized compromise.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific named threat actor group (e.g., APT or organized cybercrime group) is explicitly attributed within the immediate dataset. However, the operational patterns observed are typical of opportunistic threat actors targeting higher education institutions. Higher education environments are frequently leveraged due to their expansive attack surfaces, decentralized administration, and high-trust academic domain reputations.

### Campaign Patterns
1. **Payload Staging & Execution**: The identification of [%TEMP%\e6fa.tmp.exe (4642ff6365e5...)](https://www.virustotal.com/gui/file/4642ff6365e53491098571b8298440c3dfa209e8cae1367a24c6d0655778dd06) executing from a temporary directory (`%TEMP%`) and contacting [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk) points to either a compromised host attempting to communicate with institutional infrastructure or an actor exploiting legitimate academic endpoints for Command and Control (C2) / payload retrieval.
2. **Infrastructure Convergence**: The legacy and active hosting alignment across [braintree.ac.uk](https://www.virustotal.com/gui/domain/braintree.ac.uk), [clacton.ac.uk](https://www.virustotal.com/gui/domain/clacton.ac.uk), and [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk) on shared IP nodes ([77.68.80.112](https://www.virustotal.com/gui/ip-address/77.68.80.112) and [109.228.1.141](https://www.virustotal.com/gui/ip-address/109.228.1.141)) indicates that a single server compromise on these IPs could jeopardize multiple institutional sub-entities.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**:
   - Immediately query EDR endpoints for binary executions matching SHA256 `4642ff6365e53491098571b8298440c3dfa209e8cae1367a24c6d0655778dd06` or execution paths originating from `%TEMP%\e6fa.tmp.exe`. Isolate impacted hosts.
2. **Infrastructure Auditing**:
   - Conduct a forensic audit on servers hosting [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk) to determine if web shells or unauthorized file submission endpoints exist that interact with dropped payloads.
   - Inspect web server configuration and access logs for [http://ebsontrackplus.colchester.ac.uk/](https://www.virustotal.com/gui/url/06781678ab37a8375779ddd134e7cf0ca3755a374c97ee45d4a2cf16a1a80dc9) to verify if the 1/91 detection represents early web-compromise indicator or a false positive.
3. **Network Boundary Rules**:
   - Apply monitoring and temporary blocking controls around unexpected outbound traffic from client endpoints toward secondary or legacy institutional domains if not required for legitimate operational business.

### Draft YARA Identification Rule
```yara
rule Detect_Malicious_Temp_Executable {
    meta:
        description = "Detects dropped malicious executable associated with institutional domain communication"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        hash = "4642ff6365e53491098571b8298440c3dfa209e8cae1367a24c6d0655778dd06"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $file_name = "e6fa.tmp.exe" ascii wide
        $domain = "colch-inst.ac.uk" ascii wide
    condition:
        uint16(0) == 0x5A4D and
        ($file_name or $domain)
}
```

### Network Blocklist Candidates
* **Domains & URLs**:
  * [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk) *(Restrict / Audit internal traffic outbound to this target)*
  * [http://ebsontrackplus.colchester.ac.uk/](https://www.virustotal.com/gui/url/06781678ab37a8375779ddd134e7cf0ca3755a374c97ee45d4a2cf16a1a80dc9) *(Inspect/Monitor)*
* **IP Addresses**:
  * [77.68.80.112](https://www.virustotal.com/gui/ip-address/77.68.80.112)
  * [109.228.1.141](https://www.virustotal.com/gui/ip-address/109.228.1.141)
  * [31.193.134.219](https://www.virustotal.com/gui/ip-address/31.193.134.219)
  * [10.16.3.152](https://www.virustotal.com/gui/ip-address/10.16.3.152) *(Internal RFC 1918 Address — Audit internal routing context)*

---

## IV. Key Threats Identified

### High Severity Threats

#### Malicious Executable Payload
* **File Indicator**: [%TEMP%\e6fa.tmp.exe (4642ff6365e5...)](https://www.virustotal.com/gui/file/4642ff6365e53491098571b8298440c3dfa209e8cae1367a24c6d0655778dd06)
* **Detection Ratio**: 58/71 Security Vendors
* **Target Domain Communication**: Communicates directly with [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk)
* **Impact & Context**: High-confidence malicious binary. The execution path (`%TEMP%`) combined with high engine consensus strongly indicates a trojan or loader dropped onto a victim endpoint. Its communication with [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk) suggests the domain is being utilized as a network C2 node, data exfiltration drop-zone, or payload distributor.

---

### Low Severity Threats / Suspicious Indicators

#### Potentially Flagged Subdomain URL
* **URL Target**: [http://ebsontrackplus.colchester.ac.uk/](https://www.virustotal.com/gui/url/06781678ab37a8375779ddd134e7cf0ca3755a374c97ee45d4a2cf16a1a80dc9)
* **Detection Ratio**: 1/91 Security Vendors
* **Impact & Context**: Low threat score. Likely represents a heuristic false positive or an unencrypted HTTP administrative/student tracking portal that triggered a vendor detection due to outdated web application components or suspicious redirects.

---

## V. Undetected/Benign Observations

### Domain Infrastructure
The primary targets analyzed demonstrate clean security vendor reputations across main domain names:
* [braintree.ac.uk](https://www.virustotal.com/gui/domain/braintree.ac.uk) (0/91)
* [clacton.ac.uk](https://www.virustotal.com/gui/domain/clacton.ac.uk) (0/91)
* [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk) (0/91)

These infrastructure nodes represent legitimate educational domains servicing regional UK higher education operations.

### Benign Communicating Files
Two files exhibiting communication with [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk) showed no malicious traits and are evaluated as benign:
* [66cdc14c9d91 (66cdc14c9d91...)](https://www.virustotal.com/gui/file/66cdc14c9d91feb1fdfa129d5b8c5ac76421c7642d05a2748f4c4dcf05dffe72) (Verdict: 0/72)
* [cc9570c4a008 (cc9570c4a008...)](https://www.virustotal.com/gui/file/cc9570c4a00860ffb43c3d65e4e9fe350826292743c10dc87fd626891c9147b5) (Verdict: 0/71)

### Verified Benign Web Indicators
The following subdomains and associated URLs were verified as fully undetected across security engines:
* **Associated Clean URLs**:
  * [http://braintree.ac.uk/](https://www.virustotal.com/gui/url/b7669d8bdd3f2db225c6d67c41a4ec5192a8b05c63119d0a380bd2a8b6ffd35a) (0/89)
  * [http://clacton.ac.uk/](https://www.virustotal.com/gui/url/393cd0376c854719c579d258edc25b051478e8e45b59dd24f55b4dec0625a468) (0/89)
  * [https://colchester.ac.uk/](https://www.virustotal.com/gui/url/658670a2f6989a40a0eede071d2a5e52a0cd80d46b97a8f310bd2deafb1396bb) (0/92)
  * [https://www.colchester.ac.uk/](https://www.virustotal.com/gui/url/e37b4c8b081fbc4c0f99c42b316512f14c8e0331182b44902b0584133d574924) (0/92)
  * [http://colchester.ac.uk/](https://www.virustotal.com/gui/url/8c85184af59ce71e4988088d310fec456cc23529915672a4226c6e836a6a7c72) (0/92)
  * [https://apply.colchester.ac.uk/](https://www.virustotal.com/gui/url/db415c64741f0ce4313e38d1afbd5a3a39976beae71f738518bea6a2e358a119) (0/91)
  * [http://www.colchester.ac.uk/](https://www.virustotal.com/gui/url/54004b26443ef81a2235b3350bbb5b46a943e7f8f5d7de8cf265fb6dd858d1e9) (0/91)
  * [https://onlinestore.colchester.ac.uk/](https://www.virustotal.com/gui/url/fd89343e4948e6aec538df362828ed2c615f5dbc2e7fedd207d91f88075f012e) (0/95)
  * [http://colchester.ac.uk/course/english-for-speakers-of-other-languages-esol](https://www.virustotal.com/gui/url/06f717b6953cff08a1e6fa91c704c1d036679a63266dc9a675daa6c62cac9d0a) (0/98)
  * [https://sub.colchester.ac.uk/](https://www.virustotal.com/gui/url/803d35e241d166b43b942b857a522ef88cd7d054ca4daa0c1ee172a57b9f9ee3) (0/98)
  * [https://absence.colchester.ac.uk/](https://www.virustotal.com/gui/url/6b8fae062c41887cfc223fa3b0beecb44ad65a22300933be5b68786d65d04314) (0/97)
  * [https://ats2.colchester.ac.uk/](https://www.virustotal.com/gui/url/baf815e5f2e8a038c4624520ded6e5b0743849fd5b64d6927849b80e47605cc5) (0/96)

* **Institutional Subdomains & Administrative Infrastructure**:
  * [www.braintree.ac.uk](https://www.virustotal.com/gui/domain/www.braintree.ac.uk)
  * [www.clacton.ac.uk](https://www.virustotal.com/gui/domain/www.clacton.ac.uk)
  * [clicks.colchester.ac.uk](https://www.virustotal.com/gui/domain/clicks.colchester.ac.uk)
  * [mta-sts.colchester.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.colchester.ac.uk)
  * [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk)
  * [landing.colchester.ac.uk](https://www.virustotal.com/gui/domain/landing.colchester.ac.uk)
  * [sub.colchester.ac.uk](https://www.virustotal.com/gui/domain/sub.colchester.ac.uk)
  * [msoid.colchester.ac.uk](https://www.virustotal.com/gui/domain/msoid.colchester.ac.uk)
  * [enterpriseregistration.colchester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.colchester.ac.uk)
  * [idp.colchester.ac.uk](https://www.virustotal.com/gui/domain/idp.colchester.ac.uk)
  * [printerpayment.colchester.ac.uk](https://www.virustotal.com/gui/domain/printerpayment.colchester.ac.uk)
  * [enterpriseenrollment.colchester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.colchester.ac.uk)
  * [autodiscover.colchester.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.colchester.ac.uk)
  * [brt-exch-edge.colchester.ac.uk](https://www.virustotal.com/gui/domain/brt-exch-edge.colchester.ac.uk)
  * [ats2.colchester.ac.uk](https://www.virustotal.com/gui/domain/ats2.colchester.ac.uk)
  * [ftp.colchester.ac.uk](https://www.virustotal.com/gui/domain/ftp.colchester.ac.uk)
  * [sip.colchester.ac.uk](https://www.virustotal.com/gui/domain/sip.colchester.ac.uk)

These subdomains align standard academic enterprise services (e.g., Microsoft Enterprise Enrollment/AutoDiscover, Exchange Edge servers, Identity Provider (IdP) authentication, and student printer payment portals). While benign, administrative interfaces like [brt-exch-edge.colchester.ac.uk](https://www.virustotal.com/gui/domain/brt-exch-edge.colchester.ac.uk) and [ftp.colchester.ac.uk](https://www.virustotal.com/gui/domain/ftp.colchester.ac.uk) should remain strictly patched to prevent perimeter entry vectors.

---

## Target (DOMAIN): [braintree.ac.uk](https://www.virustotal.com/gui/domain/braintree.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://braintree.ac.uk/](https://www.virustotal.com/gui/url/b7669d8bdd3f2db225c6d67c41a4ec5192a8b05c63119d0a380bd2a8b6ffd35a) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.80.112](https://www.virustotal.com/gui/ip-address/77.68.80.112) *(Date: 2019-12-13)*
  - [109.228.1.141](https://www.virustotal.com/gui/ip-address/109.228.1.141) *(Date: 2019-07-02)*
- **Subdomains**:
  - [www.braintree.ac.uk](https://www.virustotal.com/gui/domain/www.braintree.ac.uk)
---
## Target (DOMAIN): [clacton.ac.uk](https://www.virustotal.com/gui/domain/clacton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://clacton.ac.uk/](https://www.virustotal.com/gui/url/393cd0376c854719c579d258edc25b051478e8e45b59dd24f55b4dec0625a468) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.80.112](https://www.virustotal.com/gui/ip-address/77.68.80.112) *(Date: 2019-12-12)*
  - [109.228.1.141](https://www.virustotal.com/gui/ip-address/109.228.1.141) *(Date: 2019-07-02)*
- **Subdomains**:
  - [www.clacton.ac.uk](https://www.virustotal.com/gui/domain/www.clacton.ac.uk)
---
## Target (DOMAIN): [colch-inst.ac.uk](https://www.virustotal.com/gui/domain/colch-inst.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Communicating Malicious Files**:
  - [%TEMP%\e6fa.tmp.exe (4642ff6365e5...)](https://www.virustotal.com/gui/file/4642ff6365e53491098571b8298440c3dfa209e8cae1367a24c6d0655778dd06) *(Verdict: 58/71 malicious)*
---
## Target (DOMAIN): [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ebsontrackplus.colchester.ac.uk/](https://www.virustotal.com/gui/url/06781678ab37a8375779ddd134e7cf0ca3755a374c97ee45d4a2cf16a1a80dc9) *(Verdict: 1/91 malicious)*
  - [https://colchester.ac.uk/](https://www.virustotal.com/gui/url/658670a2f6989a40a0eede071d2a5e52a0cd80d46b97a8f310bd2deafb1396bb) *(Verdict: 0/92 malicious)*
  - [https://www.colchester.ac.uk/](https://www.virustotal.com/gui/url/e37b4c8b081fbc4c0f99c42b316512f14c8e0331182b44902b0584133d574924) *(Verdict: 0/92 malicious)*
  - [http://colchester.ac.uk/](https://www.virustotal.com/gui/url/8c85184af59ce71e4988088d310fec456cc23529915672a4226c6e836a6a7c72) *(Verdict: 0/92 malicious)*
  - [https://apply.colchester.ac.uk/](https://www.virustotal.com/gui/url/db415c64741f0ce4313e38d1afbd5a3a39976beae71f738518bea6a2e358a119) *(Verdict: 0/91 malicious)*
  - [http://www.colchester.ac.uk/](https://www.virustotal.com/gui/url/54004b26443ef81a2235b3350bbb5b46a943e7f8f5d7de8cf265fb6dd858d1e9) *(Verdict: 0/91 malicious)*
  - [https://onlinestore.colchester.ac.uk/](https://www.virustotal.com/gui/url/fd89343e4948e6aec538df362828ed2c615f5dbc2e7fedd207d91f88075f012e) *(Verdict: 0/95 malicious)*
  - [http://colchester.ac.uk/course/english-for-speakers-of-other-languages-esol](https://www.virustotal.com/gui/url/06f717b6953cff08a1e6fa91c704c1d036679a63266dc9a675daa6c62cac9d0a) *(Verdict: 0/98 malicious)*
  - [https://sub.colchester.ac.uk/](https://www.virustotal.com/gui/url/803d35e241d166b43b942b857a522ef88cd7d054ca4daa0c1ee172a57b9f9ee3) *(Verdict: 0/98 malicious)*
  - [https://absence.colchester.ac.uk/](https://www.virustotal.com/gui/url/6b8fae062c41887cfc223fa3b0beecb44ad65a22300933be5b68786d65d04314) *(Verdict: 0/97 malicious)*
  - [https://ats2.colchester.ac.uk/](https://www.virustotal.com/gui/url/baf815e5f2e8a038c4624520ded6e5b0743849fd5b64d6927849b80e47605cc5) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [66cdc14c9d91 (66cdc14c9d91...)](https://www.virustotal.com/gui/file/66cdc14c9d91feb1fdfa129d5b8c5ac76421c7642d05a2748f4c4dcf05dffe72) *(Verdict: 0/72 malicious)*
  - [cc9570c4a008 (cc9570c4a008...)](https://www.virustotal.com/gui/file/cc9570c4a00860ffb43c3d65e4e9fe350826292743c10dc87fd626891c9147b5) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [10.16.3.152](https://www.virustotal.com/gui/ip-address/10.16.3.152) *(Date: 2019-12-12)*
  - [77.68.80.112](https://www.virustotal.com/gui/ip-address/77.68.80.112) *(Date: 2019-12-12)*
  - [109.228.1.141](https://www.virustotal.com/gui/ip-address/109.228.1.141) *(Date: 2019-07-03)*
  - [31.193.134.219](https://www.virustotal.com/gui/ip-address/31.193.134.219) *(Date: 2013-12-11)*
- **Subdomains**:
  - [clicks.colchester.ac.uk](https://www.virustotal.com/gui/domain/clicks.colchester.ac.uk)
  - [mta-sts.colchester.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.colchester.ac.uk)
  - [colchester.ac.uk](https://www.virustotal.com/gui/domain/colchester.ac.uk)
  - [landing.colchester.ac.uk](https://www.virustotal.com/gui/domain/landing.colchester.ac.uk)
  - [sub.colchester.ac.uk](https://www.virustotal.com/gui/domain/sub.colchester.ac.uk)
  - [msoid.colchester.ac.uk](https://www.virustotal.com/gui/domain/msoid.colchester.ac.uk)
  - [enterpriseregistration.colchester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.colchester.ac.uk)
  - [idp.colchester.ac.uk](https://www.virustotal.com/gui/domain/idp.colchester.ac.uk)
  - [printerpayment.colchester.ac.uk](https://www.virustotal.com/gui/domain/printerpayment.colchester.ac.uk)
  - [enterpriseenrollment.colchester.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.colchester.ac.uk)
  - [autodiscover.colchester.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.colchester.ac.uk)
  - [brt-exch-edge.colchester.ac.uk](https://www.virustotal.com/gui/domain/brt-exch-edge.colchester.ac.uk)
  - [ats2.colchester.ac.uk](https://www.virustotal.com/gui/domain/ats2.colchester.ac.uk)
  - [ftp.colchester.ac.uk](https://www.virustotal.com/gui/domain/ftp.colchester.ac.uk)
  - [sip.colchester.ac.uk](https://www.virustotal.com/gui/domain/sip.colchester.ac.uk)
---