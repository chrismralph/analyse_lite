# GTI Analysis Report
Generated on: 2026-07-31 13:40:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Assessment

**Target Entity:** [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk)  
**Report Date:** 2026-07-31  
**Assessment Verdict:** UNDETECTED (0/91 Security Vendor Flagged)  
**Overall Risk Severity:** NONE / BENIGN  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the root domain [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk), representing the Universities and Colleges Information Systems Association (UCISA). The analysis integrated cross-vendor security telemetry, DNS resolution history, associated subdomains, and communicating web endpoints.

The aggregate telemetry demonstrates an exemplary posture with **0 out of 91 security vendors** flagging the target infrastructure as malicious. All 15 evaluated communicating endpoints and historical URL assets returned **0/92 to 0/98 malicious verdicts**. Infrastructure resolutions map exclusively to reputable cloud provider ranges (Microsoft Azure), showing no evidence of command-and-control (C2) activity, malware hosting, or compromise.

While no active malicious activity or immediate threats were identified, the domain hosts operational and administrative subdomains (e.g., staging, database, and identity management interfaces) that present potential attack surface exposure if left improperly secured. Continuous attack surface management (ASM) and periodic posture reviews remain recommended.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal and Google Threat Intelligence (GTI) data:

* **Threat Actors:** **None Identified**. No advanced persistent threat (APT) groups, cybercrime syndicates, or known threat actor infrastructure are currently attributed to or linked with [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk).
* **Campaigns:** **None Identified**. There are no active or historical phishing, malware distribution, or C2 campaigns connected to this domain or its subdomains.

The absence of threat actor attribution indicates that the infrastructure is currently uncompromised and is not actively being spoofed or leveraged in adversary operations.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Hardening (Staging & Non-Production Subdomains):**
   * Review access controls and exposure on non-production subdomains such as [stagingcm.ucisa.ac.uk](https://www.virustotal.com/gui/domain/stagingcm.ucisa.ac.uk), [staging2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/staging2.ucisa.ac.uk), [test.ucisa.ac.uk](https://www.virustotal.com/gui/domain/test.ucisa.ac.uk), and [demo.ucisa.ac.uk](https://www.virustotal.com/gui/domain/demo.ucisa.ac.uk). Ensure these are shielded behind IP whitelisting or corporate VPNs to prevent reconnaissance.

2. **Restrict Internal/Sensitive Endpoints:**
   * Restrict public accessibility to administrative subdomains like [db.ucisa.ac.uk](https://www.virustotal.com/gui/domain/db.ucisa.ac.uk), [servicedesk.ucisa.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.ucisa.ac.uk), and identity services at [id.ucisa.ac.uk](https://www.virustotal.com/gui/domain/id.ucisa.ac.uk).

3. **HTTP to HTTPS Enforcement:**
   * Mandate HTTP Strict Transport Security (HSTS) across all endpoints, particularly updating legacy HTTP URLs such as [http://connect.ucisa.ac.uk/](https://www.virustotal.com/gui/url/309d16d89adce45cfa6af373e8348a93baa7543a737533f0e0d65e379ef7193f) and [http://link.ucisa.ac.uk/](https://www.virustotal.com/gui/url/7e2e3eb27d3de8380ad78a5b9bf17951a05beebd770edc282f2461131cdc3fea) to enforce secure HTTPS traffic.

### Proactive Threat Hunting YARA Rule

Since no malicious binary files were identified in the telemetry, the following standard threat-hunting rule is provided to detect potential ASPX web shell injection on Microsoft IIS environments (relevant to `.aspx` endpoints observed in the domain asset list):

```yara
rule Hunt_ASPX_Webshell_Generic {
    meta:
        description = "Proactive threat hunting rule for IIS/ASPX web shells on public web infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $p1 = "Page Language=\"C#\"" ascii case_sensitive
        $p2 = "Page Language=\"VB\"" ascii case_sensitive
        $s1 = "ProcessStartInfo" ascii wide
        $s2 = "cmd.exe" ascii wide NOCASE
        $s3 = "powershell.exe" ascii wide NOCASE
        $s4 = "WScript.Shell" ascii wide
    condition:
        ($p1 or $p2) and 2 of ($s*)
}
```

### Network Blocklist Candidates

* **Malicious IPs / Domains:** **None**. Zero malicious network indicators were detected. Blocking target infrastructure is **NOT recommended** as it would disrupt legitimate operations.
* **Infrastructure Monitoring Watchlist:**
  * [20.90.212.53](https://www.virustotal.com/gui/ip-address/20.90.212.53) (Microsoft Azure)
  * [51.104.208.199](https://www.virustotal.com/gui/ip-address/51.104.208.199) (Microsoft Azure)

---

## IV. Key Threats Identified

The infrastructure was analyzed across all threat severity tiers:

* **CRITICAL SEVERITY THREATS:** None
* **HIGH SEVERITY THREATS:** None
* **MEDIUM SEVERITY THREATS:** None
* **LOW SEVERITY THREATS:** None
* **INFORMATIONAL / NONE:**
  * Root Domain: [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk) — Verdict: **UNDETECTED (0/91)**

All historical and current assets associated with [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk) maintain a clean security standing across security vendors.

---

## V. Undetected/Benign Observations

### 1. Network Infrastructure & Resolutions
Historical IP resolutions show that [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk) routes to cloud infrastructure hosted by Microsoft Azure:
* [20.90.212.53](https://www.virustotal.com/gui/ip-address/20.90.212.53) (Resolved on 2021-11-09)
* [51.104.208.199](https://www.virustotal.com/gui/ip-address/51.104.208.199) (Resolved on 2020-11-05)

Both IP addresses are benign and represent legitimate enterprise web hosting services.

### 2. Communicating Endpoints & Web Pages
All analyzed URLs associated with the main site and sub-applications returned clean verdicts:
* [https://www.ucisa.ac.uk/](https://www.virustotal.com/gui/url/ca1e7ed8f67f3b76ffa2aa2de7c0479e097dde50305d73482ccd9ce29b754426) (0/92)
* [https://ucisa.ac.uk/](https://www.virustotal.com/gui/url/41414430150518f19452b3a94291806b38f0d45c60e158b96f3270babe213a8d) (0/92)
* [http://ucisa.ac.uk/](https://www.virustotal.com/gui/url/2280620ba3ed23ff04d5d2abde969bf3b589da5c51fb97efaf34eacd265b4164) (0/92)
* [http://connect.ucisa.ac.uk/](https://www.virustotal.com/gui/url/309d16d89adce45cfa6af373e8348a93baa7543a737533f0e0d65e379ef7193f) (0/92)
* [https://connect.ucisa.ac.uk/](https://www.virustotal.com/gui/url/6e52284bd79d2139b4d771b06c06471547c610c8c6b6e66bdc5dad395c321586) (0/94)
* [http://link.ucisa.ac.uk/](https://www.virustotal.com/gui/url/7e2e3eb27d3de8380ad78a5b9bf17951a05beebd770edc282f2461131cdc3fea) (0/98)
* [http://ucisa.ac.uk/publications/ist.aspx](https://www.virustotal.com/gui/url/d728cce4e1c4c74aeb242e5215bfb4c273aa913a6e30579f4a3ad8e9be67d4fc) (0/98)
* [http://ucisa.ac.uk/events](https://www.virustotal.com/gui/url/3016a7125b3946776dedbefe7ee17ae7cb13d9a8e664eb4fb8d3d70b826c1c15) (0/96)

Event archive pages also showed no signs of web injection or malicious redirects:
* [http://ucisa.ac.uk/events/2011/conference2011/showcasesbusiness.aspx](https://www.virustotal.com/gui/url/c3cefd26060896794c0245bef0733c629c30fbe6ea7ec5b8f3cce1c15b5d6354) (0/95)
* [http://ucisa.ac.uk/events/2011/conference2011/showcases.aspx](https://www.virustotal.com/gui/url/9a9b6f0f25e4068861e7854f3af3df7f3ea915027b440f66f6a088d3c0d29adf) (0/95)
* [http://ucisa.ac.uk/events/2011/conference2011/exhibitorprofiles.aspx](https://www.virustotal.com/gui/url/161160d141f27a6fe84987f067402eb625f9f67adb81a567fd80d5f8b394fd73) (0/95)
* [http://ucisa.ac.uk/events/2011/conference2011/preconference.aspx](https://www.virustotal.com/gui/url/cb60606eea1407ed7b2499823a3ba003fe934c03f578b0bb7a63237a506c7c3c) (0/95)
* [http://ucisa.ac.uk/events/2011/conference2011/exhibitorlist.aspx](https://www.virustotal.com/gui/url/c8da7f7a3a9ec689e4c5171ab19066aa118490e07192333a7db25b8f47273218) (0/95)
* [http://ucisa.ac.uk/events/2011/conference2011/speakersbtracts.aspx](https://www.virustotal.com/gui/url/0608b75d479e78311941d1b89023a2328f280f3269bc3fe89cb53848cab87c01) (0/95)
* [http://ucisa.ac.uk/events/2011/conference2011/speakerprofiles.aspx](https://www.virustotal.com/gui/url/cabe8228d71866cb03f89f521ed149c68b53a17c024d99507cbf9ca09c50caac) (0/95)

### 3. Subdomain Ecosystem Analysis
The subdomains reflect standard organizational IT services, learning management modules, and administrative applications:
* **Security Training & Internal Portals:** [infosec-scorm.ucisa.ac.uk](https://www.virustotal.com/gui/domain/infosec-scorm.ucisa.ac.uk), [servicedesk.ucisa.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.ucisa.ac.uk)
* **Identity & Database Services:** [id.ucisa.ac.uk](https://www.virustotal.com/gui/domain/id.ucisa.ac.uk), [db.ucisa.ac.uk](https://www.virustotal.com/gui/domain/db.ucisa.ac.uk), [aptifyweb-live.ucisa.ac.uk](https://www.virustotal.com/gui/domain/aptifyweb-live.ucisa.ac.uk)
* **Social & Community Collaboration:** [social.ucisa.ac.uk](https://www.virustotal.com/gui/domain/social.ucisa.ac.uk), [connect.ucisa.ac.uk](https://www.virustotal.com/gui/domain/connect.ucisa.ac.uk), [link.ucisa.ac.uk](https://www.virustotal.com/gui/domain/link.ucisa.ac.uk)
* **Web & Secondary Hosts:** [web.ucisa.ac.uk](https://www.virustotal.com/gui/domain/web.ucisa.ac.uk), [www2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/www2.ucisa.ac.uk), [cm2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/cm2.ucisa.ac.uk)
* **Staging & Testing Infrastructure:** [stagingcm.ucisa.ac.uk](https://www.virustotal.com/gui/domain/stagingcm.ucisa.ac.uk), [staging2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/staging2.ucisa.ac.uk), [demo.ucisa.ac.uk](https://www.virustotal.com/gui/domain/demo.ucisa.ac.uk), [test.ucisa.ac.uk](https://www.virustotal.com/gui/domain/test.ucisa.ac.uk)

**Conclusion:** The infrastructure evaluated for [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk) is benign and currently maintains a clean threat posture across vendor intelligence feeds. Continuous monitoring of staging endpoints is advised to maintain this posture.

---

## Target (DOMAIN): [ucisa.ac.uk](https://www.virustotal.com/gui/domain/ucisa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.ucisa.ac.uk/](https://www.virustotal.com/gui/url/ca1e7ed8f67f3b76ffa2aa2de7c0479e097dde50305d73482ccd9ce29b754426) *(Verdict: 0/92 malicious)*
  - [http://connect.ucisa.ac.uk/](https://www.virustotal.com/gui/url/309d16d89adce45cfa6af373e8348a93baa7543a737533f0e0d65e379ef7193f) *(Verdict: 0/92 malicious)*
  - [http://ucisa.ac.uk/](https://www.virustotal.com/gui/url/2280620ba3ed23ff04d5d2abde969bf3b589da5c51fb97efaf34eacd265b4164) *(Verdict: 0/92 malicious)*
  - [https://ucisa.ac.uk/](https://www.virustotal.com/gui/url/41414430150518f19452b3a94291806b38f0d45c60e158b96f3270babe213a8d) *(Verdict: 0/92 malicious)*
  - [https://connect.ucisa.ac.uk/](https://www.virustotal.com/gui/url/6e52284bd79d2139b4d771b06c06471547c610c8c6b6e66bdc5dad395c321586) *(Verdict: 0/94 malicious)*
  - [http://ucisa.ac.uk/publications/ist.aspx](https://www.virustotal.com/gui/url/d728cce4e1c4c74aeb242e5215bfb4c273aa913a6e30579f4a3ad8e9be67d4fc) *(Verdict: 0/98 malicious)*
  - [http://link.ucisa.ac.uk/](https://www.virustotal.com/gui/url/7e2e3eb27d3de8380ad78a5b9bf17951a05beebd770edc282f2461131cdc3fea) *(Verdict: 0/98 malicious)*
  - [http://ucisa.ac.uk/events](https://www.virustotal.com/gui/url/3016a7125b3946776dedbefe7ee17ae7cb13d9a8e664eb4fb8d3d70b826c1c15) *(Verdict: 0/96 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/showcasesbusiness.aspx](https://www.virustotal.com/gui/url/c3cefd26060896794c0245bef0733c629c30fbe6ea7ec5b8f3cce1c15b5d6354) *(Verdict: 0/95 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/showcases.aspx](https://www.virustotal.com/gui/url/9a9b6f0f25e4068861e7854f3af3df7f3ea915027b440f66f6a088d3c0d29adf) *(Verdict: 0/95 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/exhibitorprofiles.aspx](https://www.virustotal.com/gui/url/161160d141f27a6fe84987f067402eb625f9f67adb81a567fd80d5f8b394fd73) *(Verdict: 0/95 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/preconference.aspx](https://www.virustotal.com/gui/url/cb60606eea1407ed7b2499823a3ba003fe934c03f578b0bb7a63237a506c7c3c) *(Verdict: 0/95 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/exhibitorlist.aspx](https://www.virustotal.com/gui/url/c8da7f7a3a9ec689e4c5171ab19066aa118490e07192333a7db25b8f47273218) *(Verdict: 0/95 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/speakersbtracts.aspx](https://www.virustotal.com/gui/url/0608b75d479e78311941d1b89023a2328f280f3269bc3fe89cb53848cab87c01) *(Verdict: 0/95 malicious)*
  - [http://ucisa.ac.uk/events/2011/conference2011/speakerprofiles.aspx](https://www.virustotal.com/gui/url/cabe8228d71866cb03f89f521ed149c68b53a17c024d99507cbf9ca09c50caac) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [20.90.212.53](https://www.virustotal.com/gui/ip-address/20.90.212.53) *(Date: 2021-11-09)*
  - [51.104.208.199](https://www.virustotal.com/gui/ip-address/51.104.208.199) *(Date: 2020-11-05)*
- **Subdomains**:
  - [infosec-scorm.ucisa.ac.uk](https://www.virustotal.com/gui/domain/infosec-scorm.ucisa.ac.uk)
  - [social.ucisa.ac.uk](https://www.virustotal.com/gui/domain/social.ucisa.ac.uk)
  - [connect.ucisa.ac.uk](https://www.virustotal.com/gui/domain/connect.ucisa.ac.uk)
  - [link.ucisa.ac.uk](https://www.virustotal.com/gui/domain/link.ucisa.ac.uk)
  - [web.ucisa.ac.uk](https://www.virustotal.com/gui/domain/web.ucisa.ac.uk)
  - [aptifyweb-live.ucisa.ac.uk](https://www.virustotal.com/gui/domain/aptifyweb-live.ucisa.ac.uk)
  - [stagingcm.ucisa.ac.uk](https://www.virustotal.com/gui/domain/stagingcm.ucisa.ac.uk)
  - [cm2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/cm2.ucisa.ac.uk)
  - [servicedesk.ucisa.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.ucisa.ac.uk)
  - [www2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/www2.ucisa.ac.uk)
  - [id.ucisa.ac.uk](https://www.virustotal.com/gui/domain/id.ucisa.ac.uk)
  - [staging2.ucisa.ac.uk](https://www.virustotal.com/gui/domain/staging2.ucisa.ac.uk)
  - [db.ucisa.ac.uk](https://www.virustotal.com/gui/domain/db.ucisa.ac.uk)
  - [demo.ucisa.ac.uk](https://www.virustotal.com/gui/domain/demo.ucisa.ac.uk)
  - [test.ucisa.ac.uk](https://www.virustotal.com/gui/domain/test.ucisa.ac.uk)
---