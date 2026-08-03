# GTI Analysis Report
Generated on: 2026-07-31 13:20:17


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `moulton.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Domain:** [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational institution domain [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk) using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary target domain received an **UNDETECTED** assessment verdict with a severity score of **NONE**, based on 0 out of 91 security vendors flagging the infrastructure as malicious.

Key findings from the analysis indicate:
1. **Domain & Infrastructure Reputation:** The core web assets, including main URLs such as [https://www.moulton.ac.uk/](https://www.virustotal.com/gui/url/515813671168d4870f48d276a0bf9296865b356f87161666640759fac12d82fe) and administrative portals (e.g., [https://password.moulton.ac.uk/](https://www.virustotal.com/gui/url/c9e1d391790862afd7a48e04757b8b10abeb0719c7ea920f7e18c92d533c4491)), exhibit a clean security posture with zero security vendor detections across all tested web endpoints.
2. **Favicon Correlation & Brand Impersonation Risk:** Telemetry identified **20 correlated lookalike file assets** sharing identical favicon hashes with [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk). While these files may represent legitimate asset mirrors or web templates, identical favicons across external samples are frequently leveraged in credential harvesting, brand spoofing, and typosquatting phishing campaigns.
3. **Historical Network Footprint:** The domain maintains an extensive educational subdomain structure (e.g., [oldmoodle.moulton.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.moulton.ac.uk), [desktopmfa.moulton.ac.uk](https://www.virustotal.com/gui/domain/desktopmfa.moulton.ac.uk)) and a history of IP resolutions ranging from 2015 to 2020. Legacy endpoints represent a potential attack surface expansion if left unmonitored.

---

## II. Threat Actors and Campaigns

### Explicit Attribution Analysis
Based on current GTI telemetry, **no explicit Advanced Persistent Threat (APT) groups, threat actors, or active cyber espionage campaigns** are directly attributed to [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk).

### Brand Impersonation & Favicon Analysis
While direct threat actor attribution is absent, threat intelligence highlights a notable cluster of **20 file assets sharing identical favicon hashes** with the target domain. Adversaries operating credential-harvesting kits frequently scrape legitimate favicon assets from educational targets to replicate institutional login portals (e.g., Single Sign-On and Multi-Factor Authentication endpoints). 

Files identified in this correlation footprint include:
* [5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4](https://www.virustotal.com/gui/file/5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4)
* [5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e](https://www.virustotal.com/gui/file/5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e)
* [8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d](https://www.virustotal.com/gui/file/8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d)
* [2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec](https://www.virustotal.com/gui/file/2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec)
* [5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9](https://www.virustotal.com/gui/file/5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9)
* [bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb](https://www.virustotal.com/gui/file/bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb)

Organizations within the academic sector are frequently targeted by opportunistic cybercriminals deploying Adversary-in-the-Middle (AiTM) phishing frameworks (such as Evilginx2) that mirror portal favicons to bypass standard employee and student authentication controls.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Brand Protection & Typosquat Monitoring:** Implement continuous automated monitoring for newly registered domains hosting the favicon hashes associated with sample [5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4](https://www.virustotal.com/gui/file/5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4) to pre-emptively block fraudulent credential phishing sites.
2. **Decommission Legacy Subdomains:** Audit legacy subdomains such as [oldmoodle.moulton.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.moulton.ac.uk) and [testmigration.moulton.ac.uk](https://www.virustotal.com/gui/domain/testmigration.moulton.ac.uk) to prevent subdomain hijacking (dangling CNAME records) and ensure inactive web resources are permanently removed.
3. **Enhance Identity Security:** Enforce FIDO2/WebAuthn hardware-based Multi-Factor Authentication across critical portals like [https://password.moulton.ac.uk/](https://www.virustotal.com/gui/url/c9e1d391790862afd7a48e04757b8b10abeb0719c7ea920f7e18c92d533c4491) to render AiTM phishing kits ineffective against institutional accounts.

### Detection Rule (YARA Syntax)

```yara
rule Intelligence_Favicon_Impersonation_Correlation
{
    meta:
        description = "Detects file artifacts and web samples correlated with target domain favicon hashes"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_domain = "moulton.ac.uk"
        severity = "Medium"

    strings:
        $hash_01 = "5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4" ascii wide
        $hash_02 = "5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e" ascii wide
        $hash_03 = "8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d" ascii wide
        $hash_04 = "2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec" ascii wide
        $hash_05 = "5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9" ascii wide
        $hash_06 = "bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb" ascii wide

    condition:
        any of ($hash_*)
}
```

### Network Blocklist & Monitoring Candidates
The historical IP resolutions below should be cross-referenced with enterprise EDR and firewall logs to ensure no unauthorized outbound traffic or legacy connections persist:
* [192.124.249.105](https://www.virustotal.com/gui/ip-address/192.124.249.105) (Last resolved 2020-06-01)
* [52.232.38.55](https://www.virustotal.com/gui/ip-address/52.232.38.55) (Last resolved 2019-11-26)
* [5.79.36.181](https://www.virustotal.com/gui/ip-address/5.79.36.181) (Last resolved 2018-04-19)
* [37.188.117.30](https://www.virustotal.com/gui/ip-address/37.188.117.30) (Last resolved 2015-02-14)

---

## IV. Key Threats Identified

### High / Critical Severity Threats
* **No Critical Malware / Threat Infrastructure Identified:** 0 out of 91 vendors detected malicious activity associated with [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk).

### Medium Severity Threats: Favicon Correlation & Impersonation Samples
The intelligence telemetry uncovered 20 file samples sharing a favicon hash matching the target infrastructure. These files represent potential points of asset reuse or external brand cloning:

1. [5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4](https://www.virustotal.com/gui/file/5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4)
2. [5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e](https://www.virustotal.com/gui/file/5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e)
3. [8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d](https://www.virustotal.com/gui/file/8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d)
4. [2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec](https://www.virustotal.com/gui/file/2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec)
5. [5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9](https://www.virustotal.com/gui/file/5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9)
6. [bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb](https://www.virustotal.com/gui/file/bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb)
7. [6f6399a07eb63c7dd179432246454315b14aa52148748d2328f9262a07b4b46c](https://www.virustotal.com/gui/file/6f6399a07eb63c7dd179432246454315b14aa52148748d2328f9262a07b4b46c)
8. [66e9081d86e586e19ff94d08798f781567791d455b3ba479f543ea15597e2c06](https://www.virustotal.com/gui/file/66e9081d86e586e19ff94d08798f781567791d455b3ba479f543ea15597e2c06)
9. [3560ae3503d404232ef8a782d0e700b92f0ad66f039b512f0a7b8605af653ed8](https://www.virustotal.com/gui/file/3560ae3503d404232ef8a782d0e700b92f0ad66f039b512f0a7b8605af653ed8)
10. [7cd341eba540dce4ea3759cdfae655dfebd37f84e575768d4eebcddfe3f8a52d](https://www.virustotal.com/gui/file/7cd341eba540dce4ea3759cdfae655dfebd37f84e575768d4eebcddfe3f8a52d)
11. [91261da6eec92d3c08c804d5a599c8a63fd2047a33ecc782d9ec171469b1aacd](https://www.virustotal.com/gui/file/91261da6eec92d3c08c804d5a599c8a63fd2047a33ecc782d9ec171469b1aacd)
12. [8d36c86a4c47fe08b54eb219867facecb1c1095f08eabf5f472a296cc6a33811](https://www.virustotal.com/gui/file/8d36c86a4c47fe08b54eb219867facecb1c1095f08eabf5f472a296cc6a33811)
13. [df8659887a9977440b2bd8acb42964be650dd341f705c0490a10af044d4cce0a](https://www.virustotal.com/gui/file/df8659887a9977440b2bd8acb42964be650dd341f705c0490a10af044d4cce0a)
14. [5db9cf9d9028528aa88716881d08eb140245023f80486b01e6e78ebc23ab87df](https://www.virustotal.com/gui/file/5db9cf9d9028528aa88716881d08eb140245023f80486b01e6e78ebc23ab87df)
15. [cac4951af73458a70ec8314a1bef3e75a17ff157b3e3c8e962c19d011324d7f6](https://www.virustotal.com/gui/file/cac4951af73458a70ec8314a1bef3e75a17ff157b3e3c8e962c19d011324d7f6)
16. [9e34ac302d00bfd26804bfac9a42411c6428ebca92c5284e5027810da2a17ab3](https://www.virustotal.com/gui/file/9e34ac302d00bfd26804bfac9a42411c6428ebca92c5284e5027810da2a17ab3)
17. [83e9d3dba7ed575ae7e555ec800a709053a6c43dea3f9722891aa16e7f86c876](https://www.virustotal.com/gui/file/83e9d3dba7ed575ae7e555ec800a709053a6c43dea3f9722891aa16e7f86c876)
18. [7caffbd0b6d1257d30d1bb8bab102d08ec95a2bad4a768f399b3dff08e831cc2](https://www.virustotal.com/gui/file/7caffbd0b6d1257d30d1bb8bab102d08ec95a2bad4a768f399b3dff08e831cc2)
19. [624f0a471a2535c4754e1f6974b0e64ee70d6907738346e2a11d0bff20258b8c](https://www.virustotal.com/gui/file/624f0a471a2535c4754e1f6974b0e64ee70d6907738346e2a11d0bff20258b8c)
20. [f6813447b2eebafd134a6f5042c69e0792978df8b5f354e2d3d12e305d386686](https://www.virustotal.com/gui/file/f6813447b2eebafd134a6f5042c69e0792978df8b5f354e2d3d12e305d386686)

**Impact Assessment:** While image files such as icons (`favicon.ico`) are inherently non-executable, their presence across unverified external infrastructure can serve as an early indicator of credential phishing campaigns targetting institutional staff and students.

---

## V. Undetected/Benign Observations

### Legitimate Web Services and Subdomains
All contacted URLs directly under the target domain were evaluated by security engines and found to be clean (0 vendor detections):

* [https://www.moulton.ac.uk/](https://www.virustotal.com/gui/url/515813671168d4870f48d276a0bf9296865b356f87161666640759fac12d82fe) *(0/92 malicious - Main Public Portal)*
* [https://store.moulton.ac.uk/](https://www.virustotal.com/gui/url/7f14b883027f0ad757bbe85f14c1c9d6455eee10dacbf9adfb1e1f41bc9a7593) *(0/93 malicious - Institutional Store)*
* [http://moulton.ac.uk/](https://www.virustotal.com/gui/url/f66f26eca80e5c125a4280f91e80cf37447be88f53a74bfc0958855567ec660f) *(0/92 malicious - HTTP Web Endpoint)*
* [https://moulton.ac.uk/](https://www.virustotal.com/gui/url/8b01fd4b198a9b5cf2900e55880b92f313453b0efd97e74db9af2774a93c972b) *(0/92 malicious - HTTPS Root Endpoint)*
* [http://www.moulton.ac.uk/](https://www.virustotal.com/gui/url/91f9669135a3b09eac9b18b16e16acb3e048a4032710c846c34246ef90169a00) *(0/95 malicious - HTTP WWW Endpoint)*
* [https://webenrolment.moulton.ac.uk/](https://www.virustotal.com/gui/url/d485fd7ca613fd2bc3c7646f8b919060e301cde913ce495c2c7285dd3df63ec5) *(0/94 malicious - Student Web Enrolment)*
* [https://ols.moulton.ac.uk/](https://www.virustotal.com/gui/url/301272f5293df421ba08934aff9b8d6b552837f8f29ef2f4c96d4d2cbdf2268f) *(0/94 malicious - Online Student Services)*
* [https://proportal.moulton.ac.uk/](https://www.virustotal.com/gui/url/e952076612b285300c1b3cc4608fcc55cbba0e8961cde5d3068b72fe43e793da) *(0/97 malicious - ProPortal Administration)*
* [https://password.moulton.ac.uk/](https://www.virustotal.com/gui/url/c9e1d391790862afd7a48e04757b8b10abeb0719c7ea920f7e18c92d533c4491) *(0/97 malicious - Self-Service Password Portal)*

### Enumerated Subdomain Assets
The target domain resolves across several operational and legacy academic subdomains:
* Enrolment & Learning Systems: [webenrolment.moulton.ac.uk](https://www.virustotal.com/gui/domain/webenrolment.moulton.ac.uk), [oldmoodle.moulton.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.moulton.ac.uk), [mahara.moulton.ac.uk](https://www.virustotal.com/gui/domain/mahara.moulton.ac.uk), [catalog.moulton.ac.uk](https://www.virustotal.com/gui/domain/catalog.moulton.ac.uk)
* Core Infrastructure & Access: [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk), [mx.moulton.ac.uk](https://www.virustotal.com/gui/domain/mx.moulton.ac.uk), [helpdesk.moulton.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.moulton.ac.uk), [desktopmfa.moulton.ac.uk](https://www.virustotal.com/gui/domain/desktopmfa.moulton.ac.uk), [desktopaccess.moulton.ac.uk](https://www.virustotal.com/gui/domain/desktopaccess.moulton.ac.uk), [gdrive.moulton.ac.uk](https://www.virustotal.com/gui/domain/gdrive.moulton.ac.uk)
* Testing & Internal Routing: [testmigration.moulton.ac.uk](https://www.virustotal.com/gui/domain/testmigration.moulton.ac.uk), [moulton-web.moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton-web.moulton.ac.uk), [emman.moulton.ac.uk](https://www.virustotal.com/gui/domain/emman.moulton.ac.uk), [wgoutbound.moulton.ac.uk](https://www.virustotal.com/gui/domain/wgoutbound.moulton.ac.uk), [mt.moulton.ac.uk](https://www.virustotal.com/gui/domain/mt.moulton.ac.uk)

**Conclusion:** The infrastructure supporting [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk) shows no active indicators of compromise or malicious vendor detections. Organizations should focus on defensive brand protection, monitoring external lookalike favicons, and maintaining robust access controls across all public-facing authentication portals.

---

## Target (DOMAIN): [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4](https://www.virustotal.com/gui/file/5fa721ffd63928a99718faf555b4fdac8006100775b7d0092d67df5e12f3dcc4) (Type: FILE)
  - [5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e](https://www.virustotal.com/gui/file/5dcf09b663fd5340db1f651fab2e7a2756dddf23d8779cf21ff48050391e011e) (Type: FILE)
  - [8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d](https://www.virustotal.com/gui/file/8405fa5392979ceb21e9372f03f6ff3aeb349649601e8bc4cc8342fd92f24e7d) (Type: FILE)
  - [2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec](https://www.virustotal.com/gui/file/2221154a03d18d56ec046aaf1a63dbaf4b9e1c578a07ccfffea2eacd010ecbec) (Type: FILE)
  - [5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9](https://www.virustotal.com/gui/file/5a5032042d1158eef5f3a8fced1cc495bb0fc13a025318bffb053143a8b3d1b9) (Type: FILE)
  - [bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb](https://www.virustotal.com/gui/file/bd2a80a711295d74893c56c9b0cc040a1658e8c69e9d15fb135efd3582a6badb) (Type: FILE)
  - [6f6399a07eb63c7dd179432246454315b14aa52148748d2328f9262a07b4b46c](https://www.virustotal.com/gui/file/6f6399a07eb63c7dd179432246454315b14aa52148748d2328f9262a07b4b46c) (Type: FILE)
  - [66e9081d86e586e19ff94d08798f781567791d455b3ba479f543ea15597e2c06](https://www.virustotal.com/gui/file/66e9081d86e586e19ff94d08798f781567791d455b3ba479f543ea15597e2c06) (Type: FILE)
  - [3560ae3503d404232ef8a782d0e700b92f0ad66f039b512f0a7b8605af653ed8](https://www.virustotal.com/gui/file/3560ae3503d404232ef8a782d0e700b92f0ad66f039b512f0a7b8605af653ed8) (Type: FILE)
  - [7cd341eba540dce4ea3759cdfae655dfebd37f84e575768d4eebcddfe3f8a52d](https://www.virustotal.com/gui/file/7cd341eba540dce4ea3759cdfae655dfebd37f84e575768d4eebcddfe3f8a52d) (Type: FILE)
  - [91261da6eec92d3c08c804d5a599c8a63fd2047a33ecc782d9ec171469b1aacd](https://www.virustotal.com/gui/file/91261da6eec92d3c08c804d5a599c8a63fd2047a33ecc782d9ec171469b1aacd) (Type: FILE)
  - [8d36c86a4c47fe08b54eb219867facecb1c1095f08eabf5f472a296cc6a33811](https://www.virustotal.com/gui/file/8d36c86a4c47fe08b54eb219867facecb1c1095f08eabf5f472a296cc6a33811) (Type: FILE)
  - [df8659887a9977440b2bd8acb42964be650dd341f705c0490a10af044d4cce0a](https://www.virustotal.com/gui/file/df8659887a9977440b2bd8acb42964be650dd341f705c0490a10af044d4cce0a) (Type: FILE)
  - [5db9cf9d9028528aa88716881d08eb140245023f80486b01e6e78ebc23ab87df](https://www.virustotal.com/gui/file/5db9cf9d9028528aa88716881d08eb140245023f80486b01e6e78ebc23ab87df) (Type: FILE)
  - [cac4951af73458a70ec8314a1bef3e75a17ff157b3e3c8e962c19d011324d7f6](https://www.virustotal.com/gui/file/cac4951af73458a70ec8314a1bef3e75a17ff157b3e3c8e962c19d011324d7f6) (Type: FILE)
  - [9e34ac302d00bfd26804bfac9a42411c6428ebca92c5284e5027810da2a17ab3](https://www.virustotal.com/gui/file/9e34ac302d00bfd26804bfac9a42411c6428ebca92c5284e5027810da2a17ab3) (Type: FILE)
  - [83e9d3dba7ed575ae7e555ec800a709053a6c43dea3f9722891aa16e7f86c876](https://www.virustotal.com/gui/file/83e9d3dba7ed575ae7e555ec800a709053a6c43dea3f9722891aa16e7f86c876) (Type: FILE)
  - [7caffbd0b6d1257d30d1bb8bab102d08ec95a2bad4a768f399b3dff08e831cc2](https://www.virustotal.com/gui/file/7caffbd0b6d1257d30d1bb8bab102d08ec95a2bad4a768f399b3dff08e831cc2) (Type: FILE)
  - [624f0a471a2535c4754e1f6974b0e64ee70d6907738346e2a11d0bff20258b8c](https://www.virustotal.com/gui/file/624f0a471a2535c4754e1f6974b0e64ee70d6907738346e2a11d0bff20258b8c) (Type: FILE)
  - [f6813447b2eebafd134a6f5042c69e0792978df8b5f354e2d3d12e305d386686](https://www.virustotal.com/gui/file/f6813447b2eebafd134a6f5042c69e0792978df8b5f354e2d3d12e305d386686) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.moulton.ac.uk/](https://www.virustotal.com/gui/url/515813671168d4870f48d276a0bf9296865b356f87161666640759fac12d82fe) *(Verdict: 0/92 malicious)*
  - [https://store.moulton.ac.uk/](https://www.virustotal.com/gui/url/7f14b883027f0ad757bbe85f14c1c9d6455eee10dacbf9adfb1e1f41bc9a7593) *(Verdict: 0/93 malicious)*
  - [http://moulton.ac.uk/](https://www.virustotal.com/gui/url/f66f26eca80e5c125a4280f91e80cf37447be88f53a74bfc0958855567ec660f) *(Verdict: 0/92 malicious)*
  - [https://moulton.ac.uk/](https://www.virustotal.com/gui/url/8b01fd4b198a9b5cf2900e55880b92f313453b0efd97e74db9af2774a93c972b) *(Verdict: 0/92 malicious)*
  - [http://www.moulton.ac.uk/](https://www.virustotal.com/gui/url/91f9669135a3b09eac9b18b16e16acb3e048a4032710c846c34246ef90169a00) *(Verdict: 0/95 malicious)*
  - [https://webenrolment.moulton.ac.uk/](https://www.virustotal.com/gui/url/d485fd7ca613fd2bc3c7646f8b919060e301cde913ce495c2c7285dd3df63ec5) *(Verdict: 0/94 malicious)*
  - [https://ols.moulton.ac.uk/](https://www.virustotal.com/gui/url/301272f5293df421ba08934aff9b8d6b552837f8f29ef2f4c96d4d2cbdf2268f) *(Verdict: 0/94 malicious)*
  - [https://proportal.moulton.ac.uk/](https://www.virustotal.com/gui/url/e952076612b285300c1b3cc4608fcc55cbba0e8961cde5d3068b72fe43e793da) *(Verdict: 0/97 malicious)*
  - [https://password.moulton.ac.uk/](https://www.virustotal.com/gui/url/c9e1d391790862afd7a48e04757b8b10abeb0719c7ea920f7e18c92d533c4491) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.105](https://www.virustotal.com/gui/ip-address/192.124.249.105) *(Date: 2020-06-01)*
  - [52.232.38.55](https://www.virustotal.com/gui/ip-address/52.232.38.55) *(Date: 2019-11-26)*
  - [5.79.36.181](https://www.virustotal.com/gui/ip-address/5.79.36.181) *(Date: 2018-04-19)*
  - [37.188.117.30](https://www.virustotal.com/gui/ip-address/37.188.117.30) *(Date: 2015-02-14)*
- **Subdomains**:
  - [webenrolment.moulton.ac.uk](https://www.virustotal.com/gui/domain/webenrolment.moulton.ac.uk)
  - [oldmoodle.moulton.ac.uk](https://www.virustotal.com/gui/domain/oldmoodle.moulton.ac.uk)
  - [moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton.ac.uk)
  - [testmigration.moulton.ac.uk](https://www.virustotal.com/gui/domain/testmigration.moulton.ac.uk)
  - [mahara.moulton.ac.uk](https://www.virustotal.com/gui/domain/mahara.moulton.ac.uk)
  - [mx.moulton.ac.uk](https://www.virustotal.com/gui/domain/mx.moulton.ac.uk)
  - [helpdesk.moulton.ac.uk](https://www.virustotal.com/gui/domain/helpdesk.moulton.ac.uk)
  - [desktopmfa.moulton.ac.uk](https://www.virustotal.com/gui/domain/desktopmfa.moulton.ac.uk)
  - [desktopaccess.moulton.ac.uk](https://www.virustotal.com/gui/domain/desktopaccess.moulton.ac.uk)
  - [gdrive.moulton.ac.uk](https://www.virustotal.com/gui/domain/gdrive.moulton.ac.uk)
  - [moulton-web.moulton.ac.uk](https://www.virustotal.com/gui/domain/moulton-web.moulton.ac.uk)
  - [catalog.moulton.ac.uk](https://www.virustotal.com/gui/domain/catalog.moulton.ac.uk)
  - [emman.moulton.ac.uk](https://www.virustotal.com/gui/domain/emman.moulton.ac.uk)
  - [wgoutbound.moulton.ac.uk](https://www.virustotal.com/gui/domain/wgoutbound.moulton.ac.uk)
  - [mt.moulton.ac.uk](https://www.virustotal.com/gui/domain/mt.moulton.ac.uk)
---