# GTI Analysis Report
Generated on: 2026-07-31 12:50:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of Academic Infrastructure

**Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus:** Assessment of UK Higher Education (`.ac.uk`) Infrastructure Targets

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted across six targeting domains within the UK academic ecosystem: [bands.ac.uk](https://www.virustotal.com/gui/domain/bands.ac.uk), [barnet.ac.uk](https://www.virustotal.com/gui/domain/barnet.ac.uk), [barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/barnetsouthgate.ac.uk), [btas.ac.uk](https://www.virustotal.com/gui/domain/btas.ac.uk), [hendon.ac.uk](https://www.virustotal.com/gui/domain/hendon.ac.uk), and [southgate.ac.uk](https://www.virustotal.com/gui/domain/southgate.ac.uk). 

Overall security posture across these domain targets indicates a **LOW** to **MINIMAL** immediate operational risk profile. All six primary domains received clean assessment verdicts of **0/91 (UNDETECTED)** by security vendors. However, deep telemetry analysis reveals isolated low-level security vendor detections (1 engine flagging) associated with specific URLs under [bands.ac.uk](https://www.virustotal.com/gui/domain/bands.ac.uk), [barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/barnetsouthgate.ac.uk), and [hendon.ac.uk](https://www.virustotal.com/gui/domain/hendon.ac.uk). These detections overwhelmingly reflect isolated vendor heuristics, misconfigurations, or web-reputation anomalies rather than active malicious compromise or persistent adversary presence.

Additionally, infrastructure mapping highlights shared IP hosting resolutions across multiple institutional domains—notably [192.124.249.53](https://www.virustotal.com/gui/ip-address/192.124.249.53) (Sucuri Web Application Firewall infrastructure) and [194.82.201.8](https://www.virustotal.com/gui/ip-address/194.82.201.8) (JANET academic backbone network). 

---

## II. Threat Actors and Campaigns

Based on current Google Threat Intelligence (GTI) and VirusTotal telemetry, **no explicit Advanced Persistent Threat (APT) groups, financial cybercrime collectives, or named adversary campaigns** have been directly tied to these specific domain assets.

### Institutional Exposure & Attack Surface Dynamics
While no targeted campaigns were identified, the structural footprint of these domains exposes typical educational sector vulnerabilities:
1. **Support Portals & Administrative Endpoints**: Endpoints such as [https://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/49add122d8527f50f528a52f60fa5d02c6fee890dc53f4cb369e4c50419fe9f7) serve as high-value targets for credential harvesting campaigns. Single-vendor flags on such subdomains warrant proactive audit to prevent impersonation or proxy abuse.
2. **Student & Residential Infrastructure**: Subdomains such as [freenet.barnet.ac.uk](https://www.virustotal.com/gui/domain/freenet.barnet.ac.uk) and the series of residential network nodes (e.g., [gh-resnet-98.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-98.barnet.ac.uk), [gh-resnet-103.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-103.barnet.ac.uk)) represent expanded peripheral surfaces where unmonitored user devices could inadvertently host or originate malicious activity.
3. **Legacy Unified Communications Infrastructure**: Active subdomains for legacy platforms like Skype for Business/Lync (e.g., [sfbextweb2.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sfbextweb2.barnetsouthgate.ac.uk), [lyncdiscover.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.barnetsouthgate.ac.uk), [sip.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sip.barnetsouthgate.ac.uk)) require continuous patching against legacy exploit vectors.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Support Portal Inspection**: Perform immediate web application firewall (WAF) and SSL/TLS security reviews on [https://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/49add122d8527f50f528a52f60fa5d02c6fee890dc53f4cb369e4c50419fe9f7) and [http://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/1644e1ddd7025b59345773d688ae61ad11f39ee55e2eb56f60e8882177aa4fb8) to identify why a vendor flagged these endpoints (e.g., missing security headers, stale SSL certificates, unencrypted HTTP submission).
2. **Enforce HTTPS Redirects**: Enforce strict HTTPS/HSTS policies across base endpoints including [http://bands.ac.uk/](https://www.virustotal.com/gui/url/70089590e7118e4015cc8bcd2964f6f5f6e22224d50de36a5f39a26481517036) and [http://hendon.ac.uk/](https://www.virustotal.com/gui/url/7e349c0c43c4c074ac2e79f3ade074b0d34aa79b0523c5182c0528034d800213) to eliminate cleartext communication risks and clear vendor flags associated with unencrypted web services.
3. **Subdomain Pruning & Monitoring**: Audit legacy residential subdomains ([gh-resnet-25.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-25.barnet.ac.uk) through [gh-resnet-106.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-106.barnet.ac.uk)) and test instances like [v1test.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/v1test.barnetsouthgate.ac.uk) to ensure proper access controls and decommission unneeded DNS entries.

### Detection Engineering: YARA Rule
To proactively hunt for unauthorized web shell deployments or credential harvesting scripts on these academic web hosts, deploy the following YARA rule:

```yara
rule Generic_Academic_Portal_Phish_Or_Webshell {
    meta:
        description = "Detects unauthorized credential harvesting or web shell patterns on institutional educational portals"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Academic Threat Review"

    strings:
        $p1 = "POST" ascii wide nocase
        $p2 = "password" ascii wide nocase
        $p3 = "login_student" ascii wide nocase
        $s1 = "eval(base64_decode" ascii wide
        $s2 = "system($_GET[" ascii wide
        $s3 = "passthru(" ascii wide

    condition:
        (uint16(0) == 0x3F3C or uint32(0) == 0x613F3C3C) and
        (all of ($p*) or 1 of ($s*))
}
```

### Network Blocklist & Monitoring Candidates
The following network indicators should be added to institutional SIEM/EDR monitoring lists for continuous traffic verification:

* **URL Infrastructure (Suspicious / Flagged Endpoints)**:
  * [http://bands.ac.uk/](https://www.virustotal.com/gui/url/70089590e7118e4015cc8bcd2964f6f5f6e22224d50de36a5f39a26481517036)
  * [https://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/49add122d8527f50f528a52f60fa5d02c6fee890dc53f4cb369e4c50419fe9f7)
  * [http://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/1644e1ddd7025b59345773d688ae61ad11f39ee55e2eb56f60e8882177aa4fb8)
  * [https://hendon.ac.uk/](https://www.virustotal.com/gui/url/51f059f5b608812175e269589ea24fe0493bc4bda866809d483567aac0027e60)
  * [http://hendon.ac.uk/](https://www.virustotal.com/gui/url/7e349c0c43c4c074ac2e79f3ade074b0d34aa79b0523c5182c0528034d800213)

* **IP Infrastructure (Shared Institutional & Cloud Proxy Nodes)**:
  * [192.124.249.53](https://www.virustotal.com/gui/ip-address/192.124.249.53) (Sucuri WAF Resolution)
  * [194.82.201.8](https://www.virustotal.com/gui/ip-address/194.82.201.8) (JANET Infrastructure Resolution)

---

## IV. Key Threats Identified

The telemetry dataset contains no confirmed malicious malware files, binaries, or active ransomware hashes. Threat items are restricted to low-level security vendor flags on web endpoints.

### 1. High / Critical Severity Threats
* **None Identified**: No active binaries, malicious file hashes, or high-confidence malicious domains were detected across the analyzed targets.

### 2. Medium Severity / Suspicious URL Endpoints
The following specific endpoints returned minor vendor detections (1 security vendor flag out of ~90+ engines). While likely representing low-confidence false positives or heuristic web flags, they represent points of interest:

* **[http://bands.ac.uk/](https://www.virustotal.com/gui/url/70089590e7118e4015cc8bcd2964f6f5f6e22224d50de36a5f39a26481517036)**
  * **Verdict**: 1/96 malicious security vendors.
  * **Analysis**: Root HTTP endpoint flagged by a single engine. Unencrypted HTTP access without automatic TLS redirection frequently triggers automated engine flagging for baseline communication security.
* **[https://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/49add122d8527f50f528a52f60fa5d02c6fee890dc53f4cb369e4c50419fe9f7) & [http://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/1644e1ddd7025b59345773d688ae61ad11f39ee55e2eb56f60e8882177aa4fb8)**
  * **Verdict**: 1/92 malicious security vendors.
  * **Analysis**: Support portal subdomains under [barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/barnetsouthgate.ac.uk). Vendor detections on support interfaces typically stem from login script structures or mixed content warnings.
* **[https://hendon.ac.uk/](https://www.virustotal.com/gui/url/51f059f5b608812175e269589ea24fe0493bc4bda866809d483567aac0027e60) & [http://hendon.ac.uk/](https://www.virustotal.com/gui/url/7e349c0c43c4c074ac2e79f3ade074b0d34aa79b0523c5182c0528034d800213)**
  * **Verdict**: 1/88 malicious security vendors.
  * **Analysis**: Primary web endpoints for Hendon academic domain. Isolated detection is indicative of stale IP classification or historical web reputation scoring rather than active compromise.

---

## V. Undetected / Benign Observations

The core domain infrastructure across all analyzed target entities is clean and marked as **UNDETECTED** (0/91 vendor verdicts). 

### Domain Summary & Legitimate Infrastructure
* **[btas.ac.uk](https://www.virustotal.com/gui/domain/btas.ac.uk)**: Entirely clear baseline (0/91). No suspicious communicating URLs or IP resolutions recorded.
* **[bands.ac.uk](https://www.virustotal.com/gui/domain/bands.ac.uk)**: Domain clean (0/91).
* **[hendon.ac.uk](https://www.virustotal.com/gui/domain/hendon.ac.uk)**: Domain clean (0/91). Active web subdomain [www.hendon.ac.uk](https://www.virustotal.com/gui/domain/www.hendon.ac.uk) maps to standard institutional web hosting.
* **[southgate.ac.uk](https://www.virustotal.com/gui/domain/southgate.ac.uk)**: Domain clean (0/91). Associated with institutional operational infrastructure including [mail.southgate.ac.uk](https://www.virustotal.com/gui/domain/mail.southgate.ac.uk), [dns.southgate.ac.uk](https://www.virustotal.com/gui/domain/dns.southgate.ac.uk), [www.southgate.ac.uk](https://www.virustotal.com/gui/domain/www.southgate.ac.uk), and legacy portal [www2.southgate.ac.uk](https://www.virustotal.com/gui/domain/www2.southgate.ac.uk).
* **[barnet.ac.uk](https://www.virustotal.com/gui/domain/barnet.ac.uk)**: Domain clean (0/91). Validated associated endpoints include [http://barnet.ac.uk/](https://www.virustotal.com/gui/url/7664341a143f7c1b18fd1c564dace594bfb2abb0d8cfe9da7fb049cb11cfb6dd) (0/92) and [https://barnet.ac.uk/](https://www.virustotal.com/gui/url/1fa2ff4dc0914b5ab9512be46c564b015b0b66a5eb385ae8254147839a195ce4) (0/92). Discovered subdomains include student housing networks:
  * [freenet.barnet.ac.uk](https://www.virustotal.com/gui/domain/freenet.barnet.ac.uk)
  * [gh-resnet-25.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-25.barnet.ac.uk), [gh-resnet-29.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-29.barnet.ac.uk), [gh-resnet-47.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-47.barnet.ac.uk), [gh-resnet-62.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-62.barnet.ac.uk), [gh-resnet-64.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-64.barnet.ac.uk), [gh-resnet-68.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-68.barnet.ac.uk), [gh-resnet-70.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-70.barnet.ac.uk), [gh-resnet-81.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-81.barnet.ac.uk), [gh-resnet-95.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-95.barnet.ac.uk), [gh-resnet-98.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-98.barnet.ac.uk), [gh-resnet-101.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-101.barnet.ac.uk), [gh-resnet-102.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-102.barnet.ac.uk), [gh-resnet-103.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-103.barnet.ac.uk), [gh-resnet-106.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-106.barnet.ac.uk)
* **[barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/barnetsouthgate.ac.uk)**: Domain clean (0/91). Hosts multiple administrative, portal, learning, and static web resource URLs confirmed benign:
  * **Benign Educational & Portal URLs**: [https://prospect.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/53bb929c0483db7aac71fd6673d401de5ca8755ecb2b2cfa91fb79063b2a8813) (0/92), [https://barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/94c6ccdf2e16d056af3fe82807262777c1d97abedbcd5f16fecb19025af92b15) (0/92), [http://www.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/013a95019b5da3ddecfaa76ec3439cb9d3ddb7dacad8cc1ebb752b23f1456248) (0/92), [https://www.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/0a2ab9d427d3e57ad57e02687c77a70495de897aeb6c4a032bcb8beccc909621) (0/92), [http://ilearn.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/36a3d936a435e13b296399600b74d30fa33a4c0f862ecdf273657f427cb2325b) (0/93), [http://barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/29df986865dc9872ef20f97dc16be5ab146316e64f3a9616f9dd878702314bf8) (0/92), [https://proportal.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/2a088017e9ad5de0ca96dbdcae62a1c157526e7a4c03be272b1928269f6ea522) (0/98), [http://ilearn-archive.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/c6ab92ae3dcf14ebf110e18d56aa020a95841721b1464f36f7ffa0dc45f8b0a3) (0/97), [https://barnetsouthgate.ac.uk/open-events](https://www.virustotal.com/gui/url/1ea3c906b56a59921d454a33dcf31a21f30b316941041e33bdb92014667c7b0a) (0/97), [https://barnetsouthgate.ac.uk/esol](https://www.virustotal.com/gui/url/73f36724ddeead81826d84d947cdfde32c4c12da1ee389943657c3311b1a48a8) (0/96), [http://barnetsouthgate.ac.uk/favicon.ico](https://www.virustotal.com/gui/url/017d6a136470f479a7766f94416f4ed1821f21ff0bd285456192434a30da0233) (0/88), [http://barnetsouthgate.ac.uk/bundles/app/javascript/bootstrap/jquery.js](https://www.virustotal.com/gui/url/0f096a269519554de4a689a160c61861fe2ea38a98aaaaee2b4b80b931f191e7) (0/80).
  * **Validated Operational Subdomains**: [knowledgeflow.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.barnetsouthgate.ac.uk), [proportalparent.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/proportalparent.barnetsouthgate.ac.uk), [rodc01.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/rodc01.barnetsouthgate.ac.uk), [sfbextweb2.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sfbextweb2.barnetsouthgate.ac.uk), [dialin.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/dialin.barnetsouthgate.ac.uk), [v1test.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/v1test.barnetsouthgate.ac.uk), [crl.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/crl.barnetsouthgate.ac.uk), [sfbextweb02.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sfbextweb02.barnetsouthgate.ac.uk), [webapp02.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/webapp02.barnetsouthgate.ac.uk), [webapp01.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/webapp01.barnetsouthgate.ac.uk), [lyncdiscover.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.barnetsouthgate.ac.uk), [sip.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sip.barnetsouthgate.ac.uk), [sip02.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sip02.barnetsouthgate.ac.uk), [ext-f2l-static-145.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/ext-f2l-static-145.barnetsouthgate.ac.uk), [ext-f2l-static-147.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/ext-f2l-static-147.barnetsouthgate.ac.uk).

---

## Target (DOMAIN): [bands.ac.uk](https://www.virustotal.com/gui/domain/bands.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bands.ac.uk/](https://www.virustotal.com/gui/url/70089590e7118e4015cc8bcd2964f6f5f6e22224d50de36a5f39a26481517036) *(Verdict: 1/96 malicious)*
---
## Target (DOMAIN): [barnet.ac.uk](https://www.virustotal.com/gui/domain/barnet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://barnet.ac.uk/](https://www.virustotal.com/gui/url/7664341a143f7c1b18fd1c564dace594bfb2abb0d8cfe9da7fb049cb11cfb6dd) *(Verdict: 0/92 malicious)*
  - [https://barnet.ac.uk/](https://www.virustotal.com/gui/url/1fa2ff4dc0914b5ab9512be46c564b015b0b66a5eb385ae8254147839a195ce4) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.53](https://www.virustotal.com/gui/ip-address/192.124.249.53) *(Date: 2019-12-03)*
  - [194.82.201.8](https://www.virustotal.com/gui/ip-address/194.82.201.8) *(Date: 2015-07-01)*
- **Subdomains**:
  - [freenet.barnet.ac.uk](https://www.virustotal.com/gui/domain/freenet.barnet.ac.uk)
  - [gh-resnet-98.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-98.barnet.ac.uk)
  - [gh-resnet-70.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-70.barnet.ac.uk)
  - [gh-resnet-95.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-95.barnet.ac.uk)
  - [gh-resnet-29.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-29.barnet.ac.uk)
  - [gh-resnet-47.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-47.barnet.ac.uk)
  - [gh-resnet-103.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-103.barnet.ac.uk)
  - [gh-resnet-101.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-101.barnet.ac.uk)
  - [gh-resnet-81.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-81.barnet.ac.uk)
  - [gh-resnet-62.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-62.barnet.ac.uk)
  - [gh-resnet-68.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-68.barnet.ac.uk)
  - [gh-resnet-106.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-106.barnet.ac.uk)
  - [gh-resnet-64.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-64.barnet.ac.uk)
  - [gh-resnet-25.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-25.barnet.ac.uk)
  - [gh-resnet-102.barnet.ac.uk](https://www.virustotal.com/gui/domain/gh-resnet-102.barnet.ac.uk)
---
## Target (DOMAIN): [barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/barnetsouthgate.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/49add122d8527f50f528a52f60fa5d02c6fee890dc53f4cb369e4c50419fe9f7) *(Verdict: 1/92 malicious)*
  - [http://support.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/1644e1ddd7025b59345773d688ae61ad11f39ee55e2eb56f60e8882177aa4fb8) *(Verdict: 1/92 malicious)*
  - [https://prospect.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/53bb929c0483db7aac71fd6673d401de5ca8755ecb2b2cfa91fb79063b2a8813) *(Verdict: 0/92 malicious)*
  - [https://barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/94c6ccdf2e16d056af3fe82807262777c1d97abedbcd5f16fecb19025af92b15) *(Verdict: 0/92 malicious)*
  - [http://www.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/013a95019b5da3ddecfaa76ec3439cb9d3ddb7dacad8cc1ebb752b23f1456248) *(Verdict: 0/92 malicious)*
  - [https://www.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/0a2ab9d427d3e57ad57e02687c77a70495de897aeb6c4a032bcb8beccc909621) *(Verdict: 0/92 malicious)*
  - [http://ilearn.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/36a3d936a435e13b296399600b74d30fa33a4c0f862ecdf273657f427cb2325b) *(Verdict: 0/93 malicious)*
  - [http://barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/29df986865dc9872ef20f97dc16be5ab146316e64f3a9616f9dd878702314bf8) *(Verdict: 0/92 malicious)*
  - [https://proportal.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/2a088017e9ad5de0ca96dbdcae62a1c157526e7a4c03be272b1928269f6ea522) *(Verdict: 0/98 malicious)*
  - [http://ilearn-archive.barnetsouthgate.ac.uk/](https://www.virustotal.com/gui/url/c6ab92ae3dcf14ebf110e18d56aa020a95841721b1464f36f7ffa0dc45f8b0a3) *(Verdict: 0/97 malicious)*
  - [https://barnetsouthgate.ac.uk/open-events](https://www.virustotal.com/gui/url/1ea3c906b56a59921d454a33dcf31a21f30b316941041e33bdb92014667c7b0a) *(Verdict: 0/97 malicious)*
  - [https://barnetsouthgate.ac.uk/esol](https://www.virustotal.com/gui/url/73f36724ddeead81826d84d947cdfde32c4c12da1ee389943657c3311b1a48a8) *(Verdict: 0/96 malicious)*
  - [http://barnetsouthgate.ac.uk/favicon.ico](https://www.virustotal.com/gui/url/017d6a136470f479a7766f94416f4ed1821f21ff0bd285456192434a30da0233) *(Verdict: 0/88 malicious)*
  - [http://barnetsouthgate.ac.uk/bundles/app/javascript/bootstrap/jquery.js](https://www.virustotal.com/gui/url/0f096a269519554de4a689a160c61861fe2ea38a98aaaaee2b4b80b931f191e7) *(Verdict: 0/80 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.53](https://www.virustotal.com/gui/ip-address/192.124.249.53) *(Date: 2019-11-22)*
  - [194.82.201.8](https://www.virustotal.com/gui/ip-address/194.82.201.8) *(Date: 2014-09-21)*
- **Subdomains**:
  - [knowledgeflow.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.barnetsouthgate.ac.uk)
  - [proportalparent.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/proportalparent.barnetsouthgate.ac.uk)
  - [rodc01.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/rodc01.barnetsouthgate.ac.uk)
  - [sfbextweb2.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sfbextweb2.barnetsouthgate.ac.uk)
  - [dialin.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/dialin.barnetsouthgate.ac.uk)
  - [v1test.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/v1test.barnetsouthgate.ac.uk)
  - [crl.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/crl.barnetsouthgate.ac.uk)
  - [sfbextweb02.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sfbextweb02.barnetsouthgate.ac.uk)
  - [webapp02.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/webapp02.barnetsouthgate.ac.uk)
  - [webapp01.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/webapp01.barnetsouthgate.ac.uk)
  - [lyncdiscover.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.barnetsouthgate.ac.uk)
  - [sip.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sip.barnetsouthgate.ac.uk)
  - [sip02.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/sip02.barnetsouthgate.ac.uk)
  - [ext-f2l-static-145.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/ext-f2l-static-145.barnetsouthgate.ac.uk)
  - [ext-f2l-static-147.barnetsouthgate.ac.uk](https://www.virustotal.com/gui/domain/ext-f2l-static-147.barnetsouthgate.ac.uk)
---
## Target (DOMAIN): [btas.ac.uk](https://www.virustotal.com/gui/domain/btas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [hendon.ac.uk](https://www.virustotal.com/gui/domain/hendon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hendon.ac.uk/](https://www.virustotal.com/gui/url/51f059f5b608812175e269589ea24fe0493bc4bda866809d483567aac0027e60) *(Verdict: 1/88 malicious)*
  - [http://hendon.ac.uk/](https://www.virustotal.com/gui/url/7e349c0c43c4c074ac2e79f3ade074b0d34aa79b0523c5182c0528034d800213) *(Verdict: 1/88 malicious)*
- **Subdomains**:
  - [www.hendon.ac.uk](https://www.virustotal.com/gui/domain/www.hendon.ac.uk)
---
## Target (DOMAIN): [southgate.ac.uk](https://www.virustotal.com/gui/domain/southgate.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [192.124.249.53](https://www.virustotal.com/gui/ip-address/192.124.249.53) *(Date: 2019-10-26)*
  - [194.82.201.8](https://www.virustotal.com/gui/ip-address/194.82.201.8) *(Date: 2014-08-01)*
- **Subdomains**:
  - [www2.southgate.ac.uk](https://www.virustotal.com/gui/domain/www2.southgate.ac.uk)
  - [mail.southgate.ac.uk](https://www.virustotal.com/gui/domain/mail.southgate.ac.uk)
  - [dns.southgate.ac.uk](https://www.virustotal.com/gui/domain/dns.southgate.ac.uk)
  - [www.southgate.ac.uk](https://www.virustotal.com/gui/domain/www.southgate.ac.uk)
---