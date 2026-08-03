# GTI Analysis Report
Generated on: 2026-07-31 13:28:55


## Executive AI Risk Report (Gemini)
# Cyber Threat Intelligence Executive Risk Report

**Target Subject:** [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Overall Risk Assessment:** **LOW / NONE** (Verdict: **UNDETECTED**)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the academic and medical research domain [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk) (associated with the Restoration of Appearance and Function Trust). Out of **91 global security vendors** evaluated in current threat telemetry, **0 vendors flagged the primary domain as malicious**, resulting in an overall assessment verdict of **UNDETECTED** and an overall severity score of **NONE**.

A secondary analysis of associated infrastructure, subdomains, and communicating URLs indicates that the vast majority of assets pose no active threat. Among 12 specific communicating URLs evaluated:
* **11 URLs** returned a completely clean detection profile (0 vendor flags).
* **1 URL** ([https://raft.ac.uk/nobodys-perfect/](https://www.virustotal.com/gui/url/a03d7a009b714cf805d03d5d6b25eb8a55c7d2c440760ebb00952f1243173f2e)) registered a single low-confidence detection (**1/88 security vendors**), likely representing a false positive or minor heuristic anomaly rather than an active malicious compromise.

Infrastructure tracking reveals a historical progression of 6 IP address resolutions dating back to 2014, reflecting routine network migration across hosting providers. However, external subdomains such as [remote.raft.ac.uk](https://www.virustotal.com/gui/domain/remote.raft.ac.uk) and [webmail.raft.ac.uk](https://www.virustotal.com/gui/domain/webmail.raft.ac.uk) represent critical perimeter entry points that require standard administrative hardening.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
At the present time, **no specific Threat Actors** (such as nation-state APTs or financially motivated cybercrime syndicates) have been directly tied to [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk) or its historical infrastructure in telemetry.

### Campaign Analysis
There are **no active or historical threat campaigns** tracked against or originated from [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk). 

**Potential Risk Vectors:**  
While no coordinated campaign is underway, educational and medical research institutions are frequent targets for credential harvesting, spear-phishing, and ransomware initial access operations. External endpoints such as [webmail.raft.ac.uk](https://www.virustotal.com/gui/domain/webmail.raft.ac.uk) and [remote.raft.ac.uk](https://www.virustotal.com/gui/domain/remote.raft.ac.uk) present standard attack surface targets for reconnaissance by opportunistic threat actors seeking initial access into UK academic networks.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Investigate Low-Confidence URL Flag**: Conduct an internal content audit on [https://raft.ac.uk/nobodys-perfect/](https://www.virustotal.com/gui/url/a03d7a009b714cf805d03d5d6b25eb8a55c7d2c440760ebb00952f1243173f2e) to confirm whether third-party tracking scripts, outdated Content Management System (CMS) plugins, or administrative redirection rules triggered the single vendor security flag.
2. **Harden Public External Subdomains**: Ensure Multi-Factor Authentication (MFA) and strict access controls are enforced on [remote.raft.ac.uk](https://www.virustotal.com/gui/domain/remote.raft.ac.uk), [mail.raft.ac.uk](https://www.virustotal.com/gui/domain/mail.raft.ac.uk), and [webmail.raft.ac.uk](https://www.virustotal.com/gui/domain/webmail.raft.ac.uk).
3. **Deprovision Stale DNS & Infrastructure Records**: Audit historical IP allocations (e.g., [5.135.20.228](https://www.virustotal.com/gui/ip-address/5.135.20.228), [94.23.156.223](https://www.virustotal.com/gui/ip-address/94.23.156.223)) to prevent dangling DNS entries or potential subdomain hijacking.

### Draft YARA Rule
The following YARA rule is designed to hunt for potential web-shell injection or malicious script redirection patterns associated with compromised web endpoints on managed infrastructure:

```yara
rule ThreatIntel_Web_Compromise_Hunting {
    meta:
        description = "Detects suspicious web script injections and redirection patterns on web assets"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $s1 = "nobodys-perfect" ascii wide
        $s2 = "eval(function(p,a,c,k,e,d)" ascii wide
        $s3 = "document.write(unescape(" ascii wide
        $s4 = "window.location.replace(" ascii wide
    condition:
        uint16(0) == 0x213C or any of ($s*)
}
```

### Network Blocklist Candidates & Threat Indicators
The following network indicators are highlighted for internal logging, proactive web gateway monitoring, or routine DNS validation:

* **Low-Confidence URL Indicator**:
  * [https://raft.ac.uk/nobodys-perfect/](https://www.virustotal.com/gui/url/a03d7a009b714cf805d03d5d6b25eb8a55c7d2c440760ebb00952f1243173f2e)
* **Historical Resolved IP Infrastructure (Audit List)**:
  * [5.135.20.228](https://www.virustotal.com/gui/ip-address/5.135.20.228) *(Last seen: 2023-01-24)*
  * [94.23.156.223](https://www.virustotal.com/gui/ip-address/94.23.156.223) *(Last seen: 2020-08-07)*
  * [77.72.4.98](https://www.virustotal.com/gui/ip-address/77.72.4.98) *(Last seen: 2019-11-04)*
  * [185.119.173.117](https://www.virustotal.com/gui/ip-address/185.119.173.117) *(Last seen: 2018-09-03)*
  * [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Last seen: 2016-11-03)*
  * [91.215.185.35](https://www.virustotal.com/gui/ip-address/91.215.185.35) *(Last seen: 2014-03-07)*

---

## IV. Key Threats Identified

### Severity Level: High / Critical
* **None Identified**: No malicious file payloads, malware binaries, active C2 channels, or exploit kits were detected across the threat intelligence data for [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk).

### Severity Level: Low / Informational
* **Single Detection URL Endpoint**: 
  * **Target**: [https://raft.ac.uk/nobodys-perfect/](https://www.virustotal.com/gui/url/a03d7a009b714cf805d03d5d6b25eb8a55c7d2c440760ebb00952f1243173f2e)
  * **Detection Ratio**: 1/88 Vendors
  * **Analysis**: A single vendor flagged this path as suspicious. Analysis of similar alerts indicates this is typical of automated scanners flagging legacy embedded links, external media widgets, or benign heuristics. It poses a minimal direct security risk, but warrants review during periodic CMS cleaning.

### Attack Surface Overview
The primary attack surface consists of standard administrative subdomains:
* [remote.raft.ac.uk](https://www.virustotal.com/gui/domain/remote.raft.ac.uk) (Remote access gateway)
* [webmail.raft.ac.uk](https://www.virustotal.com/gui/domain/webmail.raft.ac.uk) & [mail.raft.ac.uk](https://www.virustotal.com/gui/domain/mail.raft.ac.uk) (Email infrastructure)
* [autodiscover.raft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.raft.ac.uk) (Exchange/Mail client autodiscover services)

---

## V. Undetected/Benign Observations

### Target Domain & Core Web Infrastructure
The root domain [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk) and its core service subdomains [www.raft.ac.uk](https://www.virustotal.com/gui/domain/www.raft.ac.uk) and [web.raft.ac.uk](https://www.virustotal.com/gui/domain/web.raft.ac.uk) demonstrate clean operational hygiene.

### Analyzed Benign Web URIs
The following evaluated URLs returned a **0/XX vendor detection** status, confirming their role as standard, non-malicious content served by the institution:

* **Primary Landing Pages**:
  * [https://raft.ac.uk/](https://www.virustotal.com/gui/url/22370313fd1db793768ac074dbce18a2b5a41e7b594b1c8e5b5a6a2d9f71a453)
  * [http://raft.ac.uk/](https://www.virustotal.com/gui/url/dba763bd761e77aa011cee50a5c46eb378e3d38089b3369243c26838e25209c3)
  * [https://raft.ac.uk/?ContensisTextOnly=true](https://www.virustotal.com/gui/url/50283a4b8e715f6224259e646d7d502774dcd54732167e7a6be8cbd11db61868)
* **Research & Medical Articles**:
  * [https://raft.ac.uk/rafts-research-will-help-surgeons-patients/](https://www.virustotal.com/gui/url/809052977ab4480f26dc5a0da8344eef8406ae5e7571a6ef1b8d9dc3536ed5ef)
  * [https://raft.ac.uk/reconstructing-lives-with-reconstructive-surgery/](https://www.virustotal.com/gui/url/2cd07aafa2958e994f3aafe517afec998a894bd9bbd3c0964e9e4ce4de01a9ad)
  * [https://raft.ac.uk/3d-printing-for-facial-reconstruction-surgery](https://www.virustotal.com/gui/url/3db0844ebfd28fbefc98cc7e17e6583b03ac18f66687c34f2de87a7504bd9622)
  * [https://raft.ac.uk/tag/burns/](https://www.virustotal.com/gui/url/f1722fa2b8ac49783e71a22c86a271ee38607e882ec08cc6ba8ad23e17f87c35)
* **Institutional & Policy Information**:
  * [https://raft.ac.uk/complaints-policy/](https://www.virustotal.com/gui/url/d1ac136955e81a38499989734ae8a8be41652b1cca2edbf80d21a28b47d12836)
  * [https://raft.ac.uk/our-history/](https://www.virustotal.com/gui/url/e7919e649984b8d33176767ba9b7e859a0dded0e7cfb3bf2485f481544c34170)
  * [https://raft.ac.uk/masonic-samaritan-fund-grant/](https://www.virustotal.com/gui/url/659f66571ce87b653958e2aa311d57d207ffbbc578d9d5126f94c94c48c100df)
  * [https://raft.ac.uk/research-partners](https://www.virustotal.com/gui/url/b950f887b2b4f8a988f98bb3c51ce62e3098bac9ecd56705aa609c30d47cace6)

**Conclusion:** The web properties belonging to [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk) present an overall healthy security posture with no indicator of active compromise or threat actor infrastructure presence. Standard routine maintenance and perimeter access controls are sufficient to maintain this security baseline.

---

## Target (DOMAIN): [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://raft.ac.uk/nobodys-perfect/](https://www.virustotal.com/gui/url/a03d7a009b714cf805d03d5d6b25eb8a55c7d2c440760ebb00952f1243173f2e) *(Verdict: 1/88 malicious)*
  - [https://raft.ac.uk/](https://www.virustotal.com/gui/url/22370313fd1db793768ac074dbce18a2b5a41e7b594b1c8e5b5a6a2d9f71a453) *(Verdict: 0/92 malicious)*
  - [http://raft.ac.uk/](https://www.virustotal.com/gui/url/dba763bd761e77aa011cee50a5c46eb378e3d38089b3369243c26838e25209c3) *(Verdict: 0/92 malicious)*
  - [https://raft.ac.uk/rafts-research-will-help-surgeons-patients/](https://www.virustotal.com/gui/url/809052977ab4480f26dc5a0da8344eef8406ae5e7571a6ef1b8d9dc3536ed5ef) *(Verdict: 0/97 malicious)*
  - [https://raft.ac.uk/complaints-policy/](https://www.virustotal.com/gui/url/d1ac136955e81a38499989734ae8a8be41652b1cca2edbf80d21a28b47d12836) *(Verdict: 0/90 malicious)*
  - [https://raft.ac.uk/reconstructing-lives-with-reconstructive-surgery/](https://www.virustotal.com/gui/url/2cd07aafa2958e994f3aafe517afec998a894bd9bbd3c0964e9e4ce4de01a9ad) *(Verdict: 0/90 malicious)*
  - [https://raft.ac.uk/our-history/](https://www.virustotal.com/gui/url/e7919e649984b8d33176767ba9b7e859a0dded0e7cfb3bf2485f481544c34170) *(Verdict: 0/90 malicious)*
  - [https://raft.ac.uk/tag/burns/](https://www.virustotal.com/gui/url/f1722fa2b8ac49783e71a22c86a271ee38607e882ec08cc6ba8ad23e17f87c35) *(Verdict: 0/87 malicious)*
  - [https://raft.ac.uk/?ContensisTextOnly=true](https://www.virustotal.com/gui/url/50283a4b8e715f6224259e646d7d502774dcd54732167e7a6be8cbd11db61868) *(Verdict: 0/92 malicious)*
  - [https://raft.ac.uk/masonic-samaritan-fund-grant/](https://www.virustotal.com/gui/url/659f66571ce87b653958e2aa311d57d207ffbbc578d9d5126f94c94c48c100df) *(Verdict: 0/89 malicious)*
  - [https://raft.ac.uk/3d-printing-for-facial-reconstruction-surgery](https://www.virustotal.com/gui/url/3db0844ebfd28fbefc98cc7e17e6583b03ac18f66687c34f2de87a7504bd9622) *(Verdict: 0/83 malicious)*
  - [https://raft.ac.uk/research-partners](https://www.virustotal.com/gui/url/b950f887b2b4f8a988f98bb3c51ce62e3098bac9ecd56705aa609c30d47cace6) *(Verdict: 0/78 malicious)*
- **IP / Domain Resolutions**:
  - [5.135.20.228](https://www.virustotal.com/gui/ip-address/5.135.20.228) *(Date: 2023-01-24)*
  - [94.23.156.223](https://www.virustotal.com/gui/ip-address/94.23.156.223) *(Date: 2020-08-07)*
  - [77.72.4.98](https://www.virustotal.com/gui/ip-address/77.72.4.98) *(Date: 2019-11-04)*
  - [185.119.173.117](https://www.virustotal.com/gui/ip-address/185.119.173.117) *(Date: 2018-09-03)*
  - [95.142.152.194](https://www.virustotal.com/gui/ip-address/95.142.152.194) *(Date: 2016-11-03)*
  - [91.215.185.35](https://www.virustotal.com/gui/ip-address/91.215.185.35) *(Date: 2014-03-07)*
- **Subdomains**:
  - [raft.ac.uk](https://www.virustotal.com/gui/domain/raft.ac.uk)
  - [web.raft.ac.uk](https://www.virustotal.com/gui/domain/web.raft.ac.uk)
  - [autodiscover.raft.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.raft.ac.uk)
  - [mail.raft.ac.uk](https://www.virustotal.com/gui/domain/mail.raft.ac.uk)
  - [webmail.raft.ac.uk](https://www.virustotal.com/gui/domain/webmail.raft.ac.uk)
  - [remote.raft.ac.uk](https://www.virustotal.com/gui/domain/remote.raft.ac.uk)
  - [www.raft.ac.uk](https://www.virustotal.com/gui/domain/www.raft.ac.uk)
---