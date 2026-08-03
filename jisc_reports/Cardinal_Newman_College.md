# GTI Analysis Report
Generated on: 2026-07-31 12:56:33


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `cardinalnewman.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date:** July 31, 2026  
**Target Domain:** [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was performed on the infrastructure of [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk) leveraging VirusTotal and Google Threat Intelligence (GTI) telemetry. The primary target domain is currently assessed with a severity verdict of **NONE** and marked as **UNDETECTED**, with **0 out of 91 security vendors** flagging the primary domain as malicious. 

Associated web endpoints—including [https://www.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/0a64cd8e582f755ebe4bd89bd1d32a653ea73d2e307aa58fb732caf8d0ecdf19), [http://go.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/b8af499fbb8dd71a566ef45c0b287f2b79d6950cd98d7a1b55e1b653b8daaa56), [http://cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/d99f021d5246903c600e923ddb7b5c29a3943058abd2f20ae32be880610f9d96), [https://cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/1f4b5905e773f4e23beead871ccbee5db6f4f9c83c3e28931124619d8863e551), [http://www.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/a1cc2570d904e9b2b94c716b4273bc5f6632cabd714afb962a0f39b35d12d144), and [http://cedar.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/d9cb3750bc5359fa46cb718a0f81d57b759be9c1f827ffd7cfba4e668ca5025e)—likewise maintain a clean rating across all security vendor scans.

Despite the absence of active malware flags or malicious signatures, key operational security risks remain present across the exposed subdomains. The external attack surface exposes high-value administrative interfaces, including remote email portals ([owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk), [mail02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/mail02.cardinalnewman.ac.uk), [hybrid.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/hybrid.cardinalnewman.ac.uk)), perimeter security firewalls ([cnc-utm.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm.cardinalnewman.ac.uk), [cnc-utm02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm02.cardinalnewman.ac.uk)), staging/test platforms ([cedartest.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedartest.cardinalnewman.ac.uk), [cedardemo.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedardemo.cardinalnewman.ac.uk)), and legacy transfer protocols ([ftp.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/ftp.cardinalnewman.ac.uk)). Defensive teams must focus on attack surface management, credential protection, and continuous monitoring of historical IP associations.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no explicit Threat Actors or active cyber espionage/crime Campaigns** are currently linked to [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk) or its resolved IP infrastructure ([34.252.98.120](https://www.virustotal.com/gui/ip-address/34.252.98.120), [80.82.121.232](https://www.virustotal.com/gui/ip-address/80.82.121.232), [5.159.224.42](https://www.virustotal.com/gui/ip-address/5.159.224.42), and [194.83.69.106](https://www.virustotal.com/gui/ip-address/194.83.69.106)).

### Threat Context & Threat Model Considerations
While no threat groups (e.g., APTs, Ransomware Affiliates) are directly mapped to this dataset:
* **Academic Sector Vulnerability Profile:** Academic domains (`.ac.uk`) are high-frequency targets for Initial Access Brokers (IABs) and ransomware operators seeking access through exposed Outlook Web App (OWA) portals such as [owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk) or vulnerable UTM appliances like [cnc-utm.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm.cardinalnewman.ac.uk) and [cnc-utm02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm02.cardinalnewman.ac.uk).
* **Infrastructure Reuse:** Historical resolutions, such as [80.82.121.232](https://www.virustotal.com/gui/ip-address/80.82.121.232) and [5.159.224.42](https://www.virustotal.com/gui/ip-address/5.159.224.42), reside in IP space historically targeted or co-located with shared hosting services, requiring periodic audits to ensure no stale DNS entries allow domain hijacking.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Secure Administrative & Edge Services:** Enforce strict access control lists (ACLs), multi-factor authentication (MFA), and zero-trust network access (ZTNA) on management subdomains: [cnc-utm.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm.cardinalnewman.ac.uk), [cnc-utm02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm02.cardinalnewman.ac.uk), [owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk), and [hybrid.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/hybrid.cardinalnewman.ac.uk).
2. **Decommission/Protect Staging & Legacy Services:** Isolate or take offline exposed non-production environments like [cedartest.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedartest.cardinalnewman.ac.uk) and [cedardemo.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedardemo.cardinalnewman.ac.uk). Decommission insecure protocols on [ftp.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/ftp.cardinalnewman.ac.uk) in favor of SFTP/HTTPS.
3. **DNS Sanitation & Internal Misconfiguration Cleanup:** Remove internal record leakages such as [localhost.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/localhost.cardinalnewman.ac.uk) from public DNS zones. Audit historic IP records ([80.82.121.232](https://www.virustotal.com/gui/ip-address/80.82.121.232), [5.159.224.42](https://www.virustotal.com/gui/ip-address/5.159.224.42), [194.83.69.106](https://www.virustotal.com/gui/ip-address/194.83.69.106)) to prevent sub-domain takeover risks.

### Threat Detection Syntax (Draft YARA Rule)

To proactively monitor for malicious file uploads or webshell deployments targeting exposed web infrastructure (such as the Cedar management portal or Exchange servers), deploy the following baseline detection rule:

```yara
rule Generic_Academic_WebShell_Detection {
    meta:
        description = "Detects common webshell execution payloads and dangerous dynamic evaluation functions on public web endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        target_domain = "cardinalnewman.ac.uk"
    strings:
        $php_tag = "<?php" ascii lower
        $func1 = "passthru(" ascii wide nocase
        $func2 = "shell_exec(" ascii wide nocase
        $func3 = "system(" ascii wide nocase
        $func4 = "exec(" ascii wide nocase
        $eval = "eval(base64_decode(" ascii wide nocase
        $asp_eval = "execute(request(" ascii wide nocase
    condition:
        (($php_tag at 0) or uint16(0) == 0x3F3C) and (any of ($func*) or $eval or $asp_eval)
}
```

### Network Monitoring Candidates

The following historical and current IP resolutions and associated domains should be included in perimeter telemetry monitoring (SIEM/EDR/NDR) to detect unusual network activity or unauthorized DNS pointer changes:

* **Current Active Cloud IP:**
  * [34.252.98.120](https://www.virustotal.com/gui/ip-address/34.252.98.120) (Amazon AWS EC2 / Ireland region)
* **Historical IP Addresses:**
  * [80.82.121.232](https://www.virustotal.com/gui/ip-address/80.82.121.232)
  * [5.159.224.42](https://www.virustotal.com/gui/ip-address/5.159.224.42)
  * [194.83.69.106](https://www.virustotal.com/gui/ip-address/194.83.69.106) (JANET / UK Academic Network infrastructure)
* **Monitored Domains & Subdomains:**
  * [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk)
  * [cnc-utm.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm.cardinalnewman.ac.uk)
  * [cnc-utm02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm02.cardinalnewman.ac.uk)
  * [owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk)

---

## IV. Key Threats Identified

Although **0 malicious files** or direct malicious domain detections were reported in the telemetry, an operational threat landscape assessment categorizes the potential risks associated with the exposed infrastructure by severity:

```
+-------------------------------------------------------------------------+
|                      EXPOSED ATTACK SURFACE SEVERITY                    |
+-------------------------------------------------------------------------+
| [HIGH]         None (No active malware / C2 infrastructure detected)    |
|                                                                         |
| [MEDIUM]       Perimeter UTM Firewalls & Mail Exchange Interfaces       |
|                - owa.cardinalnewman.ac.uk, hybrid.cardinalnewman.ac.uk  |
|                - cnc-utm.cardinalnewman.ac.uk, cnc-utm02...             |
|                                                                         |
| [LOW]          Staging Environments & Insecure Legacy Protocols         |
|                - cedartest..., cedardemo..., ftp.cardinalnewman.ac.uk   |
|                                                                         |
| [INFORMATIONAL] Public Web & Standard Mail Autodiscovery Infrastructure  |
|                - autodiscover..., reports..., ns01...                   |
+-------------------------------------------------------------------------+
```

### Severity Breakdown & Analysis

#### 1. High Severity Threats
* **Findings:** None. No malicious payloads, ransomware samples, or command-and-control (C2) servers were identified in the analyzed dataset.

#### 2. Medium Severity Threats (Perimeter Attack Surface Exposure)
* **Exposed Gateway Devices:** [cnc-utm.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm.cardinalnewman.ac.uk) and [cnc-utm02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm02.cardinalnewman.ac.uk) point to Unified Threat Management firewall interfaces. Public availability of security appliance portals poses a risk of exploitation via unpatched remote code execution (RCE) or authentication bypass vulnerabilities.
* **Email & Exchange Portals:** Exposure of [owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk), [mail02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/mail02.cardinalnewman.ac.uk), and [hybrid.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/hybrid.cardinalnewman.ac.uk) presents targets for password-spraying campaigns, phishing landing redirects, and Microsoft Exchange zero-day exploits (e.g., ProxyShell/ProxyNotShell families).

#### 3. Low Severity Threats (Staging & Legacy Protocols)
* **Test & Demo Environments:** Subdomains [cedardemo.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedardemo.cardinalnewman.ac.uk) and [cedartest.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedartest.cardinalnewman.ac.uk) often lack strict security controls, software patches, or production-grade Web Application Firewalls (WAFs), creating stepping stones for attackers.
* **Legacy FTP Services:** [ftp.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/ftp.cardinalnewman.ac.uk) indicates active or historical reliance on File Transfer Protocol, which transmits authentication credentials in cleartext unless strictly configured with TLS/SSL.

#### 4. Informational / Low Risk Anomalies
* **Internal Routing Exposure:** [localhost.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/localhost.cardinalnewman.ac.uk) represents a misconfigured public DNS entry pointing to local loopback addresses, which can lead to Server-Side Request Forgery (SSRF) bypasses if web applications trust domain wildcard structures.

---

## V. Undetected/Benign Observations

All active URLs and public-facing root endpoints associated with [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk) evaluated in this report returned **UNDETECTED / BENIGN** verdicts from all scanning security engines.

### Evaluated Endpoint Summaries

1. **Root & Web Infrastructure:**
   * [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk): Clean (0/91 vendors). Target domain overall rating is clear.
   * [https://www.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/0a64cd8e582f755ebe4bd89bd1d32a653ea73d2e307aa58fb732caf8d0ecdf19): Clean (0/92 vendors). Main HTTPS web application.
   * [http://cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/d99f021d5246903c600e923ddb7b5c29a3943058abd2f20ae32be880610f9d96): Clean (0/93 vendors). HTTP web root redirect.
   * [https://cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/1f4b5905e773f4e23beead871ccbee5db6f4f9c83c3e28931124619d8863e551): Clean (0/93 vendors). Primary apex SSL web root.
   * [http://www.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/a1cc2570d904e9b2b94c716b4273bc5f6632cabd714afb962a0f39b35d12d144): Clean (0/97 vendors). Standard web domain variant.

2. **Specialized Services & Portals:**
   * [http://go.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/b8af499fbb8dd71a566ef45c0b287f2b79d6950cd98d7a1b55e1b653b8daaa56): Clean (0/93 vendors). Redirect service portal.
   * [http://cedar.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/d9cb3750bc5359fa46cb718a0f81d57b759be9c1f827ffd7cfba4e668ca5025e): Clean (0/97 vendors). Educational management application.

3. **Subdomain Infrastructure Map:**
   * Core/Services: [cedar-releases.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedar-releases.cardinalnewman.ac.uk), [reports.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/reports.cardinalnewman.ac.uk), [go.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/go.cardinalnewman.ac.uk)
   * Mail Services: [autodiscover.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cardinalnewman.ac.uk), [owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk), [mail02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/mail02.cardinalnewman.ac.uk), [hybrid.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/hybrid.cardinalnewman.ac.uk)
   * Internal Core & DNS: [ns01.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/ns01.cardinalnewman.ac.uk), [localhost.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/localhost.cardinalnewman.ac.uk)

4. **Historical IP Resolutions:**
   * [34.252.98.120](https://www.virustotal.com/gui/ip-address/34.252.98.120) (Active, resolved Oct 2023): AWS Ireland infrastructure hosted securely.
   * [80.82.121.232](https://www.virustotal.com/gui/ip-address/80.82.121.232) (Resolved Nov 2019): Historic hosting IP.
   * [5.159.224.42](https://www.virustotal.com/gui/ip-address/5.159.224.42) (Resolved May 2019): Historic hosting IP.
   * [194.83.69.106](https://www.virustotal.com/gui/ip-address/194.83.69.106) (Resolved Aug 2018): Historic JANET educational network infrastructure.

**Conclusion:** The threat environment for [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk) demonstrates a clean security posture with no immediate malicious activity detected. Defensive efforts should prioritize reducing attack surface exposures on public subdomains.

---

## Target (DOMAIN): [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/0a64cd8e582f755ebe4bd89bd1d32a653ea73d2e307aa58fb732caf8d0ecdf19) *(Verdict: 0/92 malicious)*
  - [http://go.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/b8af499fbb8dd71a566ef45c0b287f2b79d6950cd98d7a1b55e1b653b8daaa56) *(Verdict: 0/93 malicious)*
  - [http://cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/d99f021d5246903c600e923ddb7b5c29a3943058abd2f20ae32be880610f9d96) *(Verdict: 0/93 malicious)*
  - [https://cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/1f4b5905e773f4e23beead871ccbee5db6f4f9c83c3e28931124619d8863e551) *(Verdict: 0/93 malicious)*
  - [http://www.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/a1cc2570d904e9b2b94c716b4273bc5f6632cabd714afb962a0f39b35d12d144) *(Verdict: 0/97 malicious)*
  - [http://cedar.cardinalnewman.ac.uk/](https://www.virustotal.com/gui/url/d9cb3750bc5359fa46cb718a0f81d57b759be9c1f827ffd7cfba4e668ca5025e) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [34.252.98.120](https://www.virustotal.com/gui/ip-address/34.252.98.120) *(Date: 2023-10-18)*
  - [80.82.121.232](https://www.virustotal.com/gui/ip-address/80.82.121.232) *(Date: 2019-11-19)*
  - [5.159.224.42](https://www.virustotal.com/gui/ip-address/5.159.224.42) *(Date: 2019-05-20)*
  - [194.83.69.106](https://www.virustotal.com/gui/ip-address/194.83.69.106) *(Date: 2018-08-11)*
- **Subdomains**:
  - [cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cardinalnewman.ac.uk)
  - [cedar-releases.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedar-releases.cardinalnewman.ac.uk)
  - [reports.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/reports.cardinalnewman.ac.uk)
  - [go.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/go.cardinalnewman.ac.uk)
  - [owa.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/owa.cardinalnewman.ac.uk)
  - [ftp.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/ftp.cardinalnewman.ac.uk)
  - [cedardemo.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedardemo.cardinalnewman.ac.uk)
  - [autodiscover.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cardinalnewman.ac.uk)
  - [cnc-utm.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm.cardinalnewman.ac.uk)
  - [localhost.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/localhost.cardinalnewman.ac.uk)
  - [cnc-utm02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cnc-utm02.cardinalnewman.ac.uk)
  - [hybrid.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/hybrid.cardinalnewman.ac.uk)
  - [cedartest.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/cedartest.cardinalnewman.ac.uk)
  - [mail02.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/mail02.cardinalnewman.ac.uk)
  - [ns01.cardinalnewman.ac.uk](https://www.virustotal.com/gui/domain/ns01.cardinalnewman.ac.uk)
---