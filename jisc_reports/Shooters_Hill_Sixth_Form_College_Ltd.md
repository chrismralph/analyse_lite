# GTI Analysis Report
Generated on: 2026-07-31 13:33:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Attack Surface Analysis for `shc.ac.uk`

---

## I. Executive Summary

This Executive Risk Report provides a Cyber Threat Intelligence (CTI) evaluation of the target domain [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk), an educational domain operating within the UK academic ecosystem (`.ac.uk`). Based on multi-engine telemetry collected on July 31, 2026, the primary target domain holds an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE** (0 out of 91 security vendor detections).

An analysis of the target's broader operational footprint reveals an active web and remote administrative infrastructure hosted on Amazon Web Services (AWS) infrastructure, with historical IP resolutions including [34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29) and [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28). Associated URLs—such as [https://www.shc.ac.uk/](https://www.virustotal.com/gui/url/1f3f0c7a50c128af3be83aeacd034c9871225df0c930ba5a58b9bc8c6cce7db8), [http://www.shc.ac.uk/](https://www.virustotal.com/gui/url/f59917accc8e28582b8ff875125ab4e45ad0a0b6fb8490a7ef339583ed85d40c), [https://apply.shc.ac.uk/](https://www.virustotal.com/gui/url/756a3791739d4ac3a11fa0c81db3c9fb6ec769d2be5fa0688a1c4d9ea9aa7f87), and [http://shc.ac.uk/](https://www.virustotal.com/gui/url/59d92fb46360e7f754ee69667457f7d61364e58d603666e42d1f075003bdaaa9)—all reflect clean security reputations (0 vendor flags across 92 to 97 security engines).

While no direct active malware infections, command-and-control (C2) servers, or malicious file payloads were detected, the public attack surface mapping identified 15 active subdomains. These subdomains host sensitive perimeter assets including remote access portals, student/parent portals, exam processing systems, firewall entry points, and VoIP/mail endpoints. Educational institutions remain high-value targets for ransomware affiliates and credential brokers; therefore, strict attack surface management and perimeter monitoring are recommended despite the clean overall verdict.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, there are no specific Threat Actors explicitly linked to [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk) or its resolved sub-infrastructure within the evaluated telemetry. No active advanced persistent threat (APT) activity or specialized threat groups have been attributed to the underlying IP range [34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29) or host infrastructure.

### Campaign Context & Threat Landscape
Although no active malicious campaigns directly target this domain in the provided dataset, academic organizations regularly face opportunistic campaigns:
* **Credential Harvesting Campaigns**: Subdomains such as [parentportal.shc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.shc.ac.uk), [proportal.shc.ac.uk](https://www.virustotal.com/gui/domain/proportal.shc.ac.uk), and [apply.shc.ac.uk](https://www.virustotal.com/gui/domain/apply.shc.ac.uk) represent high-visibility targets for adversary-in-the-middle (AiTM) phishing kits.
* **Initial Access Operations**: Remote endpoints like [rd.shc.ac.uk](https://www.virustotal.com/gui/domain/rd.shc.ac.uk) (Remote Desktop Gateway), [remote.shc.ac.uk](https://www.virustotal.com/gui/domain/remote.shc.ac.uk), and [wg.shc.ac.uk](https://www.virustotal.com/gui/domain/wg.shc.ac.uk) (WatchGuard perimeter edge) are common initial access vectors targeted via automated brute-forcing or zero-day exploitation by ransomware initial access brokers (IABs).

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Enforce Multi-Factor Authentication (MFA)**: Mandate phishing-resistant MFA (FIDO2/WebAuthn) across all externally exposed authentication gateways, specifically [rd.shc.ac.uk](https://www.virustotal.com/gui/domain/rd.shc.ac.uk), [remote.shc.ac.uk](https://www.virustotal.com/gui/domain/remote.shc.ac.uk), and administrative portals ([mis.shc.ac.uk](https://www.virustotal.com/gui/domain/mis.shc.ac.uk), [mis-examdesk.shc.ac.uk](https://www.virustotal.com/gui/domain/mis-examdesk.shc.ac.uk)).
2. **Perimeter Appliance Patching & Hardening**: Audit security update schedules for perimeter security equipment reachable via [wg.shc.ac.uk](https://www.virustotal.com/gui/domain/wg.shc.ac.uk) and telephony endpoints on [sip.shc.ac.uk](https://www.virustotal.com/gui/domain/sip.shc.ac.uk).
3. **Restrict Access to Internal Systems**: Implement IP whitelisting or Zero Trust Network Access (ZTNA) solutions for backend management subdomains like [promonitor.shc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.shc.ac.uk), [digidesk.shc.ac.uk](https://www.virustotal.com/gui/domain/digidesk.shc.ac.uk), and [mis.shc.ac.uk](https://www.virustotal.com/gui/domain/mis.shc.ac.uk) to prevent public internet discovery and brute-force attempts.
4. **Email Security Posture**: Ensure robust DMARC (`p=reject`), DKIM, and SPF configurations are enforced across [mail.shc.ac.uk](https://www.virustotal.com/gui/domain/mail.shc.ac.uk) and [autodiscover.shc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.shc.ac.uk) to prevent domain spoofing.

### YARA Rule for Endpoint & Server Monitoring
Because no malicious file binaries were associated with [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk) in this dataset, the following proactive YARA rule is provided to detect webshells or backdoor scripts commonly dropped onto compromised IIS/ASP.NET web applications running educational software suites (e.g., ProPortal, ProMonitor, or MIS gateways):

```yara
rule WebShell_Generic_ASPX_AcademicPortal {
    meta:
        description = "Detects generic ASPX webshells targeting educational web administrative portals"
        author = "CTI Analyst"
        date = "2026-07-31"
        severity = "High"
        reference = "Proactive Threat Hunting - Target: shc.ac.uk subdomains"
    strings:
        $aspx_header = "<%@ Page Language=" ascii wide nocase
        $cmd1 = "System.Diagnostics.Process" ascii wide
        $cmd2 = "cmd.exe" ascii wide
        $cmd3 = "powershell.exe" ascii wide
        $eval1 = "eval(" ascii wide
        $enc1 = "Convert.FromBase64String" ascii wide
    condition:
        $aspx_header and (2 of ($cmd*) or ($eval1 and $enc1))
}
```

### Network Monitoring & Watchlist Candidates
The following network infrastructure components from the telemetry dataset should be logged and monitored within SOC/SIEM platforms for unauthorized activity, rather than immediately blocked:

* **Domain Monitoring**:
  * [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk)
* **High-Risk External Perimeter Subdomains**:
  * [rd.shc.ac.uk](https://www.virustotal.com/gui/domain/rd.shc.ac.uk) (Remote Desktop Entry)
  * [remote.shc.ac.uk](https://www.virustotal.com/gui/domain/remote.shc.ac.uk) (Remote Access)
  * [wg.shc.ac.uk](https://www.virustotal.com/gui/domain/wg.shc.ac.uk) (Perimeter Edge / Firewall)
  * [mis.shc.ac.uk](https://www.virustotal.com/gui/domain/mis.shc.ac.uk) (Management Information System)
  * [sip.shc.ac.uk](https://www.virustotal.com/gui/domain/sip.shc.ac.uk) (VoIP Infrastructure)
* **Associated IP Infrastructure**:
  * [34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29) (AWS Cloud Hosting)
  * [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) (AWS Cloud Hosting)

---

## IV. Key Threats Identified

No critical or high-severity malicious file threats were identified in this telemetry assessment. However, attack surface mapping of [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk) highlights potential operational risk areas organized by severity classification below.

```
+-----------------------------------------------------------------------+
|                       ATTACK SURFACE SEVERITY MAP                     |
+-----------------------------------------------------------------------+
| [CRITICAL / HIGH]  None Identified (0 Malicious Detections)          |
+-----------------------------------------------------------------------+
| [MEDIUM RISK]      Remote Access & Perimeter Infrastructure          |
|                    - rd.shc.ac.uk, remote.shc.ac.uk, wg.shc.ac.uk     |
+-----------------------------------------------------------------------+
| [LOW RISK]         Administrative & Academic Portals                  |
|                    - mis.shc.ac.uk, mis-examdesk.shc.ac.uk            |
|                    - promonitor.shc.ac.uk, proportal.shc.ac.uk        |
|                    - parentportal.shc.ac.uk, parentzone.shc.ac.uk     |
+-----------------------------------------------------------------------+
| [INFORMATIONAL]    Core Domains, URLs & Infrastructure                |
|                    - shc.ac.uk, apply.shc.ac.uk, mail.shc.ac.uk      |
|                    - IPs: 34.248.224.29, 54.194.24.28                 |
+-----------------------------------------------------------------------+
```

### Detailed Breakdown

#### 1. Critical & High Severity Threats
* **Status**: None. No malicious files, C2 callbacks, or flagged URLs were identified across any vendor engine.

#### 2. Medium Risk: Exposed Remote Access Gateways
* **Target Services**:
  * [rd.shc.ac.uk](https://www.virustotal.com/gui/domain/rd.shc.ac.uk) (Remote Desktop Web/Gateway)
  * [remote.shc.ac.uk](https://www.virustotal.com/gui/domain/remote.shc.ac.uk) (Remote Work Portal)
  * [wg.shc.ac.uk](https://www.virustotal.com/gui/domain/wg.shc.ac.uk) (WatchGuard Security Gateway)
* **Risk Assessment**: External remote desktop and edge firewall management interfaces are primary targets for credential stuffing, password spraying, and unauthenticated remote code execution (RCE) vulnerabilities.

#### 3. Low Risk: Academic Management Portals & Services
* **Target Services**:
  * [mis.shc.ac.uk](https://www.virustotal.com/gui/domain/mis.shc.ac.uk)
  * [mis-examdesk.shc.ac.uk](https://www.virustotal.com/gui/domain/mis-examdesk.shc.ac.uk)
  * [promonitor.shc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.shc.ac.uk)
  * [proportal.shc.ac.uk](https://www.virustotal.com/gui/domain/proportal.shc.ac.uk)
  * [digidesk.shc.ac.uk](https://www.virustotal.com/gui/domain/digidesk.shc.ac.uk)
  * [forms.shc.ac.uk](https://www.virustotal.com/gui/domain/forms.shc.ac.uk)
  * [parentportal.shc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.shc.ac.uk)
  * [parentzone.shc.ac.uk](https://www.virustotal.com/gui/domain/parentzone.shc.ac.uk)
* **Risk Assessment**: Systems handling student management, grading, examination processing, and personal data (PII) store sensitive information. Improperly secured web forms or unpatched administrative portals could lead to SQL injection (SQLi) or cross-site scripting (XSS) risks.

#### 4. Informational Risk: Messaging & Telephony Services
* **Target Services**:
  * [mail.shc.ac.uk](https://www.virustotal.com/gui/domain/mail.shc.ac.uk)
  * [autodiscover.shc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.shc.ac.uk)
  * [sip.shc.ac.uk](https://www.virustotal.com/gui/domain/sip.shc.ac.uk)
* **Risk Assessment**: Standard infrastructure required for institutional email delivery and Session Initiation Protocol (SIP) telephony. Requires routine patch management to avoid SIP toll-fraud or Exchange/mail gateway exploits.

---

## V. Undetected/Benign Observations

### Domain Security Vendor Analysis
The primary domain [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk) underwent comprehensive scan verification across **91 security vendors** on VirusTotal/GTI, receiving a **0/91 malicious score**. This indicates that security vendors, web-reputation platforms, and DNS threat feeds maintain no record of malicious activity originating from or hosted on this domain.

### Contacted & Associated URLs Evaluation
All primary web endpoints routed through [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk) demonstrate benign characteristics:
* [https://www.shc.ac.uk/](https://www.virustotal.com/gui/url/1f3f0c7a50c128af3be83aeacd034c9871225df0c930ba5a58b9bc8c6cce7db8) — Flagged 0/92 malicious.
* [http://www.shc.ac.uk/](https://www.virustotal.com/gui/url/f59917accc8e28582b8ff875125ab4e45ad0a0b6fb8490a7ef339583ed85d40c) — Flagged 0/92 malicious.
* [https://apply.shc.ac.uk/](https://www.virustotal.com/gui/url/756a3791739d4ac3a11fa0c81db3c9fb6ec769d2be5fa0688a1c4d9ea9aa7f87) — Flagged 0/97 malicious.
* [http://shc.ac.uk/](https://www.virustotal.com/gui/url/59d92fb46360e7f754ee69667457f7d61364e58d603666e42d1f075003bdaaa9) — Flagged 0/92 malicious.

### Host Infrastructure & Network Mapping
The domain's DNS resolution history links to legitimate cloud hosting space on Amazon Web Services (AWS EU-West-1 region):
* [34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29) (Resolution recorded 2025-12-11)
* [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) (Resolution recorded 2019-10-27)

Neither IP address shows active involvement in malicious distribution networks.

### Subdomain Structural Intent
The identified subdomains align with normal operational requirements for a UK higher education / sixth-form college context:
* **Student Applications & Portals**: [apply.shc.ac.uk](https://www.virustotal.com/gui/domain/apply.shc.ac.uk), [forms.shc.ac.uk](https://www.virustotal.com/gui/domain/forms.shc.ac.uk), [parentportal.shc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.shc.ac.uk), [parentzone.shc.ac.uk](https://www.virustotal.com/gui/domain/parentzone.shc.ac.uk).
* **Academic Software Suites**: [promonitor.shc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.shc.ac.uk) and [proportal.shc.ac.uk](https://www.virustotal.com/gui/domain/proportal.shc.ac.uk) (Standard Advanced Learning Systems / Education Software tools).
* **Internal Administration**: [mis.shc.ac.uk](https://www.virustotal.com/gui/domain/mis.shc.ac.uk), [mis-examdesk.shc.ac.uk](https://www.virustotal.com/gui/domain/mis-examdesk.shc.ac.uk), and [digidesk.shc.ac.uk](https://www.virustotal.com/gui/domain/digidesk.shc.ac.uk).

**Conclusion**: The domain [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk) is currently clean and benign. Maintenance should focus on routine vulnerability management, access controls, and attack surface reduction.

---

## Target (DOMAIN): [shc.ac.uk](https://www.virustotal.com/gui/domain/shc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.shc.ac.uk/](https://www.virustotal.com/gui/url/1f3f0c7a50c128af3be83aeacd034c9871225df0c930ba5a58b9bc8c6cce7db8) *(Verdict: 0/92 malicious)*
  - [http://www.shc.ac.uk/](https://www.virustotal.com/gui/url/f59917accc8e28582b8ff875125ab4e45ad0a0b6fb8490a7ef339583ed85d40c) *(Verdict: 0/92 malicious)*
  - [https://apply.shc.ac.uk/](https://www.virustotal.com/gui/url/756a3791739d4ac3a11fa0c81db3c9fb6ec769d2be5fa0688a1c4d9ea9aa7f87) *(Verdict: 0/97 malicious)*
  - [http://shc.ac.uk/](https://www.virustotal.com/gui/url/59d92fb46360e7f754ee69667457f7d61364e58d603666e42d1f075003bdaaa9) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [34.248.224.29](https://www.virustotal.com/gui/ip-address/34.248.224.29) *(Date: 2025-12-11)*
  - [54.194.24.28](https://www.virustotal.com/gui/ip-address/54.194.24.28) *(Date: 2019-10-27)*
- **Subdomains**:
  - [mis-examdesk.shc.ac.uk](https://www.virustotal.com/gui/domain/mis-examdesk.shc.ac.uk)
  - [apply.shc.ac.uk](https://www.virustotal.com/gui/domain/apply.shc.ac.uk)
  - [forms.shc.ac.uk](https://www.virustotal.com/gui/domain/forms.shc.ac.uk)
  - [promonitor.shc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.shc.ac.uk)
  - [parentportal.shc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.shc.ac.uk)
  - [proportal.shc.ac.uk](https://www.virustotal.com/gui/domain/proportal.shc.ac.uk)
  - [digidesk.shc.ac.uk](https://www.virustotal.com/gui/domain/digidesk.shc.ac.uk)
  - [remote.shc.ac.uk](https://www.virustotal.com/gui/domain/remote.shc.ac.uk)
  - [sip.shc.ac.uk](https://www.virustotal.com/gui/domain/sip.shc.ac.uk)
  - [wg.shc.ac.uk](https://www.virustotal.com/gui/domain/wg.shc.ac.uk)
  - [autodiscover.shc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.shc.ac.uk)
  - [mail.shc.ac.uk](https://www.virustotal.com/gui/domain/mail.shc.ac.uk)
  - [mis.shc.ac.uk](https://www.virustotal.com/gui/domain/mis.shc.ac.uk)
  - [parentzone.shc.ac.uk](https://www.virustotal.com/gui/domain/parentzone.shc.ac.uk)
  - [rd.shc.ac.uk](https://www.virustotal.com/gui/domain/rd.shc.ac.uk)
---