# GTI Analysis Report
Generated on: 2026-07-31 13:18:28


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the infrastructure surrounding the primary educational target domains [maryward.ac.uk](https://www.virustotal.com/gui/domain/maryward.ac.uk) and [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk). Across all 91+ security vendor detection engines within the VirusTotal/GTI database, both target domains present a **0/91 detection count** and maintain an overall verdict of **UNDETECTED** with a severity assessment of **NONE**.

The telemetry indicates that the associated domain network represents a legitimate educational institution (Mary Ward Centre) footprint in the United Kingdom. Infrastructure enumeration reveals standard administrative and operational services, including remote access endpoints, e-learning management systems, autodiscover protocols, and mail exchange hosts. No malicious activity, malware delivery, or command-and-control (C2) operations were identified across any associated URLs, IP resolutions, or subdomains.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current threat telemetry, there is **no evidence** attributing [maryward.ac.uk](https://www.virustotal.com/gui/domain/maryward.ac.uk) or [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk) to any active Advanced Persistent Threat (APT) groups, cybercrime syndicates, or known threat actors. 

### Campaign Analysis
No malicious campaigns (e.g., active phishing, ransomware distribution, or credential harvesting campaigns) were identified targeting or leveraging this infrastructure. However, security posture analysis highlights inherent strategic risks common to academic infrastructure:
* **Attack Surface Exposure**: External endpoints such as [remote.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/remote.marywardcentre.ac.uk) and [autodiscover.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.marywardcentre.ac.uk) represent common initial access vectors for password-spraying or vulnerability exploitation if left unmonitored or unpatched.
* **Email Infrastructure Integrity**: Subdomains such as [mailhost.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/mailhost.marywardcentre.ac.uk) and [mail-host.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/mailhost.marywardcentre.ac.uk) must maintain strict SPF, DKIM, and DMARC enforcement to prevent potential brand impersonation or direct domain spoofing by opportunistic threat actors.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Implement Continuous Perimeter Attack Surface Management (ASM)**:
   * Audit public-facing interfaces, specifically remote access systems hosted at [remote.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/remote.marywardcentre.ac.uk).
   * Enforce Multi-Factor Authentication (MFA) and strict conditional access policies across all public login web interfaces.

2. **DNS & Email Security Configuration**:
   * Verify robust DMARC (`p=reject`), SPF, and DKIM policies for [maryward.ac.uk](https://www.virustotal.com/gui/domain/maryward.ac.uk) and [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk) to mitigate spoofing risks.
   * Monitor name server [ns0.maryward.ac.uk](https://www.virustotal.com/gui/domain/ns0.maryward.ac.uk) for unauthorized zone transfer attempts or anomalous record additions.

3. **URL & Subscription Handler Auditing**:
   * Perform an internal code audit on web handlers such as the ASP.NET endpoint `groupsubscription.ashx` referenced in [http://underlondon@marywardcentre.ac.uk/groupsubscription.ashx?source=EscalatedMessage&action=leave&GuestId=8f1d27ba-1448-49ef-abdc-7181e8a3344b](https://www.virustotal.com/gui/url/307e26a864efe0a3e0da2056baa3e7706b4841e88bd39973dea25b8cc130513a) to ensure parameters cannot be leveraged for Server-Side Request Forgery (SSRF) or open redirection.

### Threat Detection (YARA Rule Syntax)

The following proactive YARA rule is designed to flag potential phishing templates, external documents, or malicious artifacts referencing Mary Ward institutional endpoints or subscription handlers:

```yara
rule ThreatIntel_Monitor_MaryWard_Infrastructure {
    meta:
        description = "Detects references to Mary Ward Centre infrastructure and sensitive application handlers"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain1 = "maryward.ac.uk" ascii wide nocase
        $domain2 = "marywardcentre.ac.uk" ascii wide nocase
        $sub_remote = "remote.marywardcentre.ac.uk" ascii wide nocase
        $handler = "groupsubscription.ashx" ascii wide nocase
    condition:
        any of ($domain1, $domain2) and ($sub_remote or $handler)
}
```

### Network Blocklist Candidates

> **Note**: Current intelligence indicates all associated IPs and domains are **benign/legitimate**. They should **not** be globally blocked unless an organization is enforcing explicit geo-blocking or strict perimeter boundary filtering. They are categorized here for logging and monitoring purposes.

* **IP Resolutions to Monitor**:
  * [85.92.72.45](https://www.virustotal.com/gui/ip-address/85.92.72.45) (Legitimate host IP as of 2023-08-03)
  * [212.219.142.90](https://www.virustotal.com/gui/ip-address/212.219.142.90) (Historical host IP as of 2019-09-18)
* **Domains for SIEM Monitoring**:
  * [maryward.ac.uk](https://www.virustotal.com/gui/domain/maryward.ac.uk)
  * [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk)

---

## IV. Key Threats Identified

Malicious payloads and infrastructure are categorized below based on technical risk assessment:

### 1. Critical Severity Threat Objects
* *None identified in analyzed telemetry dataset.*

### 2. High Severity Threat Objects
* *None identified in analyzed telemetry dataset.*

### 3. Medium Severity Threat Objects
* *None identified in analyzed telemetry dataset.*

### 4. Low / Informational Exposure Indicators
* **Exposed Administrative & Access Endpoints**:
  * [remote.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/remote.marywardcentre.ac.uk): Represents a remote portal endpoint. If unpatched or unauthenticated, it presents an informational exposure risk.
  * [autodiscover.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.marywardcentre.ac.uk): Discloses Exchange autodiscover configuration; standard operational service with minimal risk under correct configurations.

---

## V. Undetected / Benign Observations

All analyzed URLs, domains, subdomains, and IP addresses present standard benign characteristics with 0 vendor detections across security platforms.

### Primary Institutional Domains
* [maryward.ac.uk](https://www.virustotal.com/gui/domain/maryward.ac.uk): Clean domain (0/91 vendors). Associated DNS infrastructure: [ns0.maryward.ac.uk](https://www.virustotal.com/gui/domain/ns0.maryward.ac.uk).
* [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk): Primary domain (0/91 vendors). Resolves historically to [85.92.72.45](https://www.virustotal.com/gui/ip-address/85.92.72.45) and [212.219.142.90](https://www.virustotal.com/gui/ip-address/212.219.142.90).

### Evaluated Web Infrastructure & Contacted URLs
All evaluated HTTP/HTTPS resources returned **0 malicious detections**:
* [http://www.marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/ee7f6168a038a1617aee4cd8df25d17099bafc646a10d75d2667e346b0f75e5c) (0/92 vendors)
* [http://marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/30ab99126054adf068207c7d61cceaaf1ea441fb24a55e735da8d74d179de94c) (0/92 vendors)
* [https://marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/c2ee88488836bfd80dd862d2a700b2496492881e1446651369383115ffdbb1b4) (0/92 vendors)
* [https://www.marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/021bcaa926fe3b26f26720b427ddf8f1dcc77482fd2dcf0b1862563784de1e1e) (0/91 vendors)
* [https://learn.marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/56cce092411929ad02ec220536b47fc9c0eac8d2e809c76a2fba0db045edec82) (0/98 vendors) - Academic Learning Management System portal.
* [http://underlondon@marywardcentre.ac.uk/groupsubscription.ashx?source=EscalatedMessage&action=leave&GuestId=8f1d27ba-1448-49ef-abdc-7181e8a3344b](https://www.virustotal.com/gui/url/307e26a864efe0a3e0da2056baa3e7706b4841e88bd39973dea25b8cc130513a) (0/96 vendors) - Standard automated mailing list unsubscription handler.

### Subdomain Network Mapping
The subdomains mapped under [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk) represent expected organizational infrastructure services:
* **Web Services**: [www.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/www.marywardcentre.ac.uk), [computing.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/computing.marywardcentre.ac.uk)
* **Mail & Messaging Infrastructure**: [mail-host.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/mail-host.marywardcentre.ac.uk), [mailhost.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/mailhost.marywardcentre.ac.uk), [autodiscover.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.marywardcentre.ac.uk)
* **E-Learning & Internal Systems**: [learn.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/learn.marywardcentre.ac.uk), [orps1.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/orps1.marywardcentre.ac.uk)
* **Remote Gateway**: [remote.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/remote.marywardcentre.ac.uk)

---

## Target (DOMAIN): [maryward.ac.uk](https://www.virustotal.com/gui/domain/maryward.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [ns0.maryward.ac.uk](https://www.virustotal.com/gui/domain/ns0.maryward.ac.uk)
---
## Target (DOMAIN): [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/ee7f6168a038a1617aee4cd8df25d17099bafc646a10d75d2667e346b0f75e5c) *(Verdict: 0/92 malicious)*
  - [http://marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/30ab99126054adf068207c7d61cceaaf1ea441fb24a55e735da8d74d179de94c) *(Verdict: 0/92 malicious)*
  - [https://marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/c2ee88488836bfd80dd862d2a700b2496492881e1446651369383115ffdbb1b4) *(Verdict: 0/92 malicious)*
  - [https://www.marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/021bcaa926fe3b26f26720b427ddf8f1dcc77482fd2dcf0b1862563784de1e1e) *(Verdict: 0/91 malicious)*
  - [https://learn.marywardcentre.ac.uk/](https://www.virustotal.com/gui/url/56cce092411929ad02ec220536b47fc9c0eac8d2e809c76a2fba0db045edec82) *(Verdict: 0/98 malicious)*
  - [http://underlondon@marywardcentre.ac.uk/groupsubscription.ashx?source=EscalatedMessage&action=leave&GuestId=8f1d27ba-1448-49ef-abdc-7181e8a3344b](https://www.virustotal.com/gui/url/307e26a864efe0a3e0da2056baa3e7706b4841e88bd39973dea25b8cc130513a) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.72.45](https://www.virustotal.com/gui/ip-address/85.92.72.45) *(Date: 2023-08-03)*
  - [212.219.142.90](https://www.virustotal.com/gui/ip-address/212.219.142.90) *(Date: 2019-09-18)*
- **Subdomains**:
  - [marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/marywardcentre.ac.uk)
  - [computing.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/computing.marywardcentre.ac.uk)
  - [autodiscover.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.marywardcentre.ac.uk)
  - [mail-host.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/mail-host.marywardcentre.ac.uk)
  - [mailhost.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/mailhost.marywardcentre.ac.uk)
  - [orps1.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/orps1.marywardcentre.ac.uk)
  - [learn.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/learn.marywardcentre.ac.uk)
  - [remote.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/remote.marywardcentre.ac.uk)
  - [www.marywardcentre.ac.uk](https://www.virustotal.com/gui/domain/www.marywardcentre.ac.uk)
---