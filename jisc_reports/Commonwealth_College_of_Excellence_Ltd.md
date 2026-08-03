# GTI Analysis Report
Generated on: 2026-07-31 13:00:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `cce.ac.uk`

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Domain**: [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational institution domain [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk) and its associated digital infrastructure using VirusTotal/GTI global threat telemetry. 

The security consensus across **91 security vendors** yields a **Verdict of 0/91 (UNDETECTED)**, resulting in an overall risk assessment score of **NONE**. All evaluated sub-resource URLs, including administrative endpoints, policy documentation, and course resources, show zero vendor detections (0/94 to 0/97 across security engines).

Historical IP resolution tracking indicates active infrastructure migration over a three-year period:
* **May 2023**: Resolved to [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) (Vultr ASN)
* **September 2024**: Resolved to [92.204.212.226](https://www.virustotal.com/gui/ip-address/92.204.212.226) (Hostinger ASN)
* **February 2026**: Resolved to [72.61.205.60](https://www.virustotal.com/gui/ip-address/72.61.205.60) (Hostinger ASN)

At this juncture, the infrastructure appears benign, representing legitimate academic web services, course delivery materials, and student portal infrastructure. However, standard defense-in-depth measures and proactive web application monitoring are recommended due to the use of public Content Management Systems (WordPress) and legacy unencrypted HTTP endpoints.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on current telemetry, **no active Threat Actors** (APTs or Crimeware entities) have been observed leveraging, compromise-targeting, or spoofing [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk) or its subdomains.

### Campaign Analysis
There are **no ongoing malicious campaigns** tied to the evaluated domain, subdomains ([portal.cce.ac.uk](https://www.virustotal.com/gui/domain/portal.cce.ac.uk), [www.cce.ac.uk](https://www.virustotal.com/gui/domain/www.cce.ac.uk)), or historical hosting IPs ([72.61.205.60](https://www.virustotal.com/gui/ip-address/72.61.205.60), [92.204.212.226](https://www.virustotal.com/gui/ip-address/92.204.212.226), [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63)).

### Threat Context & Attack Vector Vulnerabilities
While no threat campaigns are active, educational domain structures (`.ac.uk`) operating WordPress frameworks (e.g., `/wp-content/uploads/`) present attractive opportunistic targets for threat actors seeking:
1. **Search Engine Optimization (SEO) Poisoning**: Injecting spam pages or redirect payloads into `/wp-content/uploads/` directories.
2. **Credential Harvesting**: Spoofing student login portals such as [http://portal.cce.ac.uk/](https://www.virustotal.com/gui/url/579598c1e57139d7c2a1c80342ec274cff20970fedf0d29a107ff388c0c3f324).
3. **Malicious Document Hosting**: Staging weaponized PDF files inside legitimate document structures.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Enforce HTTPS Redirection**: Enforce Strict Transport Security (HSTS) and upgrade insecure HTTP links such as [http://cce.ac.uk/](https://www.virustotal.com/gui/url/13680a8d01206f9c526db2403775174259675c0e03d4742fd4da4ecca59b704b) and [http://portal.cce.ac.uk/](https://www.virustotal.com/gui/url/579598c1e57139d7c2a1c80342ec274cff20970fedf0d29a107ff388c0c3f324) to forced HTTPS connections to protect authentication tokens.
2. **Secure WordPress Media Directories**: Implement server-level execution restrictions (e.g., disabling PHP execution in `/wp-content/uploads/`) where documents like [https://cce.ac.uk/wp-content/uploads/2025/08/CCE_Complaint-Policy_v3.1.pdf](https://www.virustotal.com/gui/url/45e47520cfdc50a425fd7f7962601d4d1a7ac12f7b8c20a0366594eccb485b17) are hosted.
3. **Infrastructure Monitoring**: Monitor traffic originating from current and historical host IPs ([72.61.205.60](https://www.virustotal.com/gui/ip-address/72.61.205.60), [92.204.212.226](https://www.virustotal.com/gui/ip-address/92.204.212.226), [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63)) to ensure no orphan DNS records expose the domain to subdomain takeover.

### Threat Hunting Rule (YARA)
To proactively detect potential weaponized PDF documents uploaded to educational CMS assets:

```yara
rule ThreatHunt_Suspicious_PDF_Embedded_Actions {
    meta:
        description = "Detects PDF documents containing auto-executing scripts or suspicious launch commands in CMS uploads"
        author = "Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = "%PDF-"
        $openaction = "/OpenAction"
        $js_action  = "/JavaScript"
        $js_code    = "/JS"
        $launch     = "/Launch"
    condition:
        $pdf_header at 0 and ($openaction or $launch) and ($js_action or $js_code)
}
```

### Network Monitoring & Contextual Indicators

#### Confirmed Malicious Indicators
* *None identified in current telemetry.*

#### Contextual Network Logging Candidates (Allowlist / Monitoring)
The following infrastructure assets should be monitored for unexpected configuration changes or protocol downgrades:

* **Domains**:
  * [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk)
  * [portal.cce.ac.uk](https://www.virustotal.com/gui/domain/portal.cce.ac.uk)
  * [www.cce.ac.uk](https://www.virustotal.com/gui/domain/www.cce.ac.uk)
* **IP Addresses (Current and Historical)**:
  * [72.61.205.60](https://www.virustotal.com/gui/ip-address/72.61.205.60) (Active as of 2026-02-15)
  * [92.204.212.226](https://www.virustotal.com/gui/ip-address/92.204.212.226) (Historical - 2024-09-24)
  * [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) (Historical - 2023-05-01)

---

## IV. Key Threats Identified

Threat analysis categorizes findings across a four-tier severity model (Critical, High, Medium, Low/Informational).

### 1. Critical Severity Threats
* **None Identified**: No active exploits, malware payloads, command-and-control (C2) nodes, or ransomware assets were discovered.

### 2. High Severity Threats
* **None Identified**: No targeted phishing campaigns or malicious hosting activities were detected.

### 3. Medium Severity Threats
* **None Identified**: No suspicious executable binaries or active vulnerability exploits were associated with this domain.

### 4. Low / Informational Risk Findings
* **Unencrypted Web Endpoints**:
  * Endpoints [http://cce.ac.uk/](https://www.virustotal.com/gui/url/13680a8d01206f9c526db2403775174259675c0e03d4742fd4da4ecca59b704b) and [http://portal.cce.ac.uk/](https://www.virustotal.com/gui/url/579598c1e57139d7c2a1c80342ec274cff20970fedf0d29a107ff388c0c3f324) accept standard HTTP connections. This presents a low-tier risk of adversary-in-the-middle (AiTM) sniffing or session interception if SSL/TLS is not enforced server-side.
* **Exposed WordPress Upload Path**:
  * Publicly accessible directories `/wp-content/uploads/` hosting files like [https://cce.ac.uk/wp-content/uploads/2025/08/CCE_Complaint-Policy_v3.1.pdf](https://www.virustotal.com/gui/url/45e47520cfdc50a425fd7f7962601d4d1a7ac12f7b8c20a0366594eccb485b17) indicate standard WordPress directory structures. While non-malicious, unmonitored upload directories are frequently targeted for unauthorized web shell uploads.

---

## V. Undetected / Benign Observations

A review of the communicated infrastructure confirms benign academic operational activity across all analyzed entities:

1. **Academic File Assets**:
   * [https://cce.ac.uk/wp-content/uploads/2025/08/CCE_Complaint-Policy_v3.1.pdf](https://www.virustotal.com/gui/url/45e47520cfdc50a425fd7f7962601d4d1a7ac12f7b8c20a0366594eccb485b17): Legitimate institutional policy document (**Verdict: 0/94 malicious**).
   * [https://cce.ac.uk/wp-content/uploads/2024/07/HNC-HND-Computing-Course-modules-1.pdf](https://www.virustotal.com/gui/url/8c4744a5c2dd84d0541c6afe1caa30f19a36b4cd7de7b4f078afb8248f061cd6): Legitimate higher education module specification document (**Verdict: 0/96 malicious**).

2. **Web Portals and Domain Infrastructure**:
   * Domain root [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk) and subdomains ([portal.cce.ac.uk](https://www.virustotal.com/gui/domain/portal.cce.ac.uk) and [www.cce.ac.uk](https://www.virustotal.com/gui/domain/www.cce.ac.uk)) demonstrate clean vendor evaluation records across all 91 AV engines.

3. **Hosting Infrastructure Trajectory**:
   * The domain's transition from [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) to [92.204.212.226](https://www.virustotal.com/gui/ip-address/92.204.212.226) and subsequently to [72.61.205.60](https://www.virustotal.com/gui/ip-address/72.61.205.60) aligns with standard cloud web-hosting migrations. None of these IP endpoints exhibit active threat reputation flags in connection with this target.

---

## Target (DOMAIN): [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://cce.ac.uk/wp-content/uploads/2025/08/CCE_Complaint-Policy_v3.1.pdf](https://www.virustotal.com/gui/url/45e47520cfdc50a425fd7f7962601d4d1a7ac12f7b8c20a0366594eccb485b17) *(Verdict: 0/94 malicious)*
  - [http://portal.cce.ac.uk/](https://www.virustotal.com/gui/url/579598c1e57139d7c2a1c80342ec274cff20970fedf0d29a107ff388c0c3f324) *(Verdict: 0/97 malicious)*
  - [http://cce.ac.uk/](https://www.virustotal.com/gui/url/13680a8d01206f9c526db2403775174259675c0e03d4742fd4da4ecca59b704b) *(Verdict: 0/97 malicious)*
  - [https://cce.ac.uk/wp-content/uploads/2024/07/HNC-HND-Computing-Course-modules-1.pdf](https://www.virustotal.com/gui/url/8c4744a5c2dd84d0541c6afe1caa30f19a36b4cd7de7b4f078afb8248f061cd6) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [72.61.205.60](https://www.virustotal.com/gui/ip-address/72.61.205.60) *(Date: 2026-02-15)*
  - [92.204.212.226](https://www.virustotal.com/gui/ip-address/92.204.212.226) *(Date: 2024-09-24)*
  - [45.77.56.63](https://www.virustotal.com/gui/ip-address/45.77.56.63) *(Date: 2023-05-01)*
- **Subdomains**:
  - [cce.ac.uk](https://www.virustotal.com/gui/domain/cce.ac.uk)
  - [portal.cce.ac.uk](https://www.virustotal.com/gui/domain/portal.cce.ac.uk)
  - [www.cce.ac.uk](https://www.virustotal.com/gui/domain/www.cce.ac.uk)
---