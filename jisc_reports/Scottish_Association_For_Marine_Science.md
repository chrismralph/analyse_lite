# GTI Analysis Report
Generated on: 2026-07-31 13:32:53


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Digital Attack Surface Analysis

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Infrastructure:** Scottish Association for Marine Science (SAMS) & Scottish Marine Institute Domain Assets  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the digital infrastructure belonging to the Scottish Association for Marine Science (SAMS) and the Scottish Marine Institute. The evaluation analyzed primary apex domains including [sams.ac.uk](https://www.virustotal.com/gui/domain/sams.ac.uk), [scottishmarineinstitute.ac.uk](https://www.virustotal.com/gui/domain/scottishmarineinstitute.ac.uk), and [smi.ac.uk](https://www.virustotal.com/gui/domain/smi.ac.uk), alongside associated routing infrastructure, IP resolutions, and public-facing subdomains.

The analysis evaluated security engine telemetry across 90+ threat detection vendors per domain. **Zero security vendors currently flag any analyzed target domain or associated URL as malicious** (0/91 to 0/98 vendor detections across all target assets). Consequently, the overall assessed security severity level is **NONE** / **UNDETECTED**. 

The targeted infrastructure primarily reflects legitimate academic and marine research operations, supporting IoT data streaming (e.g., oceanographic sensors, Imaging FlowCytobot data feeds), enterprise user authentication, and web communications. While no active cyber threats or compromises were detected in the telemetry, the exposed service telemetry highlights critical network entry points—such as remote VPN concentrators, IoT message brokers (MQTT), and enterprise device management endpoints—that require ongoing hardening to prevent threat actor convergence.

---

## II. Threat Actors and Campaigns

Based on the aggregated Google Threat Intelligence (GTI) dataset, **no specific Advanced Persistent Threat (APT) groups, financial threat actors, or active malicious campaigns** have been observed targeting or utilizing these infrastructure assets. 

### Analytical Context & Attack Surface Risk Assessment
Although no malicious campaigns were identified, academic research institutions—particularly those specializing in oceanographic, environmental, and maritime technology—remain attractive targets for foreign intelligence services and cybercriminal entities due to:
1. **Intellectual Property & Proprietary Research Data:** Advanced marine technology, sensor research, and climate modeling datasets hosted on platforms such as [https://thredds.sams.ac.uk/](https://www.virustotal.com/gui/url/3d556f1133a7958c6b9a53c33ee7cf24cbf9e24cf9630fc7675999cf3b516827) and [https://ifcb-portal.sams.ac.uk/](https://www.virustotal.com/gui/url/b4c475975ce4750a1a30e4a6b4e589c2e11e4c7541142e083c301a3812a31e26).
2. **Infrastructure Exploitation for Proxy Chains:** Academic networks often possess high bandwidth and broad IP reputation, making unsecured subdomains prime targets for adversary abuse, command-and-control (C2) hosting, or proxy infrastructure.
3. **Exposed Operational Protocols:** The presence of subdomains like [mqtt.sams.ac.uk](https://www.virustotal.com/gui/domain/mqtt.sams.ac.uk) introduces potential operational technology (OT) / IoT risks if message queue protocols lack rigorous authentication or TLS encryption.

---

## III. Actionable Summary

To maintain the secure posture of the monitored assets and mitigate potential exposure risks associated with public-facing administrative and telemetry subdomains, the following prioritized remediation and threat-hunting workflows are recommended.

### Remediation & Defense Recommendations
1. **Enforce Zero-Trust Remote Access:** Ensure that [vpn.smi.ac.uk](https://www.virustotal.com/gui/domain/vpn.smi.ac.uk) strictly requires Multi-Factor Authentication (MFA) and is patched against known SSL-VPN remote code execution (RCE) vulnerabilities.
2. **Secure IoT Protocols:** Audit [mqtt.sams.ac.uk](https://www.virustotal.com/gui/domain/mqtt.sams.ac.uk) to verify that unauthenticated MQTT connections are disabled and TLS 1.3 is enforced for all broker transactions.
3. **DNS & Subdomain Hygiene:** Review internal routing subdomains such as [localhost.sams.ac.uk](https://www.virustotal.com/gui/domain/localhost.sams.ac.uk) and [rtr-0.sams.ac.uk](https://www.virustotal.com/gui/domain/rtr-0.sams.ac.uk) to ensure internal network structures are not inadvertently mapped or accessible externally.
4. **Cloud Edge Monitoring:** Monitor traffic traversing public routing infrastructure endpoints, specifically [75.2.35.181](https://www.virustotal.com/gui/ip-address/75.2.35.181), [99.83.203.199](https://www.virustotal.com/gui/ip-address/99.83.203.199), [52.30.128.63](https://www.virustotal.com/gui/ip-address/52.30.128.63), and [52.211.136.90](https://www.virustotal.com/gui/ip-address/52.211.136.90).

### Draft YARA Hunting Rules
The following YARA rules are provided for proactive detection and telemetry monitoring within enterprise Security Information and Event Management (SIEM) or Endpoint Detection and Response (EDR) solutions to identify unauthorized credential harvesting or phishing lures spoofing SAMS domain assets.

```yara
rule Phish_SAMS_Academic_Credential_Lure {
    meta:
        description = "Detects potential phishing lures or malicious artifacts referencing Scottish Association for Marine Science infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Infrastructure Audit"
    strings:
        $domain1 = "sams.ac.uk" ascii wide nocase
        $domain2 = "scottishmarineinstitute.ac.uk" ascii wide nocase
        $domain3 = "smi.ac.uk" ascii wide nocase
        
        $login1 = "enterpriseenrollment" ascii wide nocase
        $login2 = "enterpriseregistration" ascii wide nocase
        $login3 = "vpn.smi.ac.uk" ascii wide nocase
        
        $phish_keyword1 = "login" ascii wide nocase
        $phish_keyword2 = "password" ascii wide nocase
        $phish_keyword3 = "verify account" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0xFAEDFECE or any of ($phish_keyword*) and (
            any of ($domain*) and any of ($login*)
        )
}
```

```yara
rule Detect_Suspicious_MQTT_SAMS_Traffic {
    meta:
        description = "Detects unencrypted or suspicious communication referencing SAMS IoT broker endpoints"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $mqtt_host = "mqtt.sams.ac.uk" ascii wide nocase
        $sensor_path = "ifcb-data" ascii wide nocase
        $glider_path = "gliders.sams.ac.uk" ascii wide nocase
    condition:
        any of them
}
```

### Network Monitoring List
The following IP addresses and domain assets should be placed on proactive telemetry monitoring lists to establish baseline normal behavior and detect anomalies:

*   **Primary Domains & Key Service Subdomains:**
    *   [sams.ac.uk](https://www.virustotal.com/gui/domain/sams.ac.uk)
    *   [scottishmarineinstitute.ac.uk](https://www.virustotal.com/gui/domain/scottishmarineinstitute.ac.uk)
    *   [smi.ac.uk](https://www.virustotal.com/gui/domain/smi.ac.uk)
    *   [vpn.smi.ac.uk](https://www.virustotal.com/gui/domain/vpn.smi.ac.uk)
    *   [mqtt.sams.ac.uk](https://www.virustotal.com/gui/domain/mqtt.sams.ac.uk)
    *   [mail.smi.ac.uk](https://www.virustotal.com/gui/domain/mail.smi.ac.uk)
*   **Infrastructure IP Address Resolutions:**
    *   [75.2.35.181](https://www.virustotal.com/gui/ip-address/75.2.35.181) (AWS Anycast / Global Accelerator Endpoint)
    *   [99.83.203.199](https://www.virustotal.com/gui/ip-address/99.83.203.199) (AWS Anycast / Global Accelerator Endpoint)
    *   [52.30.128.63](https://www.virustotal.com/gui/ip-address/52.30.128.63) (AWS Europe West / Ireland)
    *   [52.211.136.90](https://www.virustotal.com/gui/ip-address/52.211.136.90) (AWS Europe West / Ireland)

---

## IV. Key Threats Identified

A rigorous evaluation of threat intelligence data indicates **no malicious files, software binaries, command-and-control payloads, or active compromise indicators** associated with these domains.

### Risk Categorization Matrix

| Severity Level | Threat Description | Observed File / Hash / URL | Analytical Findings |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | None Identified | None | No active malware or ransomware artifacts detected. |
| **HIGH** | None Identified | None | No malicious payload delivery or C2 communications found. |
| **MEDIUM** | Exposed VPN & Remote Portal Infrastructure | [vpn.smi.ac.uk](https://www.virustotal.com/gui/domain/vpn.smi.ac.uk) | Remote access vector; requires strict patch management and MFA enforcement. |
| **LOW** | Unencrypted HTTP Endpoints | [http://sams.ac.uk/](https://www.virustotal.com/gui/url/8182c04e04c7e26ed0a0bf8082a78fbb7a8875bbcaebfc27db196d91c6651fbd)<br>[http://martech.sams.ac.uk/](https://www.virustotal.com/gui/url/354743160dd42e2545665e7d14e2053ace24637f33e693a3357cf6960ba7a602)<br>[http://ifcb-data.sams.ac.uk/](https://www.virustotal.com/gui/url/497d5ea82c8a12ed13e16b68d1724e06937be4e4610638e1e91dfb2bae2e044c) | Legacy HTTP endpoints present downgrade risks; should enforce HSTS redirects to HTTPS. |
| **INFORMATIONAL** | Public IoT Broker & Sensor Feeds | [mqtt.sams.ac.uk](https://www.virustotal.com/gui/domain/mqtt.sams.ac.uk)<br>[gliders.sams.ac.uk](https://www.virustotal.com/gui/domain/gliders.sams.ac.uk) | Operational scientific communication channels; standard telemetry exposure. |

---

## V. Undetected / Benign Observations

All infrastructure components present in the provided dataset have been classified as benign research, administrative, and data management assets. Below is an analytical breakdown of these verified entities:

### 1. Primary Apex Domains
*   [sams.ac.uk](https://www.virustotal.com/gui/domain/sams.ac.uk): Clean (0/91 engines). Serves as the primary operational web root for the Scottish Association for Marine Science.
*   [scottishmarineinstitute.ac.uk](https://www.virustotal.com/gui/domain/scottishmarineinstitute.ac.uk): Clean (0/91 engines). Canonical institution domain alias.
*   [smi.ac.uk](https://www.virustotal.com/gui/domain/smi.ac.uk): Clean (0/91 engines). Primary corporate shortened domain used for access and email communication services.

### 2. Scientific & Research Subdomains
*   **Imaging FlowCytobot Data Services:** [ifcb-portal.sams.ac.uk](https://www.virustotal.com/gui/domain/ifcb-portal.sams.ac.uk) and [ifcb-data.sams.ac.uk](https://www.virustotal.com/gui/domain/ifcb-data.sams.ac.uk) host automated high-resolution micro-phytoplankton imagery data. Associated Web endpoints [https://ifcb-portal.sams.ac.uk/](https://www.virustotal.com/gui/url/b4c475975ce4750a1a30e4a6b4e589c2e11e4c7541142e083c301a3812a31e26), [https://ifcb-data.sams.ac.uk/](https://www.virustotal.com/gui/url/5fda692f45f136ec3b3ea0003dc0f646632890cb5e508dae78100ad632e7c598), and legacy HTTP route [http://ifcb-data.sams.ac.uk/](https://www.virustotal.com/gui/url/497d5ea82c8a12ed13e16b68d1724e06937be4e4610638e1e91dfb2bae2e044c) return completely clean security verdicts.
*   **Oceanographic Instrumentation Telemetry:** [gliders.sams.ac.uk](https://www.virustotal.com/gui/domain/gliders.sams.ac.uk) and [sm200.sams.ac.uk](https://www.virustotal.com/gui/domain/sm200.sams.ac.uk) reflect autonomous ocean glider tracking and environmental sensor arrays.
*   **Specialized Project & Data Servers:**
    *   [challenger-expedition.sams.ac.uk](https://www.virustotal.com/gui/domain/challenger-expedition.sams.ac.uk) / [https://challenger-expedition.sams.ac.uk/](https://www.virustotal.com/gui/url/697e1e94ec56f3a4528540106b7eee29b0eb135e3a6ac83e12eabaad35c39652): Educational and historical oceanographic research portal.
    *   [https://thredds.sams.ac.uk/](https://www.virustotal.com/gui/url/3d556f1133a7958c6b9a53c33ee7cf24cbf9e24cf9630fc7675999cf3b516827): Thematic Real-time Environmental Distributed Data Services server, facilitating scientific data transfer.
    *   [https://martech.sams.ac.uk/](https://www.virustotal.com/gui/url/768603dd3435d29c118a9a077f77d0408410208c9e50f07b30406cae12d736af) and [http://martech.sams.ac.uk/](https://www.virustotal.com/gui/url/354743160dd42e2545665e7d14e2053ace24637f33e693a3357cf6960ba7a602): Marine Technology support web portals.

### 3. Corporate & Organizational Infrastructure
*   **Communications & Remote Access:** [vpn.smi.ac.uk](https://www.virustotal.com/gui/domain/vpn.smi.ac.uk), [mail.smi.ac.uk](https://www.virustotal.com/gui/domain/mail.smi.ac.uk), and [lyncdiscover.sams.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.sams.ac.uk) manage corporate email routing, Microsoft Skype for Business / Lync autodiscovery, and remote workforce access.
*   **Device Management:** [enterpriseregistration.sams.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.sams.ac.uk) and [enterpriseenrollment.sams.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.sams.ac.uk) represent standard Microsoft Entra / Active Directory MDM registration endpoints.
*   **Financial Services:** [https://payments.sams.ac.uk/](https://www.virustotal.com/gui/url/6f579dee1dfdfdd7c882791d36d1e4c26fd0c11832eac7bef5a7717f0e6080d1): Secure transaction portal (0/97 malicious detections).
*   **Blogs & Auxiliary Services:** [blog.sams.ac.uk](https://www.virustotal.com/gui/domain/blog.sams.ac.uk), [https://blog.sams.ac.uk/](https://www.virustotal.com/gui/url/ff5824731bbda796a2d92ce6514012c6d113f9d1ee40ac4432b095bfee9a3c88), [speed.sams.ac.uk](https://www.virustotal.com/gui/domain/speed.sams.ac.uk), and research vessel data links like [http://dalriada.sams.ac.uk/](https://www.virustotal.com/gui/url/0d27c2ffdfb2f3f40003133f6df6ac6f2a7b1014bc7aaafdd72be8533ad9d08f) and [https://dalriada.sams.ac.uk/](https://www.virustotal.com/gui/url/45a7a0cb89f68c851db5dd878eb5a62a6692d34d703d19093c9b1421d70c017f).

### 4. Hosting & Routing Topology
*   **AWS Global Accelerator Infrastructure:** IPs [75.2.35.181](https://www.virustotal.com/gui/ip-address/75.2.35.181) and [99.83.203.199](https://www.virustotal.com/gui/ip-address/99.83.203.199) provide optimized network routing and DDoS mitigation for web traffic targeting [sams.ac.uk](https://www.virustotal.com/gui/domain/sams.ac.uk).
*   **AWS Cloud Infrastructure (eu-west-1):** IPs [52.30.128.63](https://www.virustotal.com/gui/ip-address/52.30.128.63) and [52.211.136.90](https://www.virustotal.com/gui/ip-address/52.211.136.90) host core web and application servers for [scottishmarineinstitute.ac.uk](https://www.virustotal.com/gui/domain/scottishmarineinstitute.ac.uk) and [smi.ac.uk](https://www.virustotal.com/gui/domain/smi.ac.uk).

**Conclusion:** The subject ecosystem exhibits a healthy security posture with no evidence of threat actor intrusion or malicious abuse. Adherence to standard edge service security best practices is recommended to maintain this security baseline.

---

## Target (DOMAIN): [sams.ac.uk](https://www.virustotal.com/gui/domain/sams.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sams.ac.uk/](https://www.virustotal.com/gui/url/e716b0367c32df9116df99a2a13fa17ef37b831c65375ca984f19a2f783050ea) *(Verdict: 0/92 malicious)*
  - [https://martech.sams.ac.uk/](https://www.virustotal.com/gui/url/768603dd3435d29c118a9a077f77d0408410208c9e50f07b30406cae12d736af) *(Verdict: 0/92 malicious)*
  - [https://ifcb-data.sams.ac.uk/](https://www.virustotal.com/gui/url/5fda692f45f136ec3b3ea0003dc0f646632890cb5e508dae78100ad632e7c598) *(Verdict: 0/92 malicious)*
  - [http://ifcb-data.sams.ac.uk/](https://www.virustotal.com/gui/url/497d5ea82c8a12ed13e16b68d1724e06937be4e4610638e1e91dfb2bae2e044c) *(Verdict: 0/92 malicious)*
  - [http://www.sams.ac.uk/](https://www.virustotal.com/gui/url/f26297869996afad36ce8e5f90068256fb93e53a4cfd79404f0af9207b171b10) *(Verdict: 0/92 malicious)*
  - [http://dalriada.sams.ac.uk/](https://www.virustotal.com/gui/url/0d27c2ffdfb2f3f40003133f6df6ac6f2a7b1014bc7aaafdd72be8533ad9d08f) *(Verdict: 0/93 malicious)*
  - [https://www.sams.ac.uk/](https://www.virustotal.com/gui/url/77e075d43f4fa87be1a06c483bd98c193897d966ea19cb8b0eeea47b0e2e4214) *(Verdict: 0/95 malicious)*
  - [https://challenger-expedition.sams.ac.uk/](https://www.virustotal.com/gui/url/697e1e94ec56f3a4528540106b7eee29b0eb135e3a6ac83e12eabaad35c39652) *(Verdict: 0/98 malicious)*
  - [https://dalriada.sams.ac.uk/](https://www.virustotal.com/gui/url/45a7a0cb89f68c851db5dd878eb5a62a6692d34d703d19093c9b1421d70c017f) *(Verdict: 0/93 malicious)*
  - [http://sams.ac.uk/](https://www.virustotal.com/gui/url/8182c04e04c7e26ed0a0bf8082a78fbb7a8875bbcaebfc27db196d91c6651fbd) *(Verdict: 0/92 malicious)*
  - [http://martech.sams.ac.uk/](https://www.virustotal.com/gui/url/354743160dd42e2545665e7d14e2053ace24637f33e693a3357cf6960ba7a602) *(Verdict: 0/92 malicious)*
  - [https://payments.sams.ac.uk/](https://www.virustotal.com/gui/url/6f579dee1dfdfdd7c882791d36d1e4c26fd0c11832eac7bef5a7717f0e6080d1) *(Verdict: 0/97 malicious)*
  - [https://thredds.sams.ac.uk/](https://www.virustotal.com/gui/url/3d556f1133a7958c6b9a53c33ee7cf24cbf9e24cf9630fc7675999cf3b516827) *(Verdict: 0/97 malicious)*
  - [https://blog.sams.ac.uk/](https://www.virustotal.com/gui/url/ff5824731bbda796a2d92ce6514012c6d113f9d1ee40ac4432b095bfee9a3c88) *(Verdict: 0/96 malicious)*
  - [https://ifcb-portal.sams.ac.uk/](https://www.virustotal.com/gui/url/b4c475975ce4750a1a30e4a6b4e589c2e11e4c7541142e083c301a3812a31e26) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [75.2.35.181](https://www.virustotal.com/gui/ip-address/75.2.35.181) *(Date: 2025-10-17)*
  - [99.83.203.199](https://www.virustotal.com/gui/ip-address/99.83.203.199) *(Date: 2025-09-14)*
- **Subdomains**:
  - [sams.ac.uk](https://www.virustotal.com/gui/domain/sams.ac.uk)
  - [mqtt.sams.ac.uk](https://www.virustotal.com/gui/domain/mqtt.sams.ac.uk)
  - [ifcb-portal.sams.ac.uk](https://www.virustotal.com/gui/domain/ifcb-portal.sams.ac.uk)
  - [monitor.sams.ac.uk](https://www.virustotal.com/gui/domain/monitor.sams.ac.uk)
  - [challenger-expedition.sams.ac.uk](https://www.virustotal.com/gui/domain/challenger-expedition.sams.ac.uk)
  - [blog.sams.ac.uk](https://www.virustotal.com/gui/domain/blog.sams.ac.uk)
  - [gliders.sams.ac.uk](https://www.virustotal.com/gui/domain/gliders.sams.ac.uk)
  - [ifcb-data.sams.ac.uk](https://www.virustotal.com/gui/domain/ifcb-data.sams.ac.uk)
  - [sm200.sams.ac.uk](https://www.virustotal.com/gui/domain/sm200.sams.ac.uk)
  - [speed.sams.ac.uk](https://www.virustotal.com/gui/domain/speed.sams.ac.uk)
  - [localhost.sams.ac.uk](https://www.virustotal.com/gui/domain/localhost.sams.ac.uk)
  - [lyncdiscover.sams.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.sams.ac.uk)
  - [rtr-0.sams.ac.uk](https://www.virustotal.com/gui/domain/rtr-0.sams.ac.uk)
  - [enterpriseregistration.sams.ac.uk](https://www.virustotal.com/gui/domain/enterpriseregistration.sams.ac.uk)
  - [enterpriseenrollment.sams.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.sams.ac.uk)
---
## Target (DOMAIN): [scottishmarineinstitute.ac.uk](https://www.virustotal.com/gui/domain/scottishmarineinstitute.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [52.30.128.63](https://www.virustotal.com/gui/ip-address/52.30.128.63) *(Date: 2023-09-16)*
  - [52.211.136.90](https://www.virustotal.com/gui/ip-address/52.211.136.90) *(Date: 2023-09-16)*
- **Subdomains**:
  - [www.scottishmarineinstitute.ac.uk](https://www.virustotal.com/gui/domain/www.scottishmarineinstitute.ac.uk)
---
## Target (DOMAIN): [smi.ac.uk](https://www.virustotal.com/gui/domain/smi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://smi.ac.uk/](https://www.virustotal.com/gui/url/41ae49db0f13148e23cee92c028713b3d3a353359e7930bd3984790e10242426) *(Verdict: 0/92 malicious)*
  - [http://smi.ac.uk/](https://www.virustotal.com/gui/url/6c4108bce40c79e4bf022681f3973d501aea4a7f7b543138ea53c0a8637d0335) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [52.30.128.63](https://www.virustotal.com/gui/ip-address/52.30.128.63) *(Date: 2023-09-16)*
  - [52.211.136.90](https://www.virustotal.com/gui/ip-address/52.211.136.90) *(Date: 2023-09-16)*
- **Subdomains**:
  - [smi.ac.uk](https://www.virustotal.com/gui/domain/smi.ac.uk)
  - [vpn.smi.ac.uk](https://www.virustotal.com/gui/domain/vpn.smi.ac.uk)
  - [mail.smi.ac.uk](https://www.virustotal.com/gui/domain/mail.smi.ac.uk)
  - [www.smi.ac.uk](https://www.virustotal.com/gui/domain/www.smi.ac.uk)
---