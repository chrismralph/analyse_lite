# GTI Analysis Report
Generated on: 2026-07-31 12:51:53


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on aggregated VirusTotal/GTI data collected on July 31, 2026. The target telemetry comprises multiple domain names, subdomains, and web endpoints associated with **Bournemouth and Poole College** (`.ac.uk` academic infrastructure). 

Across all six primary domain targets—`[bandp.ac.uk](https://www.virustotal.com/gui/domain/bandp.ac.uk)`, `[bandpcoll.ac.uk](https://www.virustotal.com/gui/domain/bandpcoll.ac.uk)`, `[bmth-poole-cad.ac.uk](https://www.virustotal.com/gui/domain/bmth-poole-cad.ac.uk)`, `[bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/bournemouthandpoole-cfe.ac.uk)`, `[bpc.ac.uk](https://www.virustotal.com/gui/domain/bpc.ac.uk)`, and `[bpcoll.ac.uk](https://www.virustotal.com/gui/domain/bpcoll.ac.uk)`—the assessment yield is uniformly **UNDETECTED** with a threat severity rating of **NONE**. Over 90+ top-tier security vendors evaluated these domains and their sub-infrastructure without flagging a single malicious indicator or active compromise.

While no active malware, command-and-control (C2) activity, or phishing campaigns were detected on these endpoints, an architectural exposure analysis reveals multiple high-value operational subdomains (e.g., remote desktop access points, HR management systems, and enrollment forms). These services represent an expanded external attack surface typical of academic institutions that require continuous monitoring and robust authentication controls.

---

## II. Threat Actors and Campaigns

Based on the provided threat intelligence dataset, **no Threat Actors or active Cyber Campaigns** were identified or associated with any of the target domains or URLs.

### Threat Landscape Context (Academic Sector)
Although no active threat actors were directly observed within this specific telemetry batch, educational domain ecosystems (`.ac.uk`) frequently attract threat actors specializing in:
1. **Credential Harvesting & Spear-Phishing**: Targeting portals such as `[bpcportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/bpcportal.bpc.ac.uk)` and `[parentportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.bpc.ac.uk)`.
2. **Initial Access via Remote Services**: Exploiting remote connectivity infrastructure such as `[remotedesktop.bpc.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.bpc.ac.uk)` and `[dialin01.bpc.ac.uk](https://www.virustotal.com/gui/domain/dialin01.bpc.ac.uk)`.
3. **Data Exfiltration**: Targeting enterprise HR assets like `[myhr.bpc.ac.uk](https://www.virustotal.com/gui/domain/myhr.bpc.ac.uk)`.

Currently, all assets maintain a clean reputation, and there is zero evidence of malicious infrastructure reuse or threat actor registration hijacking.

---

## III. Actionable Summary

### Priority Recommendations
1. **Attack Surface Management & Access Controls**:
   - Mandate Multi-Factor Authentication (MFA) across exposed service gateways, specifically `[remotedesktop.bpc.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.bpc.ac.uk)`, `[hspaccess.bpc.ac.uk](https://www.virustotal.com/gui/domain/hspaccess.bpc.ac.uk)`, and `[myhr.bpc.ac.uk](https://www.virustotal.com/gui/domain/myhr.bpc.ac.uk)`.
   - Implement strict IP whitelisting or Zero Trust Network Access (ZTNA) solutions for dial-in and management endpoints such as `[dialin01.bpc.ac.uk](https://www.virustotal.com/gui/domain/dialin01.bpc.ac.uk)` and `[fwms01.bpc.ac.uk](https://www.virustotal.com/gui/domain/fwms01.bpc.ac.uk)`.

2. **Domain & DNS Hygiene**:
   - Maintain active control and redirect policies over secondary/legacy domain aliases (`[bandp.ac.uk](https://www.virustotal.com/gui/domain/bandp.ac.uk)`, `[bandpcoll.ac.uk](https://www.virustotal.com/gui/domain/bandpcoll.ac.uk)`, `[bmth-poole-cad.ac.uk](https://www.virustotal.com/gui/domain/bmth-poole-cad.ac.uk)`, and `[bpcoll.ac.uk](https://www.virustotal.com/gui/domain/bpcoll.ac.uk)`) to prevent domain takeover or unauthorized domain squatted phishing.

3. **Network Blocklist Candidates**:
   - **Malicious IPs / Domains**: **None** (No malicious network indicators were present in this dataset).
   - *Baseline Monitoring List*: Monitor all outward-facing administrative portals (`[remotedesktop.bpc.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.bpc.ac.uk)`, `[bpcportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/bpcportal.bpc.ac.uk)`) in Security Information and Event Management (SIEM) systems for anomalous login spikes.

### Proactive Threat Hunting YARA Rule
Because no malicious payloads were identified in the dataset, the following YARA rule is structured for proactive detection of suspicious executable drops or webshell activity across exposed web servers hosting educational forms and portal services.

```yara
rule Threat_Hunting_Generic_Webshell_or_Dropper {
    meta:
        description = "Proactive threat hunting rule for web portal security and malicious drops"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        status = "INFORMATIONAL"

    strings:
        $p1 = "cmd.exe /c" ascii wide nocase
        $p2 = "/bin/bash" ascii wide nocase
        $p3 = "eval(base64_decode(" ascii wide nocase
        $p4 = "passthru(" ascii wide nocase
        $p5 = "shell_exec(" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D or uint32(0) == 0x464c457f or any of ($p3, $p4, $p5) or (2 of ($p1, $p2, $p3))
}
```

---

## IV. Key Threats Identified

The assessed dataset contained **0 malicious files** and **0 malicious infrastructure indicators**. Threat categorizations based on strict severity criteria are broken down below:

### 1. Critical Severity
*No items identified in this category.*

### 2. High Severity
*No items identified in this category.*

### 3. Medium / Low Severity (Operational Exposure & Attack Surface)
While no malicious binaries or malicious sites were flagged, the presence of specific exposed public endpoints presents inherent risk if left unmonitored:
* **Remote Management & Infrastructure Endpoints**:
  * `[remotedesktop.bpc.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.bpc.ac.uk)`
  * `[dialin01.bpc.ac.uk](https://www.virustotal.com/gui/domain/dialin01.bpc.ac.uk)`
  * `[fwms01.bpc.ac.uk](https://www.virustotal.com/gui/domain/fwms01.bpc.ac.uk)`
  * `[hspaccess.bpc.ac.uk](https://www.virustotal.com/gui/domain/hspaccess.bpc.ac.uk)`
* **HR & Authentication Portals**:
  * `[myhr.bpc.ac.uk](https://www.virustotal.com/gui/domain/myhr.bpc.ac.uk)`
  * `[bpcportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/bpcportal.bpc.ac.uk)`
  * `[parentportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.bpc.ac.uk)`

---

## V. Undetected/Benign Observations

All target domain entities and their child resources submitted in this telemetry pull returned negative for threat indicators. Below is the full audit log of all analyzed domain targets, associated subdomains, and communicating web links.

### Primary Assessed Target Domains (Verdict: UNDETECTED | 0 Vendors Flagged)
1. `[bandp.ac.uk](https://www.virustotal.com/gui/domain/bandp.ac.uk)` (0/91 security vendors flagged)
2. `[bandpcoll.ac.uk](https://www.virustotal.com/gui/domain/bandpcoll.ac.uk)` (0/91 security vendors flagged)
3. `[bmth-poole-cad.ac.uk](https://www.virustotal.com/gui/domain/bmth-poole-cad.ac.uk)` (0/91 security vendors flagged)
4. `[bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/bournemouthandpoole-cfe.ac.uk)` (0/91 security vendors flagged)
5. `[bpc.ac.uk](https://www.virustotal.com/gui/domain/bpc.ac.uk)` (0/91 security vendors flagged)
6. `[bpcoll.ac.uk](https://www.virustotal.com/gui/domain/bpcoll.ac.uk)` (0/91 security vendors flagged)

### Communicating URLs & Associated Infrastructure
* **Target Domain**: `[bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/bournemouthandpoole-cfe.ac.uk)`
  * **Contacted URL**: `[http://bournemouthandpoole-cfe.ac.uk/](https://www.virustotal.com/gui/url/cb2f9a9059c4c9e0a46089016daed86c0b806c199d06c0715328813272ca864c)` (0/96 malicious)
  * **Subdomains**:
    * `[athena.bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/athena.bournemouthandpoole-cfe.ac.uk)`
    * `[atlas.bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/atlas.bournemouthandpoole-cfe.ac.uk)`

* **Target Domain**: `[bpc.ac.uk](https://www.virustotal.com/gui/domain/bpc.ac.uk)`
  * **Contacted URLs**:
    * `[https://iltdrive.bpc.ac.uk/](https://www.virustotal.com/gui/url/f8c781b2709d753be1bd642cb06fb793f75b78b79b6a3cc92a369b4b5d1b07f1)` (0/93 malicious)
    * `[https://bpcportal.bpc.ac.uk/](https://www.virustotal.com/gui/url/eefc120b51b9e1d203a05babba7b22c2e737511f96d78b018333c885675803c1)` (0/95 malicious)
    * `[http://bpc.ac.uk/](https://www.virustotal.com/gui/url/b063a0c57561030bf54e381bd6cf110c655599cd5923e693edca1dad94682b2b)` (0/96 malicious)
  * **Subdomains**:
    * `[monet2.bpc.ac.uk](https://www.virustotal.com/gui/domain/monet2.bpc.ac.uk)`
    * `[fwms01.bpc.ac.uk](https://www.virustotal.com/gui/domain/fwms01.bpc.ac.uk)`
    * `[knowledgeflow.bpc.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.bpc.ac.uk)`
    * `[sfbweb01.bpc.ac.uk](https://www.virustotal.com/gui/domain/sfbweb01.bpc.ac.uk)`
    * `[parentportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.bpc.ac.uk)`
    * `[sfbweb02.bpc.ac.uk](https://www.virustotal.com/gui/domain/sfbweb02.bpc.ac.uk)`
    * `[myhr.bpc.ac.uk](https://www.virustotal.com/gui/domain/myhr.bpc.ac.uk)`
    * `[bpcportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/bpcportal.bpc.ac.uk)`
    * `[webenrolment.bpc.ac.uk](https://www.virustotal.com/gui/domain/webenrolment.bpc.ac.uk)`
    * `[dialin01.bpc.ac.uk](https://www.virustotal.com/gui/domain/dialin01.bpc.ac.uk)`
    * `[hspaccess.bpc.ac.uk](https://.virustotal.com/gui/domain/hspaccess.bpc.ac.uk)`
    * `[remotedesktop.bpc.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.bpc.ac.uk)`
    * `[forms.bpc.ac.uk](https://www.virustotal.com/gui/domain/forms.bpc.ac.uk)`
    * `[picasso.bpc.ac.uk](https://www.virustotal.com/gui/domain/picasso.bpc.ac.uk)`
    * `[renoir.bpc.ac.uk](https://www.virustotal.com/gui/domain/renoir.bpc.ac.uk)`

**Conclusion**: The evaluated domain assets exhibit standard operational health with zero immediate threat indicators. Adherence to basic security hygiene and access control management on external portals remains the recommended operational baseline.

---

## Target (DOMAIN): [bandp.ac.uk](https://www.virustotal.com/gui/domain/bandp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bandpcoll.ac.uk](https://www.virustotal.com/gui/domain/bandpcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bmth-poole-cad.ac.uk](https://www.virustotal.com/gui/domain/bmth-poole-cad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/bournemouthandpoole-cfe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bournemouthandpoole-cfe.ac.uk/](https://www.virustotal.com/gui/url/cb2f9a9059c4c9e0a46089016daed86c0b806c199d06c0715328813272ca864c) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [athena.bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/athena.bournemouthandpoole-cfe.ac.uk)
  - [atlas.bournemouthandpoole-cfe.ac.uk](https://www.virustotal.com/gui/domain/atlas.bournemouthandpoole-cfe.ac.uk)
---
## Target (DOMAIN): [bpc.ac.uk](https://www.virustotal.com/gui/domain/bpc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://iltdrive.bpc.ac.uk/](https://www.virustotal.com/gui/url/f8c781b2709d753be1bd642cb06fb793f75b78b79b6a3cc92a369b4b5d1b07f1) *(Verdict: 0/93 malicious)*
  - [https://bpcportal.bpc.ac.uk/](https://www.virustotal.com/gui/url/eefc120b51b9e1d203a05babba7b22c2e737511f96d78b018333c885675803c1) *(Verdict: 0/95 malicious)*
  - [http://bpc.ac.uk/](https://www.virustotal.com/gui/url/b063a0c57561030bf54e381bd6cf110c655599cd5923e693edca1dad94682b2b) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [monet2.bpc.ac.uk](https://www.virustotal.com/gui/domain/monet2.bpc.ac.uk)
  - [fwms01.bpc.ac.uk](https://www.virustotal.com/gui/domain/fwms01.bpc.ac.uk)
  - [knowledgeflow.bpc.ac.uk](https://www.virustotal.com/gui/domain/knowledgeflow.bpc.ac.uk)
  - [sfbweb01.bpc.ac.uk](https://www.virustotal.com/gui/domain/sfbweb01.bpc.ac.uk)
  - [parentportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.bpc.ac.uk)
  - [sfbweb02.bpc.ac.uk](https://www.virustotal.com/gui/domain/sfbweb02.bpc.ac.uk)
  - [myhr.bpc.ac.uk](https://www.virustotal.com/gui/domain/myhr.bpc.ac.uk)
  - [bpcportal.bpc.ac.uk](https://www.virustotal.com/gui/domain/bpcportal.bpc.ac.uk)
  - [webenrolment.bpc.ac.uk](https://www.virustotal.com/gui/domain/webenrolment.bpc.ac.uk)
  - [dialin01.bpc.ac.uk](https://www.virustotal.com/gui/domain/dialin01.bpc.ac.uk)
  - [hspaccess.bpc.ac.uk](https://www.virustotal.com/gui/domain/hspaccess.bpc.ac.uk)
  - [remotedesktop.bpc.ac.uk](https://www.virustotal.com/gui/domain/remotedesktop.bpc.ac.uk)
  - [forms.bpc.ac.uk](https://www.virustotal.com/gui/domain/forms.bpc.ac.uk)
  - [picasso.bpc.ac.uk](https://www.virustotal.com/gui/domain/picasso.bpc.ac.uk)
  - [renoir.bpc.ac.uk](https://www.virustotal.com/gui/domain/renoir.bpc.ac.uk)
---
## Target (DOMAIN): [bpcoll.ac.uk](https://www.virustotal.com/gui/domain/bpcoll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---