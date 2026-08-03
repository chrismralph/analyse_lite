# GTI Analysis Report
Generated on: 2026-07-31 12:56:46


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive analysis of the threat intelligence telemetry associated with the domain [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk). Current aggregated intelligence from VirusTotal and GTI indicates an overall assessment verdict of **UNDETECTED** with a **NONE** severity rating (0 out of 91 security vendors flagging the root domain as malicious). 

Despite the benign scanning verdict, detailed network telemetry demonstrates active infrastructure movement and multi-IP rotation spanning late July 2026. The primary domain resolves to multiple netblocks across closely associated hosting providers (`195.35.60.x`, `191.101.104.x`, `191.96.144.x`, and `212.1.212.x`). Associated web infrastructure encompasses essential educational functions, including a Virtual Learning Environment (VLE), HR portals, survey platforms, and administrative document distribution via WordPress. While no active compromises or malicious indicators were identified in current scans, high operational reliance on dynamic infrastructure and web application platforms (e.g., WordPress content delivery) presents an operational attack surface that demands ongoing monitoring, vulnerability management, and robust access controls.

---

## II. Threat Actors and Campaigns

Based on current intelligence and multi-engine telemetry, there are **no explicit Threat Actors or organized Cyber Campaigns** directly attributed to [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk) or its observed infrastructure. 

### Operational Threat Landscape & Sector Context
Although no threat actor cluster (e.g., APT or organized cybercrime group) is currently linked to these indicators, educational institutions operating digital assets such as [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk) are frequently targeted by opportunistic threat actors for:
1. **CMS Exploitation**: Content Management Systems like WordPress (evidenced by media paths on the target) are common vectors for automated exploit kits, webshell injections, and malicious PDF hostings.
2. **Credential Harvesting**: Portals such as [hr.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/hr.caspianschool.ac.uk) and student endpoints like [https://caspianschool.ac.uk/vle/](https://www.virustotal.com/gui/url/a3f2c80dc84508846a44466f33b1b0a1ce36d18846fb9617fc50f924c9130597) represent high-value targets for phishing and credential-stealing campaigns.
3. **Subdomain Hijacking / Staging Vulnerabilities**: Unmonitored or legacy subdomains such as [beta.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/beta.caspianschool.ac.uk) often suffer from weaker security postures, making them prime targets for subdomain takeover or unauthorized hosting of malicious landing pages.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Attack Surface Management & Subdomain Audit**: Secure or decommission non-production and legacy subdomains, specifically [beta.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/beta.caspianschool.ac.uk), to prevent unauthorized access or subdomain takeover vectors. Ensure sensitive administrative subdomains like [hr.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/hr.caspianschool.ac.uk) and [survey.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/survey.caspianschool.ac.uk) enforce Multi-Factor Authentication (MFA).
2. **Web Application & CMS Hardening**: Regularly audit uploaded files within WordPress directories (e.g., `/wp-content/uploads/`) and ensure file type controls restrict execution of script files (`.php`, `.phtml`, `.exe`).
3. **Network Infrastructure Logging**: Implement continuous DNS monitoring and telemetry collection on all IP resolutions associated with the domain to detect any sudden unauthorized IP shifts or malicious routing.

### Draft Detection Rules (YARA)
To proactively protect endpoints and web applications against malicious PDF uploads or obfuscated payload deliveries targeting educational portals, the following YARA rule is recommended for deployment:

```yara
rule Detect_Suspicious_Educational_PDF_Upload {
    meta:
        description = "Detects potentially malicious PDF files with embedded execution scripts or launch actions targeting web upload directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = "%PDF-"
        $js_action = "/JavaScript" ascii wide nocase
        $launch_action = "/Launch" ascii wide nocase
        $embedded_file = "/EmbeddedFile" ascii wide nocase
        $open_action = "/OpenAction" ascii wide nocase
    condition:
        $pdf_header at 0 and 2 of ($js_action, $launch_action, $embedded_file, $open_action)
}
```

### Network Monitoring Candidates
The following domain, subdomains, and associated IP addresses should be integrated into security operations center (SOC) network logging, DNS analytics, and baseline telemetry tracking:

#### Domains & Subdomains
* [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk)
* [www.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/www.caspianschool.ac.uk)
* [hr.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/hr.caspianschool.ac.uk)
* [survey.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/survey.caspianschool.ac.uk)
* [beta.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/beta.caspianschool.ac.uk)

#### IP Resolution Candidates for Telemetry Monitoring
* [195.35.60.197](https://www.virustotal.com/gui/ip-address/195.35.60.197)
* [191.101.104.90](https://www.virustotal.com/gui/ip-address/191.101.104.90)
* [195.35.60.32](https://www.virustotal.com/gui/ip-address/195.35.60.32)
* [191.96.144.151](https://www.virustotal.com/gui/ip-address/191.96.144.151)
* [191.101.104.8](https://www.virustotal.com/gui/ip-address/191.101.104.8)
* [212.1.212.197](https://www.virustotal.com/gui/ip-address/212.1.212.197)
* [191.101.104.212](https://www.virustotal.com/gui/ip-address/191.101.104.212)
* [195.35.60.107](https://www.virustotal.com/gui/ip-address/195.35.60.107)
* [191.96.144.188](https://www.virustotal.com/gui/ip-address/191.96.144.188)
* [195.35.60.253](https://www.virustotal.com/gui/ip-address/195.35.60.253)
* [191.96.144.50](https://www.virustotal.com/gui/ip-address/191.96.144.50)
* [191.96.144.164](https://www.virustotal.com/gui/ip-address/191.96.144.164)
* [191.101.104.11](https://www.virustotal.com/gui/ip-address/191.101.104.11)
* [191.101.104.178](https://www.virustotal.com/gui/ip-address/191.101.104.178)
* [191.96.144.149](https://www.virustotal.com/gui/ip-address/191.96.144.149)

---

## IV. Key Threats Identified

A breakdown of potential vulnerabilities and operational risks categorized by severity level:

### Critical & High Severity Threats
* **None Identified**: No security engine in the VirusTotal baseline flagged [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk) or any of its associated URLs as malicious.

### Medium Severity Threats
* **Active IP Infrastructure Fluctuation**: Analysis shows frequent IP address rotations over a short period (July 17–30, 2026), involving IPs such as [195.35.60.197](https://www.virustotal.com/gui/ip-address/195.35.60.197), [191.101.104.90](https://www.virustotal.com/gui/ip-address/191.101.104.90), [191.96.144.151](https://www.virustotal.com/gui/ip-address/191.96.144.151), and [212.1.212.197](https://www.virustotal.com/gui/ip-address/212.1.212.197). While common for CDN-hosted or cloud-load-balanced networks, unmanaged dynamic IP reassignment can complicate network boundary monitoring and allow shared-hosting collateral risks.

### Low / Informational Severity Threats
* **Development Subdomain Exposure**: The subdomains [beta.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/beta.caspianschool.ac.uk) and [survey.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/survey.caspianschool.ac.uk) represent public-facing web instances that may expose pre-release software or legacy scripts if proper patch management is neglected.

---

## V. Undetected/Benign Observations

Analysis of the associated URLs confirms clean scan reports from all major security engines. The monitored endpoints align with legitimate academic institution operations:

1. **Root Domains**: 
   * [https://caspianschool.ac.uk/](https://www.virustotal.com/gui/url/62af5e267b1efeab698a012343bf70113cdb41112b74057bd2795504191695af) *(0/95 vendor detections)*
   * [http://caspianschool.ac.uk/](https://www.virustotal.com/gui/url/a6f4c4b95e7a2fab2e05e9b40c7b6fbe62ec3e9a1c3a34cc5cbb5f8f67172fce) *(0/94 vendor detections)*
   * **Purpose**: Primary institutional landing page; benign public web portal.

2. **Student & Academic Services**:
   * [https://caspianschool.ac.uk/students/](https://www.virustotal.com/gui/url/de79f5378aefb5b2a8ff142ee439a5bb3d5bce82db6ac9322a9b4a080ecdb55f) *(0/97 vendor detections)*
   * [https://caspianschool.ac.uk/vle/](https://www.virustotal.com/gui/url/a3f2c80dc84508846a44466f33b1b0a1ce36d18846fb9617fc50f924c9130597) *(0/95 vendor detections)*
   * **Purpose**: Student portals and Virtual Learning Environments (VLE) used for academic distribution and course access.

3. **Product/E-commerce Query Parameter**:
   * [https://caspianschool.ac.uk/index.php?products/10619772](https://www.virustotal.com/gui/url/452b468b6e28c1de823163f46b6b4164e86066c5c598aa9ba2194738434ac307) *(0/94 vendor detections)*
   * **Purpose**: Legitimate index dynamic query for course products or educational materials catalogue.

4. **Institutional Documentation**:
   * [https://caspianschool.ac.uk/wp-content/uploads/2025/07/Caspian-School-of-Academics-Harassment-and-Sexual-Misconduct-Condition-E6-Policy-9-June-25.pdf](https://www.virustotal.com/gui/url/e32e0a08a3480fd7c585c858cc5bee9af38381f96802c6ff1d1fb0e048e1c241) *(0/98 vendor detections)*
   * **Purpose**: Standard institutional policy document hosted on a WordPress upload path, confirmed benign and active.

---

## Target (DOMAIN): [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://caspianschool.ac.uk/index.php?products/10619772](https://www.virustotal.com/gui/url/452b468b6e28c1de823163f46b6b4164e86066c5c598aa9ba2194738434ac307) *(Verdict: 0/94 malicious)*
  - [https://caspianschool.ac.uk/wp-content/uploads/2025/07/Caspian-School-of-Academics-Harassment-and-Sexual-Misconduct-Condition-E6-Policy-9-June-25.pdf](https://www.virustotal.com/gui/url/e32e0a08a3480fd7c585c858cc5bee9af38381f96802c6ff1d1fb0e048e1c241) *(Verdict: 0/98 malicious)*
  - [https://caspianschool.ac.uk/students/](https://www.virustotal.com/gui/url/de79f5378aefb5b2a8ff142ee439a5bb3d5bce82db6ac9322a9b4a080ecdb55f) *(Verdict: 0/97 malicious)*
  - [http://caspianschool.ac.uk/](https://www.virustotal.com/gui/url/a6f4c4b95e7a2fab2e05e9b40c7b6fbe62ec3e9a1c3a34cc5cbb5f8f67172fce) *(Verdict: 0/94 malicious)*
  - [https://caspianschool.ac.uk/](https://www.virustotal.com/gui/url/62af5e267b1efeab698a012343bf70113cdb41112b74057bd2795504191695af) *(Verdict: 0/95 malicious)*
  - [https://caspianschool.ac.uk/vle/](https://www.virustotal.com/gui/url/a3f2c80dc84508846a44466f33b1b0a1ce36d18846fb9617fc50f924c9130597) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [195.35.60.197](https://www.virustotal.com/gui/ip-address/195.35.60.197) *(Date: 2026-07-30)*
  - [191.101.104.90](https://www.virustotal.com/gui/ip-address/191.101.104.90) *(Date: 2026-07-30)*
  - [195.35.60.32](https://www.virustotal.com/gui/ip-address/195.35.60.32) *(Date: 2026-07-29)*
  - [191.96.144.151](https://www.virustotal.com/gui/ip-address/191.96.144.151) *(Date: 2026-07-28)*
  - [191.101.104.8](https://www.virustotal.com/gui/ip-address/191.101.104.8) *(Date: 2026-07-28)*
  - [212.1.212.197](https://www.virustotal.com/gui/ip-address/212.1.212.197) *(Date: 2026-07-27)*
  - [191.101.104.212](https://www.virustotal.com/gui/ip-address/191.101.104.212) *(Date: 2026-07-27)*
  - [195.35.60.107](https://www.virustotal.com/gui/ip-address/195.35.60.107) *(Date: 2026-07-25)*
  - [191.96.144.188](https://www.virustotal.com/gui/ip-address/191.96.144.188) *(Date: 2026-07-25)*
  - [195.35.60.253](https://www.virustotal.com/gui/ip-address/195.35.60.253) *(Date: 2026-07-24)*
  - [191.96.144.50](https://www.virustotal.com/gui/ip-address/191.96.144.50) *(Date: 2026-07-23)*
  - [191.96.144.164](https://www.virustotal.com/gui/ip-address/191.96.144.164) *(Date: 2026-07-18)*
  - [191.101.104.11](https://www.virustotal.com/gui/ip-address/191.101.104.11) *(Date: 2026-07-18)*
  - [191.101.104.178](https://www.virustotal.com/gui/ip-address/191.101.104.178) *(Date: 2026-07-17)*
  - [191.96.144.149](https://www.virustotal.com/gui/ip-address/191.96.144.149) *(Date: 2026-07-17)*
- **Subdomains**:
  - [hr.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/hr.caspianschool.ac.uk)
  - [survey.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/survey.caspianschool.ac.uk)
  - [caspianschool.ac.uk](https://www.virustotal.com/gui/domain/caspianschool.ac.uk)
  - [beta.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/beta.caspianschool.ac.uk)
  - [www.caspianschool.ac.uk](https://www.virustotal.com/gui/domain/www.caspianschool.ac.uk)
---