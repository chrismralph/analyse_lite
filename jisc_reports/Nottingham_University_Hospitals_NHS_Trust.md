# GTI Analysis Report
Generated on: 2026-07-31 13:25:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk)  
**Date of Analysis:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk) leveraging aggregated data from VirusTotal / Google Threat Intelligence (GTI). The primary domain evaluated is associated with an academic and medical educational infrastructure (DREEAM – Trent Simulation & Clinical Skills Centre, affiliated with NHS/academic entities in the UK).

The target domain received an **UNDETECTED** verdict from **0 out of 91** security vendors, with an overall severity rating of **NONE**. All associated communication endpoints, downloadable assets (educational PDF documents), and active subdomains currently show zero flags for malicious activity. 

However, from an External Attack Surface Management (EASM) perspective, the domain exhibits a widely dispersed infrastructure comprised of legacy server references (e.g., [oldserver.dreeam.ac.uk](https://www.virustotal.com/gui/domain/oldserver.dreeam.ac.uk), [server2025.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server2025.dreeam.ac.uk)) and numerous specialized booking portals. While no active threats or compromises were detected in this dataset, these exposed assets pose latent risk if left unmonitored or unpatched.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, **no explicit Threat Actors or active Cyber Campaigns** have been associated with [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk) or its subdomains.

### Strategic Intelligence Context
While no attribution to specific Advanced Persistent Threat (APT) groups or financially motivated threat actors (e.g., ransomware syndicates) was identified, healthcare and academic domains ending in `.ac.uk` are routinely targeted for:
1. **Credential Harvesting:** Exploit attempt vectors focused on booking and administrative portals (e.g., [icebookings.dreeam.ac.uk](https://www.virustotal.com/gui/url/10301c4098c9317e01ad6295830bc82163b7dcc5359ec0d635249c5cbe806b77)).
2. **Watering Hole Attacks:** Hosting weaponized PDFs on legitimate academic sites to bypass email filtering mechanisms.

Current indicators confirm that [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk) is currently clean and not compromised as part of a malicious infrastructure network.

---

## III. Actionable Summary

### Prioritized Remediation & Security Controls
1. **Attack Surface Management & Subdomain Audit:** Review and decommission unnecessary or legacy subdomains, specifically [oldserver.dreeam.ac.uk](https://www.virustotal.com/gui/domain/oldserver.dreeam.ac.uk) and [server.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server.dreeam.ac.uk), to reduce potential external entry points.
2. **IP Resolution Monitoring:** Monitor legacy IP resolutions ([176.124.54.70](https://www.virustotal.com/gui/ip-address/176.124.54.70), [185.181.198.240](https://www.virustotal.com/gui/ip-address/185.181.198.240), and [80.244.184.115](https://www.virustotal.com/gui/ip-address/80.244.184.115)) for unexpected traffic re-routing or unauthorized DNS changes.
3. **Web Application Firewall (WAF) Hardening:** Ensure web application security controls are actively protecting public booking portals such as [icebookings.dreeam.ac.uk](https://www.virustotal.com/gui/url/10301c4098c9317e01ad6295830bc82163b7dcc5359ec0d635249c5cbe806b77) against standard web vectors (SQLi, XSS, credential stuffing).

### Proactive Threat Hunting YARA Rule
Although no malicious binaries were present in the analysis, the following YARA rule is designed to proactively detect suspicious or weaponized PDF documents leveraging medical/academic naming conventions containing auto-execution triggers:

```yara
rule Proactive_PDF_MaliciousExec_Hunter {
    meta:
        description = "Detects suspicious PDF documents containing embedded JavaScript or auto-execution objects"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/domain/dreeam.ac.uk"
        severity = "Medium"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $js1 = "/JavaScript" ascii wide
        $js2 = "/JS" ascii wide
        $action1 = "/OpenAction" ascii wide
        $action2 = "/Launch" ascii wide
    condition:
        $pdf_magic at 0 and ($js1 or $js2) and ($action1 or $action2)
}
```

### Network Monitoring Candidates
*Note: The following IPs represent historical resolutions associated with [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk). They are not currently flagged as malicious (0 vendor detections), but should be logged and monitored for anomalous behavior:*

*   **IP Resolutions (For SIEM Logging/Telemetry Audit):**
    *   [176.124.54.70](https://www.virustotal.com/gui/ip-address/176.124.54.70) (Last seen: 2025-08-15)
    *   [185.181.198.240](https://www.virustotal.com/gui/ip-address/185.181.198.240) (Last seen: 2021-01-25)
    *   [80.244.184.115](https://www.virustotal.com/gui/ip-address/80.244.184.115) (Last seen: 2019-11-13)

---

## IV. Key Threats Identified

The dataset was analyzed across all severity tiers:

### Critical & High Severity
*   **None Identified:** No malicious files, malware samples, command-and-control (C2) domains, or high-risk indicators were detected in the target infrastructure.

### Medium & Low Severity
*   **Infrastructure Configuration Risks (Informational/Low):** Potential risk regarding domain hygiene and legacy asset exposures (e.g., [oldserver.dreeam.ac.uk](https://www.virustotal.com/gui/domain/oldserver.dreeam.ac.uk) and [server2025.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server2025.dreeam.ac.uk)). Outdated server instances can become vulnerable to exploit chains if unmaintained.

---

## V. Undetected/Benign Observations

All contacted URLs and downloadable files tied to [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk) returned completely benign security scores (0 flags).

### Analyzed Benign Assets & Documents
1. **[https://icebookings.dreeam.ac.uk/](https://www.virustotal.com/gui/url/10301c4098c9317e01ad6295830bc82163b7dcc5359ec0d635249c5cbe806b77)**
   * **Verdict:** 0/97 malicious
   * **Purpose:** Web portal for internal course or room booking management.
2. **[https://dreeam.ac.uk/sites/default/files/awp/download/2021-06/Traumatic%20Brain%20Injury%20-%20Dr%20Gerrans.pdf](https://www.virustotal.com/gui/url/11510c0745de1b3be62671fae98d3db5dfb703a7847bf8353a36943c64704668)**
   * **Verdict:** 0/93 malicious
   * **Purpose:** Legitimate medical educational presentation on Traumatic Brain Injury.
3. **[https://dreeam.ac.uk/sites/default/files/awp/download/2021-06/CP3%20lecture%20diabetes%20part%202.pdf](https://www.virustotal.com/gui/url/d22bf66b6b1833d2f767de5a864e3162dfc8a45220e2aeb16074ef97ad2fed1f)**
   * **Verdict:** 0/93 malicious
   * **Purpose:** Legitimate educational lecture material on Diabetes treatment.
4. **[https://dreeam.ac.uk/sites/default/files/downloadable-files/Regional%20Anaesthesia%20March%202022%20-%20Timetable.pdf](https://www.virustotal.com/gui/url/57bed6f36389c51850500e84159ffee50c3a864bcc16fa507b1fc8c9ee52e25d)**
   * **Verdict:** 0/93 malicious
   * **Purpose:** Administrative schedule/timetable for regional anaesthesia courses.

### Discovered Subdomains List
The following subdomains were identified during structural enumeration and are active or historical components of the domain's ecosystem:
* [webdisk.dreeam.ac.uk](https://www.virustotal.com/gui/domain/webdisk.dreeam.ac.uk)
* [server2025.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server2025.dreeam.ac.uk)
* [oldserver.dreeam.ac.uk](https://www.virustotal.com/gui/domain/oldserver.dreeam.ac.uk)
* [ecloud-live.dreeam.ac.uk](https://www.virustotal.com/gui/domain/ecloud-live.dreeam.ac.uk)
* [hepatologybookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/hepatologybookings.dreeam.ac.uk)
* [nuhfrcbooking.dreeam.ac.uk](https://www.virustotal.com/gui/domain/nuhfrcbooking.dreeam.ac.uk)
* [qualityimprovement.dreeam.ac.uk](https://www.virustotal.com/gui/domain/qualityimprovement.dreeam.ac.uk)
* [ribookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/ribookings.dreeam.ac.uk)
* [resusbookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/resusbookings.dreeam.ac.uk)
* [neptunebookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/neptunebookings.dreeam.ac.uk)
* [nhccbookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/nhccbookings.dreeam.ac.uk)
* [server.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server.dreeam.ac.uk)
* [nipt.dreeam.ac.uk](https://www.virustotal.com/gui/domain/nipt.dreeam.ac.uk)
* [fabookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/fabookings.dreeam.ac.uk)
* [tnabookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/tnabookings.dreeam.ac.uk)

**Conclusion:** The infrastructure of [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk) is currently assessed as benign. Standard security monitoring and attack surface management practices are recommended to maintain domain integrity.

---

## Target (DOMAIN): [dreeam.ac.uk](https://www.virustotal.com/gui/domain/dreeam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://icebookings.dreeam.ac.uk/](https://www.virustotal.com/gui/url/10301c4098c9317e01ad6295830bc82163b7dcc5359ec0d635249c5cbe806b77) *(Verdict: 0/97 malicious)*
  - [https://dreeam.ac.uk/sites/default/files/awp/download/2021-06/Traumatic%20Brain%20Injury%20-%20Dr%20Gerrans.pdf](https://www.virustotal.com/gui/url/11510c0745de1b3be62671fae98d3db5dfb703a7847bf8353a36943c64704668) *(Verdict: 0/93 malicious)*
  - [https://dreeam.ac.uk/sites/default/files/awp/download/2021-06/CP3%20lecture%20diabetes%20part%202.pdf](https://www.virustotal.com/gui/url/d22bf66b6b1833d2f767de5a864e3162dfc8a45220e2aeb16074ef97ad2fed1f) *(Verdict: 0/93 malicious)*
  - [https://dreeam.ac.uk/sites/default/files/downloadable-files/Regional%20Anaesthesia%20March%202022%20-%20Timetable.pdf](https://www.virustotal.com/gui/url/57bed6f36389c51850500e84159ffee50c3a864bcc16fa507b1fc8c9ee52e25d) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [176.124.54.70](https://www.virustotal.com/gui/ip-address/176.124.54.70) *(Date: 2025-08-15)*
  - [185.181.198.240](https://www.virustotal.com/gui/ip-address/185.181.198.240) *(Date: 2021-01-25)*
  - [80.244.184.115](https://www.virustotal.com/gui/ip-address/80.244.184.115) *(Date: 2019-11-13)*
- **Subdomains**:
  - [webdisk.dreeam.ac.uk](https://www.virustotal.com/gui/domain/webdisk.dreeam.ac.uk)
  - [server2025.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server2025.dreeam.ac.uk)
  - [oldserver.dreeam.ac.uk](https://www.virustotal.com/gui/domain/oldserver.dreeam.ac.uk)
  - [ecloud-live.dreeam.ac.uk](https://www.virustotal.com/gui/domain/ecloud-live.dreeam.ac.uk)
  - [hepatologybookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/hepatologybookings.dreeam.ac.uk)
  - [nuhfrcbooking.dreeam.ac.uk](https://www.virustotal.com/gui/domain/nuhfrcbooking.dreeam.ac.uk)
  - [qualityimprovement.dreeam.ac.uk](https://www.virustotal.com/gui/domain/qualityimprovement.dreeam.ac.uk)
  - [ribookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/ribookings.dreeam.ac.uk)
  - [resusbookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/resusbookings.dreeam.ac.uk)
  - [neptunebookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/neptunebookings.dreeam.ac.uk)
  - [nhccbookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/nhccbookings.dreeam.ac.uk)
  - [server.dreeam.ac.uk](https://www.virustotal.com/gui/domain/server.dreeam.ac.uk)
  - [nipt.dreeam.ac.uk](https://www.virustotal.com/gui/domain/nipt.dreeam.ac.uk)
  - [fabookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/fabookings.dreeam.ac.uk)
  - [tnabookings.dreeam.ac.uk](https://www.virustotal.com/gui/domain/tnabookings.dreeam.ac.uk)
---