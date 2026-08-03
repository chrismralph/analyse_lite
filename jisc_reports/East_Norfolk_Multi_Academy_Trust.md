# GTI Analysis Report
Generated on: 2026-07-31 13:03:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Focus Targets:** [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk), [enmat.ac.uk](https://www.virustotal.com/gui/domain/enmat.ac.uk), [enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf.ac.uk), and [ensfc.ac.uk](https://www.virustotal.com/gui/domain/ensfc.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across the digital infrastructure footprint associated with East Norfolk Sixth Form College and the East Norfolk Multi-Academy Trust (ENMAT). The primary domains analyzed include [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk), [enmat.ac.uk](https://www.virustotal.com/gui/domain/enmat.ac.uk), [enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf.ac.uk), and [ensfc.ac.uk](https://www.virustotal.com/gui/domain/ensfc.ac.uk).

Across all targeted web assets, vendor consensus across 91–97 security engines resulted in an aggregate **UNDETECTED** verdict with a severity rating of **NONE**. No active malicious payloads, host compromised indicators, active command-and-control (C2) nodes, or reputation flags were associated with these assets in current threat telemetry. 

The evaluation reveals an extensive academic infrastructure comprising multiple student portals (Moodle LMS, ProPortal, Learner Hub), administrative interfaces (ProMonitor, RMS, Work Folders), communication servers (SIP, Lync, Webmail), and network routing equipment. While current telemetry shows zero active threats, the public-facing footprint exposes significant operational surfaces that require baseline monitoring and routine defensive hardening against potential credential harvesting and phishing attacks typical of the higher education threat landscape.

---

## II. Threat Actors and Campaigns

### Analysis of Threat Actors
No threat actors were directly observed or attributed to the telemetry analyzed for [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk), [enmat.ac.uk](https://www.virustotal.com/gui/domain/enmat.ac.uk), [enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf.ac.uk), or [ensfc.ac.uk](https://www.virustotal.com/gui/domain/ensfc.ac.uk). 

### Threat Campaign Evaluation
No active or historical malicious campaigns targeting or emanating from these infrastructure assets were identified in the GTI datasets. 

**Threat Landscape Context:**  
While no specific Threat Actor Groups (e.g., initial access brokers or ransomware affiliates targeting the UK education sector) are associated with these assets at present, public-facing single sign-on (SSO) and learning management portals (such as [moodle.ensfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.ensfc.ac.uk) and [learnerhub.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/learnerhub.eastnorfolk.ac.uk)) are frequent targets for opportunistic credential harvesting campaigns. Continued vigilance against typosquatting domains and phishing campaigns targeting staff and students remains critical.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Attack Surface Reduction & Access Control**:
   - Audit and restrict public access to administrative subdomains such as [enorf-router.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/enorf-router.eastnorfolk.ac.uk), [enorf-router.enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf-router.enorf.ac.uk), and [gateway.ensfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.ensfc.ac.uk). Ensure router and gateway interfaces are reachable exclusively via internal VPN or IP-whitelisted management subnets.
   - Enforce Multi-Factor Authentication (MFA) across all remote access points, including [webmail.ensfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ensfc.ac.uk), [portal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/portal.ensfc.ac.uk), and [workfolders.ensfc.ac.uk](https://www.virustotal.com/gui/domain/workfolders.ensfc.ac.uk).

2. **Decommission Legacy Services**:
   - Review legacy communications protocols such as Lync and SIP endpoints ([lyncdiscover.enorf.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.enorf.ac.uk), [lyncdiscover.ensfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ensfc.ac.uk), [sip.enorf.ac.uk](https://www.virustotal.com/gui/domain/sip.enorf.ac.uk)). Decommission endpoints that are no longer actively maintained to reduce the perimeter attack surface.

3. **Subdomain Hygiene for Staging & Development**:
   - Ensure development and test domains like [test.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/test.eastnorfolk.ac.uk), [testing.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/testing.eastnorfolk.ac.uk), [testing.enorf.ac.uk](https://www.virustotal.com/gui/domain/testing.enorf.ac.uk), and [testing.ensfc.ac.uk](https://www.virustotal.com/gui/domain/testing.ensfc.ac.uk) are protected behind authentication, do not index sensitive user data, and are segregated from production environments.

### Proactive Detection Artifacts (Draft YARA Rule)

Although no malicious files were observed in this dataset, the following YARA rule is crafted to proactively hunt for phishing artifacts targeting educational portals (e.g., Moodle, ProPortal, and LearnerHub impersonation attempts).

```yara
rule ThreatIntel_Educational_Portal_Phishing_Hunter {
    meta:
        description = "Proactive rule hunting for spoofed login portals targeting educational infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "Internal Threat Intelligence Baseline"
    strings:
        $p1 = "learnerhub" ascii wide nocase
        $p2 = "promonitor" ascii wide nocase
        $p3 = "proportal" ascii wide nocase
        $p4 = "moodle" ascii wide nocase

        $f1 = "type=\"password\"" ascii wide nocase
        $f2 = "action=\"http" ascii wide nocase
        $f3 = "login_submit" ascii wide nocase
    condition:
        1 of ($p*) and 2 of ($f*)
}
```

### Network Blocklist Candidates

Currently, **no network indicators (IPs or domains) qualify for active blocking** as all analyzed domains and related infrastructure show a clean security record (0 detection engines flagging). 

For historical baseline monitoring:
- **Historical IP Resolution:** [193.62.43.205](https://www.virustotal.com/gui/ip-address/193.62.43.205) (JANET Academic Infrastructure / East Norfolk Sixth Form College). *Action: Maintain on Allowlist/Internal Monitoring.*

---

## IV. Key Threats Identified

The infrastructure was analyzed and categorized by severity based on vendor analysis and risk scoring.

| Threat Severity | Identified Targets / Files | Verdict & Threat Analysis |
| :--- | :--- | :--- |
| **CRITICAL** | *None* | No critical security risks or active malware payloads detected. |
| **HIGH** | *None* | No high-severity vulnerabilities or malicious C2 channels identified. |
| **MEDIUM** | *None* | No medium-risk malware or suspicious software observed. |
| **LOW** | *None* | No low-risk adware, PUA, or suspicious scripts detected. |
| **INFORMATIONAL / NONE** | [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk)<br>[enmat.ac.uk](https://www.virustotal.com/gui/domain/enmat.ac.uk)<br>[enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf.ac.uk)<br>[ensfc.ac.uk](https://www.virustotal.com/gui/domain/ensfc.ac.uk) | **0/91 Security Engines Flagged (UNDETECTED).** Fully legitimate educational domains and subdomains representing benign academic web services, portal infrastructure, and network routers. |

---

## V. Undetected / Benign Observations

All infrastructure assets evaluated in this dataset returned clean verdicts. Below is an analytical breakdown of these verified benign assets and their operational purpose within the institutional infrastructure:

### 1. Primary Academic Domains & Web Endpoints
- [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk) (0/91 Engines) – Primary web portal for East Norfolk Sixth Form College. Associated benign web endpoints include [https://www.eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/18b982df7e7ec01e6a72e4a4129c0df9e2fa580ea32a02454e9ea3a390526f64) and [http://eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/f3dae4db3433f5385c7fbe2a6534f1810f35ca36980a745932e09a0744f28387). Resolves historically to [193.62.43.205](https://www.virustotal.com/gui/ip-address/193.62.43.205) on the JANET network.
- [enmat.ac.uk](https://www.virustotal.com/gui/domain/enmat.ac.uk) (0/91 Engines) – Domain for the East Norfolk Multi-Academy Trust, including [http://enmat.ac.uk/](https://www.virustotal.com/gui/url/146c83a89f790343cc58029eb6bdb5a433ebe2809e306e0d043a06068967783d) and subdomain [www.enmat.ac.uk](https://www.virustotal.com/gui/domain/www.enmat.ac.uk).
- [enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf.ac.uk) (0/91 Engines) – Alias/administrative domain for college infrastructure operations.
- [ensfc.ac.uk](https://www.virustotal.com/gui/domain/ensfc.ac.uk) (0/91 Engines) – Secondary legacy/administrative domain for East Norfolk Sixth Form College.

### 2. Student & Parent Portals
- **Learner Hub Assets**: [https://learnerhub.eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/ddbd9035c79b119f05da4189c5907090fd8e33beab6f50532d553622370fdf50), [learnerhub.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/learnerhub.eastnorfolk.ac.uk), and API service [learnerhubapi.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/learnerhubapi.eastnorfolk.ac.uk).
- **Moodle Learning Management Systems**: [moodle.enorf.ac.uk](https://www.virustotal.com/gui/domain/moodle.enorf.ac.uk) and [moodle.ensfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.ensfc.ac.uk).
- **ProPortal / Parent Portals**: [proportal.enorf.ac.uk](https://www.virustotal.com/gui/domain/proportal.enorf.ac.uk), [proportal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.ensfc.ac.uk), [parents.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/parents.eastnorfolk.ac.uk), [parents.enorf.ac.uk](https://www.virustotal.com/gui/domain/parents.enorf.ac.uk), and [parentportal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.ensfc.ac.uk).
- **Student Services & Payment Systems**: [students.enorf.ac.uk](https://www.virustotal.com/gui/domain/students.enorf.ac.uk), [hub.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/hub.eastnorfolk.ac.uk), [ipay.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/ipay.eastnorfolk.ac.uk), [results.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/results.eastnorfolk.ac.uk), and [coastalballers.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/coastalballers.eastnorfolk.ac.uk).

### 3. Administrative, Communications & Infrastructure Systems
- **ProMonitor & RMS**: [https://promonitor.eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/0c532d48bd13cb336b2a262ab022ebac472f2d1d3dc7eed93eff607440bbb4de), [promonitor.enorf.ac.uk](https://www.virustotal.com/gui/domain/promonitor.enorf.ac.uk), [promonitor.ensfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ensfc.ac.uk), and [rms.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/rms.eastnorfolk.ac.uk).
- **General Portals & Remote Access**: [portal.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/portal.eastnorfolk.ac.uk), [portal.enorf.ac.uk](https://www.virustotal.com/gui/domain/portal.enorf.ac.uk), [portal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/portal.ensfc.ac.uk), [ssl.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/ssl.eastnorfolk.ac.uk), [ssl.enorf.ac.uk](https://www.virustotal.com/gui/domain/ssl.enorf.ac.uk), [ssl.ensfc.ac.uk](https://www.virustotal.com/gui/domain/ssl.ensfc.ac.uk), [sa.enorf.ac.uk](https://www.virustotal.com/gui/domain/sa.enorf.ac.uk), [webapps.enorf.ac.uk](https://www.virustotal.com/gui/domain/webapps.enorf.ac.uk), [sharepoint.ensfc.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.ensfc.ac.uk), and [workfolders.ensfc.ac.uk](https://www.virustotal.com/gui/domain/workfolders.ensfc.ac.uk).
- **Mail & Enterprise Communications**: [webmail.ensfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ensfc.ac.uk), [mail.ensfc.ac.uk](https://www.virustotal.com/gui/domain/mail.ensfc.ac.uk), [meet.ensfc.ac.uk](https://www.virustotal.com/gui/domain/meet.ensfc.ac.uk), [dialin.enorf.ac.uk](https://www.virustotal.com/gui/domain/dialin.enorf.ac.uk), [sip.enorf.ac.uk](https://www.virustotal.com/gui/domain/sip.enorf.ac.uk), [sip.ensfc.ac.uk](https://www.virustotal.com/gui/domain/sip.ensfc.ac.uk), [lyncdiscover.enorf.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.enorf.ac.uk), and [lyncdiscover.ensfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ensfc.ac.uk).
- **Routers, Gateways & Test Nodes**: [enorf-router.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/enorf-router.eastnorfolk.ac.uk), [enorf-router.enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf-router.enorf.ac.uk), [gateway.enorf.ac.uk](https://www.virustotal.com/gui/domain/gateway.enorf.ac.uk), [gateway.ensfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.ensfc.ac.uk), [test.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/test.eastnorfolk.ac.uk), [testing.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/testing.eastnorfolk.ac.uk), [testing.enorf.ac.uk](https://www.virustotal.com/gui/domain/testing.enorf.ac.uk), [testing.ensfc.ac.uk](https://www.virustotal.com/gui/domain/testing.ensfc.ac.uk), and [events.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/events.eastnorfolk.ac.uk).

**Conclusion:**  
All evaluated infrastructure is benign and serves standard educational, administrative, and networking operations. Continued periodic external scanning and perimeter security hardening are recommended to maintain this risk profile.

---

## Target (DOMAIN): [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/18b982df7e7ec01e6a72e4a4129c0df9e2fa580ea32a02454e9ea3a390526f64) *(Verdict: 0/92 malicious)*
  - [https://learnerhub.eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/ddbd9035c79b119f05da4189c5907090fd8e33beab6f50532d553622370fdf50) *(Verdict: 0/92 malicious)*
  - [https://promonitor.eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/0c532d48bd13cb336b2a262ab022ebac472f2d1d3dc7eed93eff607440bbb4de) *(Verdict: 0/97 malicious)*
  - [http://eastnorfolk.ac.uk/](https://www.virustotal.com/gui/url/f3dae4db3433f5385c7fbe2a6534f1810f35ca36980a745932e09a0744f28387) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [193.62.43.205](https://www.virustotal.com/gui/ip-address/193.62.43.205) *(Date: 2014-04-30)*
- **Subdomains**:
  - [coastalballers.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/coastalballers.eastnorfolk.ac.uk)
  - [events.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/events.eastnorfolk.ac.uk)
  - [hub.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/hub.eastnorfolk.ac.uk)
  - [ipay.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/ipay.eastnorfolk.ac.uk)
  - [learnerhub.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/learnerhub.eastnorfolk.ac.uk)
  - [learnerhubapi.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/learnerhubapi.eastnorfolk.ac.uk)
  - [results.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/results.eastnorfolk.ac.uk)
  - [eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/eastnorfolk.ac.uk)
  - [test.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/test.eastnorfolk.ac.uk)
  - [ssl.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/ssl.eastnorfolk.ac.uk)
  - [enorf-router.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/enorf-router.eastnorfolk.ac.uk)
  - [portal.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/portal.eastnorfolk.ac.uk)
  - [testing.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/testing.eastnorfolk.ac.uk)
  - [rms.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/rms.eastnorfolk.ac.uk)
  - [parents.eastnorfolk.ac.uk](https://www.virustotal.com/gui/domain/parents.eastnorfolk.ac.uk)
---
## Target (DOMAIN): [enmat.ac.uk](https://www.virustotal.com/gui/domain/enmat.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://enmat.ac.uk/](https://www.virustotal.com/gui/url/146c83a89f790343cc58029eb6bdb5a433ebe2809e306e0d043a06068967783d) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [www.enmat.ac.uk](https://www.virustotal.com/gui/domain/www.enmat.ac.uk)
---
## Target (DOMAIN): [enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [ssl.enorf.ac.uk](https://www.virustotal.com/gui/domain/ssl.enorf.ac.uk)
  - [gateway.enorf.ac.uk](https://www.virustotal.com/gui/domain/gateway.enorf.ac.uk)
  - [enorf-router.enorf.ac.uk](https://www.virustotal.com/gui/domain/enorf-router.enorf.ac.uk)
  - [lyncdiscover.enorf.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.enorf.ac.uk)
  - [portal.enorf.ac.uk](https://www.virustotal.com/gui/domain/portal.enorf.ac.uk)
  - [students.enorf.ac.uk](https://www.virustotal.com/gui/domain/students.enorf.ac.uk)
  - [moodle.enorf.ac.uk](https://www.virustotal.com/gui/domain/moodle.enorf.ac.uk)
  - [promonitor.enorf.ac.uk](https://www.virustotal.com/gui/domain/promonitor.enorf.ac.uk)
  - [sa.enorf.ac.uk](https://www.virustotal.com/gui/domain/sa.enorf.ac.uk)
  - [proportal.enorf.ac.uk](https://www.virustotal.com/gui/domain/proportal.enorf.ac.uk)
  - [webapps.enorf.ac.uk](https://www.virustotal.com/gui/domain/webapps.enorf.ac.uk)
  - [parents.enorf.ac.uk](https://www.virustotal.com/gui/domain/parents.enorf.ac.uk)
  - [dialin.enorf.ac.uk](https://www.virustotal.com/gui/domain/dialin.enorf.ac.uk)
  - [sip.enorf.ac.uk](https://www.virustotal.com/gui/domain/sip.enorf.ac.uk)
  - [testing.enorf.ac.uk](https://www.virustotal.com/gui/domain/testing.enorf.ac.uk)
---
## Target (DOMAIN): [ensfc.ac.uk](https://www.virustotal.com/gui/domain/ensfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [sharepoint.ensfc.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.ensfc.ac.uk)
  - [ssl.ensfc.ac.uk](https://www.virustotal.com/gui/domain/ssl.ensfc.ac.uk)
  - [sip.ensfc.ac.uk](https://www.virustotal.com/gui/domain/sip.ensfc.ac.uk)
  - [promonitor.ensfc.ac.uk](https://www.virustotal.com/gui/domain/promonitor.ensfc.ac.uk)
  - [testing.ensfc.ac.uk](https://www.virustotal.com/gui/domain/testing.ensfc.ac.uk)
  - [proportal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/proportal.ensfc.ac.uk)
  - [portal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/portal.ensfc.ac.uk)
  - [parentportal.ensfc.ac.uk](https://www.virustotal.com/gui/domain/parentportal.ensfc.ac.uk)
  - [lyncdiscover.ensfc.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.ensfc.ac.uk)
  - [webmail.ensfc.ac.uk](https://www.virustotal.com/gui/domain/webmail.ensfc.ac.uk)
  - [mail.ensfc.ac.uk](https://www.virustotal.com/gui/domain/mail.ensfc.ac.uk)
  - [meet.ensfc.ac.uk](https://www.virustotal.com/gui/domain/meet.ensfc.ac.uk)
  - [workfolders.ensfc.ac.uk](https://www.virustotal.com/gui/domain/workfolders.ensfc.ac.uk)
  - [gateway.ensfc.ac.uk](https://www.virustotal.com/gui/domain/gateway.ensfc.ac.uk)
  - [moodle.ensfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.ensfc.ac.uk)
---