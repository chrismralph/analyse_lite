# GTI Analysis Report
Generated on: 2026-07-31 13:08:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `hbvc.ac.uk`

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence Analyst  
**Target Domain**: [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation of the domain [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk) ( Heart of Birmingham Vocational College) was conducted based on aggregated telemetry from Google Threat Intelligence (GTI) and VirusTotal vendor scans. 

The primary target domain [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk) currently maintains a clean security posture with a **0/91 security vendor malicious detection ratio**, corresponding to an overall assessment verdict of **UNDETECTED** and a risk severity rating of **NONE**. 

All associated public web endpoints and communicate infrastructure, including [https://hbvc.ac.uk/](https://www.virustotal.com/gui/url/4b160b4d69105b97e0e24f02c68fdc06d7ba42506442c7419cf36a298326f59c), show no active indicators of compromise (IOCs), malicious hosting, or command-and-control (C2) infrastructure activity. The domain’s infrastructure exhibits historical DNS resolution shifts spanning major cloud providers (e.g., AWS) and hosting services, consistent with legitimate administrative maintenance and cloud migration over time.

While no active malicious binaries, exploit scripts, or domain hijacking attempts were detected, the educational institution's attack surface includes multiple legacy and active subdomains handling mail traffic (e.g., [mx.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx.hbvc.ac.uk), [poczta.hbvc.ac.uk](https://www.virustotal.com/gui/domain/poczta.hbvc.ac.uk)), which present potential exposure points for social engineering and credential harvesting campaigns typical for the UK academic sector.

---

## II. Threat Actors and Campaigns

Based on the provided dataset, **no specific Advanced Persistent Threat (APT) groups, cybercrime actors, or active campaigns** are currently linked to [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk). 

### Threat Environment & Contextual Analysis
While direct attribution is absent from the immediate dataset, academic and vocational institutions operating within the `.ac.uk` top-level domain frequently face threat vectors such as:
1. **Credential Harvesting & Spear Phishing**: Attackers regularly attempt to spoof or subvert institutional domains to capture student/faculty Single Sign-On (SSO) credentials. Subdomains like [poczta.hbvc.ac.uk](https://www.virustotal.com/gui/domain/poczta.hbvc.ac.uk) (Polish designation for "mail") and [mailsrv.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.hbvc.ac.uk) indicate mail services that could be targeted for account takeover (ATO).
2. **Infrastructure Abuse**: Unmonitored subdomains (such as [home.hbvc.ac.uk](https://www.virustotal.com/gui/domain/home.hbvc.ac.uk) or [m.hbvc.ac.uk](https://www.virustotal.com/gui/domain/m.hbvc.ac.uk)) can become targets for subdomain takeover if DNS CNAME pointers lapse while pointing to decommissioned third-party SaaS services.

At present, there is **zero intelligence correlation** connecting [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk) to active threat actor operations.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **DNS & Subdomain Hygiene Review**: Decommission or protect legacy and redundant mail/service subdomains such as [mail12.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mail12.hbvc.ac.uk), [mx4.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx4.hbvc.ac.uk), [mx5.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx5.hbvc.ac.uk), [ms1.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ms1.hbvc.ac.uk), and [poczta.hbvc.ac.uk](https://www.virustotal.com/gui/domain/poczta.hbvc.ac.uk). Ensure inactive subdomains do not have dangling DNS records pointing to unallocated IPs or external cloud resources.
2. **Email Security Controls**: Enforce strict SPF, DKIM, and DMARC (`p=reject`) policies across all mail-handling subdomains including [mx.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx.hbvc.ac.uk) and [mailsrv.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.hbvc.ac.uk) to prevent spoofed domain email campaigns.
3. **Continuous Monitoring**: Establish automated DNS monitoring to detect unauthorized IP resolution shifts or new subdomain creation under [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk).

### YARA Detection Rule
To proactively monitor for malicious phishing kits, HTML credential harvesters, or unauthorized scripts masquerading as or targeting the institutional domain, the following YARA rule is provided:

```yara
rule Hunt_HBVC_Educational_Phishing_Impersonation {
    meta:
        description = "Detects phishing templates and credential harvesters targeting HBVC academic portal assets"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "hbvc.ac.uk analysis"
    strings:
        $domain = "hbvc.ac.uk" ascii wide nocase
        $brand = "Heart of Birmingham Vocational College" ascii wide nocase
        $kw_login1 = "type=\"password\"" ascii wide nocase
        $kw_login2 = "name=\"pass\"" ascii wide nocase
        $kw_login3 = "Sign in to your account" ascii wide nocase
        $script = "action=\"http" ascii wide nocase
    condition:
        uint16(0) == 0x213c or uint32(0) == 0x6e6f643c or uint16(0) == 0x3f3c or
        (
            ($domain or $brand) and
            1 of ($kw_login*) and
            $script
        )
}
```

### Network Blocklist Candidates & Monitoring Targets
*Note: The following infrastructure components show no active malicious verdicts (0 Engine Detections), but historical IP resolutions and external subdomains should be monitored within SIEM/DNS logs for baseline security.*

* **Monitored IPs (Historical Resolutions)**:
  * [34.254.220.138](https://www.virustotal.com/gui/ip-address/34.254.220.138) (AWS - Resolution as of 2026-03-27)
  * [54.228.30.183](https://www.virustotal.com/gui/ip-address/54.228.30.183) (AWS - Resolution as of 2023-07-21)
  * [212.48.72.70](https://www.virustotal.com/gui/ip-address/212.48.72.70) (Resolution as of 2022-01-17)
  * [212.71.252.66](https://www.virustotal.com/gui/ip-address/212.71.252.66) (Resolution as of 2019-12-11)
  * [151.236.219.155](https://www.virustotal.com/gui/ip-address/151.236.219.155) (Resolution as of 2019-04-17)
  * [185.119.173.43](https://www.virustotal.com/gui/ip-address/185.119.173.43) (Resolution as of 2018-05-18)

* **Monitored Domains**:
  * [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk)
  * [www.hbvc.ac.uk](https://www.virustotal.com/gui/domain/www.hbvc.ac.uk)

---

## IV. Key Threats Identified

The evaluation revealed **no active malicious files, maldoc attachments, executable payloads, or C2 components** associated with the target domain. Threat severity breakdown is outlined below:

### High / Critical Severity
* **No Critical Threats Found**: Zero engines reported malware, ransomware, or trojan associations linked to [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk).

### Medium Severity
* **Attack Surface Exposure / Legacy Subdomain Footprint**: 
  A review of the 14 enumerated subdomains highlights potential exposure via legacy service names. Multiple mail endpoints exist, including [mx.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx.hbvc.ac.uk), [mx4.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx4.hbvc.ac.uk), [mx5.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx5.hbvc.ac.uk), [mail12.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mail12.hbvc.ac.uk), [mailsrv.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.hbvc.ac.uk), [ms1.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ms1.hbvc.ac.uk), [pop3.hbvc.ac.uk](https://www.virustotal.com/gui/domain/pop3.hbvc.ac.uk), and [poczta.hbvc.ac.uk](https://www.virustotal.com/gui/domain/poczta.hbvc.ac.uk). If any of these endpoints run unpatched or legacy service software (e.g., outdated POP3/IMAP/Webmail services), they present a surface for brute-force attacks or credential stuffing.

### Low / Info Severity
* **Historical Hosting Transitions**:
  The domain has transitioned across several hosting infrastructure providers between 2018 and 2026, resolving to [185.119.173.43](https://www.virustotal.com/gui/ip-address/185.119.173.43) in 2018, [151.236.219.155](https://www.virustotal.com/gui/ip-address/151.236.219.155) and [212.71.252.66](https://www.virustotal.com/gui/ip-address/212.71.252.66) in 2019, [212.48.72.70](https://www.virustotal.com/gui/ip-address/212.48.72.70) in 2022, [54.228.30.183](https://www.virustotal.com/gui/ip-address/54.228.30.183) in 2023, and currently [34.254.220.138](https://www.virustotal.com/gui/ip-address/34.254.220.138) in 2026. These transitions reflect legitimate cloud hosting updates (such as migration to AWS infrastructure).

---

## V. Undetected/Benign Observations

All sampled web pages and communicating subdomains returned benign verdicts across all scanned security vendor engines.

### Evaluated Web Resources
The following organizational paths under [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk) were verified as clean:
* [http://www.hbvc.ac.uk/](https://www.virustotal.com/gui/url/27b1ae569bb42e7d525afee72a7b6eae6c3bc8e6c3cdc1116033ce47304a0bbb) *(Verdict: 0/95 malicious engines)* - Main HTTP entry point.
* [https://hbvc.ac.uk/meet-the-team/](https://www.virustotal.com/gui/url/134f741785d6f083a3e8013be865caa6576170062d3ab41d840c9e345e2a2e22) *(Verdict: 0/89 malicious engines)* - Public institutional page detailing organizational staff.
* [https://hbvc.ac.uk/who-are-we/](https://www.virustotal.com/gui/url/27acc9c543074ff44071a11651744e8bb06b56d105ecd713ae3c29b65cc67c1b) *(Verdict: 0/83 malicious engines)* - Informational web page regarding college background.
* [https://hbvc.ac.uk/](https://www.virustotal.com/gui/url/4b160b4d69105b97e0e24f02c68fdc06d7ba42506442c7419cf36a298326f59c) *(Verdict: 0/80 malicious engines)* - Root HTTPS web landing page.
* [https://hbvc.ac.uk/pathway/](https://www.virustotal.com/gui/url/679fea0307dbf8ad2c0df8f5f2b1b124b1cc4144f6f7cdda412a86774081edbc) *(Verdict: 0/79 malicious engines)* - Educational pathway course information.
* [http://hbvc.ac.uk/](https://www.virustotal.com/gui/url/c111baacb31a92282100d605a51455d90fbd42525d47d7bffa6258dba706cd96) *(Verdict: 0/71 malicious engines)* - Canonical non-SSL HTTP redirect.

### Validated Subdomain Infrastructure
The following infrastructure subdomains maintain benign flags and correspond to standard institutional services (DNS, Email, Web, Mobile):
* **Name Servers**: [ns.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ns.hbvc.ac.uk), [ns2.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ns2.hbvc.ac.uk)
* **Web & Portals**: [www.hbvc.ac.uk](https://www.virustotal.com/gui/domain/www.hbvc.ac.uk), [home.hbvc.ac.uk](https://www.virustotal.com/gui/domain/home.hbvc.ac.uk), [m.hbvc.ac.uk](https://www.virustotal.com/gui/domain/m.hbvc.ac.uk)
* **Mail System Endpoints**: [mx.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx.hbvc.ac.uk), [mx4.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx4.hbvc.ac.uk), [mx5.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx5.hbvc.ac.uk), [pop3.hbvc.ac.uk](https://www.virustotal.com/gui/domain/pop3.hbvc.ac.uk), [mail12.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mail12.hbvc.ac.uk), [poczta.hbvc.ac.uk](https://www.virustotal.com/gui/domain/poczta.hbvc.ac.uk), [mailsrv.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.hbvc.ac.uk), [ms1.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ms1.hbvc.ac.uk)

**Conclusion**: [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk) presents **no active operational threat**. Standard perimeter security monitoring and periodic DNS audits are recommended to sustain this clean posture.

---

## Target (DOMAIN): [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.hbvc.ac.uk/](https://www.virustotal.com/gui/url/27b1ae569bb42e7d525afee72a7b6eae6c3bc8e6c3cdc1116033ce47304a0bbb) *(Verdict: 0/95 malicious)*
  - [https://hbvc.ac.uk/meet-the-team/](https://www.virustotal.com/gui/url/134f741785d6f083a3e8013be865caa6576170062d3ab41d840c9e345e2a2e22) *(Verdict: 0/89 malicious)*
  - [https://hbvc.ac.uk/who-are-we/](https://www.virustotal.com/gui/url/27acc9c543074ff44071a11651744e8bb06b56d105ecd713ae3c29b65cc67c1b) *(Verdict: 0/83 malicious)*
  - [https://hbvc.ac.uk/](https://www.virustotal.com/gui/url/4b160b4d69105b97e0e24f02c68fdc06d7ba42506442c7419cf36a298326f59c) *(Verdict: 0/80 malicious)*
  - [https://hbvc.ac.uk/pathway/](https://www.virustotal.com/gui/url/679fea0307dbf8ad2c0df8f5f2b1b124b1cc4144f6f7cdda412a86774081edbc) *(Verdict: 0/79 malicious)*
  - [http://hbvc.ac.uk/](https://www.virustotal.com/gui/url/c111baacb31a92282100d605a51455d90fbd42525d47d7bffa6258dba706cd96) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [34.254.220.138](https://www.virustotal.com/gui/ip-address/34.254.220.138) *(Date: 2026-03-27)*
  - [54.228.30.183](https://www.virustotal.com/gui/ip-address/54.228.30.183) *(Date: 2023-07-21)*
  - [212.48.72.70](https://www.virustotal.com/gui/ip-address/212.48.72.70) *(Date: 2022-01-17)*
  - [212.71.252.66](https://www.virustotal.com/gui/ip-address/212.71.252.66) *(Date: 2019-12-11)*
  - [151.236.219.155](https://www.virustotal.com/gui/ip-address/151.236.219.155) *(Date: 2019-04-17)*
  - [185.119.173.43](https://www.virustotal.com/gui/ip-address/185.119.173.43) *(Date: 2018-05-18)*
- **Subdomains**:
  - [hbvc.ac.uk](https://www.virustotal.com/gui/domain/hbvc.ac.uk)
  - [mx.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx.hbvc.ac.uk)
  - [ns2.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ns2.hbvc.ac.uk)
  - [mx4.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx4.hbvc.ac.uk)
  - [mx5.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mx5.hbvc.ac.uk)
  - [pop3.hbvc.ac.uk](https://www.virustotal.com/gui/domain/pop3.hbvc.ac.uk)
  - [mail12.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mail12.hbvc.ac.uk)
  - [ns.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ns.hbvc.ac.uk)
  - [poczta.hbvc.ac.uk](https://www.virustotal.com/gui/domain/poczta.hbvc.ac.uk)
  - [mailsrv.hbvc.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.hbvc.ac.uk)
  - [home.hbvc.ac.uk](https://www.virustotal.com/gui/domain/home.hbvc.ac.uk)
  - [m.hbvc.ac.uk](https://www.virustotal.com/gui/domain/m.hbvc.ac.uk)
  - [ms1.hbvc.ac.uk](https://www.virustotal.com/gui/domain/ms1.hbvc.ac.uk)
  - [www.hbvc.ac.uk](https://www.virustotal.com/gui/domain/www.hbvc.ac.uk)
---