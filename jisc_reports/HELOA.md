# GTI Analysis Report
Generated on: 2026-07-31 13:08:50


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

**Target Domain:** [heloa.ac.uk](https://www.virustotal.com/gui/domain/heloa.ac.uk)  
**Report Date:** 2026-07-31  
**Analyst Role:** Senior Cyber Threat Intelligence Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the domain [heloa.ac.uk](https://www.virustotal.com/gui/domain/heloa.ac.uk), an educational domain associated with the Higher Education Liaison Officers Association in the United Kingdom. Aggregated multi-engine scanning and telemetry data indicate a **BENIGN / UNDETECTED** overall security posture with a severity rating of **NONE**. Out of 91 security vendors evaluated in VirusTotal/GTI, 0 vendors flagged the primary domain or its sub-components as malicious.

Analysis of connected web infrastructure, subdomains, historical IP address resolutions, and hosted artifacts (such as PDF documents within WordPress directories) confirmed no direct malicious indicators, command-and-control (C2) activity, or active exploitation. The domain's associated subdomains conform strictly to standard operational IT architecture (mail, webmail, FTP, member portals, and DNS services).

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No tracked Threat Actors (such as APT groups, cybercrime syndicates, or initial access brokers) were identified in correlation with [heloa.ac.uk](https://www.virustotal.com/gui/domain/heloa.ac.uk) or its resolved endpoints within the provided dataset.

### Campaign Analysis
There are no active or historic threat campaigns attributed to this infrastructure. 

**Contextual Strategic Threat Intelligence Note:** While no malicious activity is currently observed, UK academic and higher education association domains (`.ac.uk`) are historically targeted by credential-harvesting campaigns and spear-phishing operators seeking access to academic research, membership databases, or institutional internal networks. Continuous monitoring of subdomains such as [members.heloa.ac.uk](https://www.virustotal.com/gui/domain/members.heloa.ac.uk) and [webmail.heloa.ac.uk](https://www.virustotal.com/gui/domain/webmail.heloa.ac.uk) is recommended to prevent localized phishing targeting higher education personnel.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **CMS Hardening:** The domain hosts content within a WordPress framework (evident via the URI structure in [https://heloa.ac.uk/wp-content/uploads/4.5-Using-Theory-of-Change-presentation.pdf](https://www.virustotal.com/gui/url/b830cdee91f75e9e0bdfb8e7effb2bde4d1f77a8c113afd1581b670adb6629b9)). Ensure all core CMS software, plugins, and themes are regularly updated to prevent unauthorized web-shell uploads.
2. **Email Authentication Controls:** Enforce strict SPF, DKIM, and DMARC (`p=reject`) policies across [mail.heloa.ac.uk](https://www.virustotal.com/gui/domain/mail.heloa.ac.uk) and [webmail.heloa.ac.uk](https://www.virustotal.com/gui/domain/webmail.heloa.ac.uk) to prevent domain spoofing in phishing campaigns.
3. **Passive DNS Monitoring:** Periodically audit DNS changes on subdomains like [ftp.heloa.ac.uk](https://www.virustotal.com/gui/domain/ftp.heloa.ac.uk) and [ns.heloa.ac.uk](https://www.virustotal.com/gui/domain/ns.heloa.ac.uk) to detect unauthorized zone transfers or sub-domain takeover attempts.

### Draft YARA Detection Rule
Although no malicious payloads were identified in this dataset, the following YARA rule serves as a threat hunting template to detect suspicious execution patterns or embedded JavaScript within PDF uploads originating from academic WordPress media directories.

```yara
rule Suspicious_Academic_PDF_Upload {
    meta:
        description = "Detects potentially malicious PDF files uploaded via WordPress media pathways containing auto-execution scripts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        target_domain = "heloa.ac.uk"
        severity = "Medium"
    strings:
        $pdf_header = "%PDF-"
        $wp_path = "wp-content/uploads" ascii wide
        $js1 = "/JavaScript" ascii wide
        $js2 = "/JS" ascii wide
        $action = "/OpenAction" ascii wide
    condition:
        $pdf_header at 0 and $wp_path and ($action or ($js1 or $js2))
}
```

### Network Blocklist Candidates
*Note: Because all indicators currently hold a 0/91 vendor malicious detection score, strict active blocking at the perimeter firewalls is **not recommended** to avoid business disruption. The following infrastructure should instead be added to **passive watchlists/SIEM monitoring** for anomaly detection:*

* **Domains & Subdomains to Monitor:**
  * [heloa.ac.uk](https://www.virustotal.com/gui/domain/heloa.ac.uk)
  * [www.heloa.ac.uk](https://www.virustotal.com/gui/domain/www.heloa.ac.uk)
  * [members.heloa.ac.uk](https://www.virustotal.com/gui/domain/members.heloa.ac.uk)
  * [mail.heloa.ac.uk](https://www.virustotal.com/gui/domain/mail.heloa.ac.uk)
  * [webmail.heloa.ac.uk](https://www.virustotal.com/gui/domain/webmail.heloa.ac.uk)
  * [ftp.heloa.ac.uk](https://www.virustotal.com/gui/domain/ftp.heloa.ac.uk)
  * [ns.heloa.ac.uk](https://www.virustotal.com/gui/domain/ns.heloa.ac.uk)
* **Historical IP Addresses to Monitor:**
  * [185.215.37.116](https://www.virustotal.com/gui/ip-address/185.215.37.116) (Historical resolution: 2019-12-10)
  * [62.249.245.57](https://www.virustotal.com/gui/ip-address/62.249.245.57) (Historical resolution: 2019-02-19)

---

## IV. Key Threats Identified

### Critical / High / Medium Severity Threats
* **None Identified:** Analysis of vendor engines confirms zero critical, high, or medium malicious threats associated with the target infrastructure.

### Low / Informational Risk Observations
* **CMS Media Exposure:**  
  * **Resource:** [https://heloa.ac.uk/wp-content/uploads/4.5-Using-Theory-of-Change-presentation.pdf](https://www.virustotal.com/gui/url/b830cdee91f75e9e0bdfb8e7effb2bde4d1f77a8c113afd1581b670adb6629b9)  
  * **Verdict:** 0/95 security vendors flagged this document URL.  
  * **Risk Context:** The presence of publicly accessible upload directories (`/wp-content/uploads/`) is standard for WordPress, but unmonitored upload endpoints can become targets for malicious file placement (e.g., SEO spam, web shells, or malware staging) if file-type restriction mechanisms fail.

---

## V. Undetected/Benign Observations

Deep-dive evaluation of benign components associated with [heloa.ac.uk](https://www.virustotal.com/gui/domain/heloa.ac.uk):

### Web URLs
1. [http://www.heloa.ac.uk/](https://www.virustotal.com/gui/url/b0ab1da29997e8ad734d780ef786d1e22bde4e622b72c32b45f73602297b117d)
   * **Verdict:** 0/91 vendor detections (Clean/Undetected). Unencrypted web entry point.
2. [https://www.heloa.ac.uk/](https://www.virustotal.com/gui/url/6d3a3c93f0ba3d30bee91c794580bfa8e3c488f6344093ca16aa4d1376c7c7d5)
   * **Verdict:** 0/94 vendor detections (Clean/Undetected). Primary encrypted HTTPS web entry point.
3. [https://heloa.ac.uk/wp-content/uploads/4.5-Using-Theory-of-Change-presentation.pdf](https://www.virustotal.com/gui/url/b830cdee91f75e9e0bdfb8e7effb2bde4d1f77a8c113afd1581b670adb6629b9)
   * **Verdict:** 0/95 vendor detections (Clean/Undetected). Legitimately hosted academic presentation PDF artifact.

### Subdomain Infrastructure
The subdomains discovered represent standard organizational networking components:
* **DNS Resolution:** [ns.heloa.ac.uk](https://www.virustotal.com/gui/domain/ns.heloa.ac.uk) serves authoritative name resolution services.
* **Mail Communications:** [mail.heloa.ac.uk](https://www.virustotal.com/gui/domain/mail.heloa.ac.uk) and [webmail.heloa.ac.uk](https://www.virustotal.com/gui/domain/webmail.heloa.ac.uk) handle organization email routing and web-based client interface.
* **File Transfer Services:** [ftp.heloa.ac.uk](https://www.virustotal.com/gui/domain/ftp.heloa.ac.uk) configured for legacy file management operations.
* **Authentication / User Access:** [members.heloa.ac.uk](https://www.virustotal.com/gui/domain/members.heloa.ac.uk) hosts member authentication functionality.
* **Web Serving:** [www.heloa.ac.uk](https://www.virustotal.com/gui/domain/www.heloa.ac.uk) primary web host routing.

### IP Infrastructure History
Historical passive DNS resolutions indicate hosting migration over time:
* [185.215.37.116](https://www.virustotal.com/gui/ip-address/185.215.37.116) (Observed 2019-12-10): Clean historical infrastructure host.
* [62.249.245.57](https://www.virustotal.com/gui/ip-address/62.249.245.57) (Observed 2019-02-19): Clean historical infrastructure host.

---

## Target (DOMAIN): [heloa.ac.uk](https://www.virustotal.com/gui/domain/heloa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.heloa.ac.uk/](https://www.virustotal.com/gui/url/b0ab1da29997e8ad734d780ef786d1e22bde4e622b72c32b45f73602297b117d) *(Verdict: 0/91 malicious)*
  - [https://www.heloa.ac.uk/](https://www.virustotal.com/gui/url/6d3a3c93f0ba3d30bee91c794580bfa8e3c488f6344093ca16aa4d1376c7c7d5) *(Verdict: 0/94 malicious)*
  - [https://heloa.ac.uk/wp-content/uploads/4.5-Using-Theory-of-Change-presentation.pdf](https://www.virustotal.com/gui/url/b830cdee91f75e9e0bdfb8e7effb2bde4d1f77a8c113afd1581b670adb6629b9) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [185.215.37.116](https://www.virustotal.com/gui/ip-address/185.215.37.116) *(Date: 2019-12-10)*
  - [62.249.245.57](https://www.virustotal.com/gui/ip-address/62.249.245.57) *(Date: 2019-02-19)*
- **Subdomains**:
  - [ns.heloa.ac.uk](https://www.virustotal.com/gui/domain/ns.heloa.ac.uk)
  - [mail.heloa.ac.uk](https://www.virustotal.com/gui/domain/mail.heloa.ac.uk)
  - [ftp.heloa.ac.uk](https://www.virustotal.com/gui/domain/ftp.heloa.ac.uk)
  - [members.heloa.ac.uk](https://www.virustotal.com/gui/domain/members.heloa.ac.uk)
  - [webmail.heloa.ac.uk](https://www.virustotal.com/gui/domain/webmail.heloa.ac.uk)
  - [www.heloa.ac.uk](https://www.virustotal.com/gui/domain/www.heloa.ac.uk)
---