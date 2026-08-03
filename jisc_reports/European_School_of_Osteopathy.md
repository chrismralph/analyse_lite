# GTI Analysis Report
Generated on: 2026-07-31 13:04:51


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

As of July 31, 2026, a target threat intelligence review was performed on the primary domain **[eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)** using aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI).

The overall security assessment for **[eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)** indicates an **UNDETECTED** status with a security verdict of **0/91** vendor detections and a risk severity rating of **NONE**. Analysis of connected web communications, including **[http://eso.ac.uk/](https://www.virustotal.com/gui/url/a2fa46fcfb27df695729a21be23c5d6493de2af8a774e9f7c47a3178532d52c2)** and **[https://eso.ac.uk/](https://www.virustotal.com/gui/url/51708cbe8c2fc5071d7b0811aaeef38ffb58546da4d55b44f6215ff8acc46337)** (both scoring **0/92** malicious detections), confirms that the root domain and primary HTTP services are currently clean of active malware hosting or malicious redirect behaviors.

An audit of associated domain infrastructure reveals typical academic enterprise subdomains, including Active Directory Federation Services (**[adfs.eso.ac.uk](https://www.virustotal.com/gui/domain/adfs.eso.ac.uk)**), Webmail (**[webmail.eso.ac.uk](https://www.virustotal.com/gui/domain/webmail.eso.ac.uk)**), Autodiscover, FTP, and standard Web hosting. Historical IP resolutions trace continuous infrastructure migration spanning from 2014 through 2020. While no malicious activity is currently observed, key identity and mail endpoints remain high-value targets for external credential harvesting and brute-force campaigns within the higher education sector.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided in the GTI dataset, **no specific Threat Actors or active threat campaigns** are currently mapped directly to **[eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)** or its historical infrastructure.

However, from an intelligence context standpoint, academic domain assets handling single sign-on (SSO) and email infrastructure—such as **[adfs.eso.ac.uk](https://www.virustotal.com/gui/domain/adfs.eso.ac.uk)** and **[webmail.eso.ac.uk](https://www.virustotal.com/gui/domain/webmail.eso.ac.uk)**—frequently attract access brokers and cybercrime actors seeking to harvest credentials for lateral movement into research or educational networks. Security teams should maintain routine logging on these key entry points despite the absence of attributed threat actor IOCs in this dataset.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **SSO and MFA Hardening**: Enforce strict Multi-Factor Authentication (MFA) on public authentication portals, specifically **[adfs.eso.ac.uk](https://www.virustotal.com/gui/domain/adfs.eso.ac.uk)** and **[webmail.eso.ac.uk](https://www.virustotal.com/gui/domain/webmail.eso.ac.uk)**, to mitigate risk from adversary-in-the-middle (AiTM) phishing and brute-force attempts.
2. **Legacy Protocol Review**: Evaluate the necessity of public exposure for **[ftp.eso.ac.uk](https://www.virustotal.com/gui/domain/ftp.eso.ac.uk)**; enforce secure protocol variants (SFTP/FTPS) with strict access controls.
3. **Historical IP Infrastructure Auditing**: Verify that historical IP allocations (e.g., **[85.92.70.141](https://www.virustotal.com/gui/ip-address/85.92.70.141)**, **[139.162.220.150](https://www.virustotal.com/gui/ip-address/139.162.220.150)**) are no longer serving stale DNS records or susceptible to dangling CNAME / subdomain takeover risks.

### Proactive YARA Detection Rule
The following YARA rule is provided to detect potential phishing pages, credential harvest templates, or unauthorized scripts referencing the domain's key authentication assets:

```yara
rule Proactive_Domain_Phishing_ESO {
    meta:
        description = "Detects files or HTML templates referencing target enterprise authentication infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
    strings:
        $domain = "eso.ac.uk" ascii wide nocase
        $sub1 = "adfs.eso.ac.uk" ascii wide nocase
        $sub2 = "webmail.eso.ac.uk" ascii wide nocase
        $sub3 = "autodiscover.eso.ac.uk" ascii wide nocase
    condition:
        $domain and (any of ($sub*))
}
```

### Network Monitoring & Blocklist Candidates
While currently unflagged for active malicious behavior, the following domains and historical infrastructure should be maintained in internal Network Security Monitoring (NSM) and Threat Intelligence Platform (TIP) inventory lists for telemetry correlation:

#### Domain Assets
* **[eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)**
* **[www.eso.ac.uk](https://www.virustotal.com/gui/domain/www.eso.ac.uk)**
* **[adfs.eso.ac.uk](https://www.virustotal.com/gui/domain/adfs.eso.ac.uk)**
* **[webmail.eso.ac.uk](https://www.virustotal.com/gui/domain/webmail.eso.ac.uk)**
* **[autodiscover.eso.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.eso.ac.uk)**
* **[ftp.eso.ac.uk](https://www.virustotal.com/gui/domain/ftp.eso.ac.uk)**

#### Historical IP Resolutions (Monitoring Candidates)
* **[85.92.70.141](https://www.virustotal.com/gui/ip-address/85.92.70.141)** (2020-07-03)
* **[139.162.220.150](https://www.virustotal.com/gui/ip-address/139.162.220.150)** (2019-05-16)
* **[35.189.119.83](https://www.virustotal.com/gui/ip-address/35.189.119.83)** (2019-02-11)
* **[213.52.129.106](https://www.virustotal.com/gui/ip-address/213.52.129.106)** (2016-01-23)
* **[85.159.209.174](https://www.virustotal.com/gui/ip-address/85.159.209.174)** (2015-02-16)
* **[78.110.174.18](https://www.virustotal.com/gui/ip-address/78.110.174.18)** (2014-09-25)

---

## IV. Key Threats Identified

### High Severity
* *No High Severity malicious files, payloads, or active Command and Control (C2) servers were identified in this dataset.*

### Medium Severity
* *No Medium Severity threats were identified.*

### Low / Info Severity
* **Attack Surface Risk - Authentication Services**: 
  The exposure of subdomains **[adfs.eso.ac.uk](https://www.virustotal.com/gui/domain/adfs.eso.ac.uk)** and **[webmail.eso.ac.uk](https://www.virustotal.com/gui/domain/webmail.eso.ac.uk)** represents an informational attack surface finding. Exposed ADFS endpoints allow external identification of identity provider frameworks, which can be leveraged by attackers for password spraying or targeted phishing campaigns.

---

## V. Undetected/Benign Observations

All assets in the provided dataset were evaluated as standard, non-malicious enterprise infrastructure:

1. **Root & Web Services**:
   * **[eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)**: Flagged **0/91** by security vendors. Fully benign root domain.
   * **[http://eso.ac.uk/](https://www.virustotal.com/gui/url/a2fa46fcfb27df695729a21be23c5d6493de2af8a774e9f7c47a3178532d52c2)**: Flagged **0/92** malicious. Standard HTTP web access endpoint.
   * **[https://eso.ac.uk/](https://www.virustotal.com/gui/url/51708cbe8c2fc5071d7b0811aaeef38ffb58546da4d55b44f6215ff8acc46337)**: Flagged **0/92** malicious. Encrypted web access endpoint.
   * **[www.eso.ac.uk](https://www.virustotal.com/gui/domain/www.eso.ac.uk)**: Standard public web interface host.

2. **Enterprise Subdomain Infrastructure**:
   * **[autodiscover.eso.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.eso.ac.uk)**: Used by Exchange/Outlook services for client email configuration.
   * **[ftp.eso.ac.uk](https://www.virustotal.com/gui/domain/ftp.eso.ac.uk)**: Standard file transfer protocol service entry point.

3. **Historical IP Resolutions Assessment**:
   The domain's historical IP mappings reflect standard infrastructure migration and hosting changes over time, moving from Linode (**[139.162.220.150](https://www.virustotal.com/gui/ip-address/139.162.220.150)**) and Google Cloud (**[35.189.119.83](https://www.virustotal.com/gui/ip-address/35.189.119.83)**) to UK hosting networks such as **[85.92.70.141](https://www.virustotal.com/gui/ip-address/85.92.70.141)**, **[213.52.129.106](https://www.virustotal.com/gui/ip-address/213.52.129.106)**, **[85.159.209.174](https://www.virustotal.com/gui/ip-address/85.159.209.174)**, and **[78.110.174.18](https://www.virustotal.com/gui/ip-address/78.110.174.18)**. None of these historical IP addresses display current malicious verdicts linked to **[eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)**.

---

## Target (DOMAIN): [eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eso.ac.uk/](https://www.virustotal.com/gui/url/a2fa46fcfb27df695729a21be23c5d6493de2af8a774e9f7c47a3178532d52c2) *(Verdict: 0/92 malicious)*
  - [https://eso.ac.uk/](https://www.virustotal.com/gui/url/51708cbe8c2fc5071d7b0811aaeef38ffb58546da4d55b44f6215ff8acc46337) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.141](https://www.virustotal.com/gui/ip-address/85.92.70.141) *(Date: 2020-07-03)*
  - [139.162.220.150](https://www.virustotal.com/gui/ip-address/139.162.220.150) *(Date: 2019-05-16)*
  - [35.189.119.83](https://www.virustotal.com/gui/ip-address/35.189.119.83) *(Date: 2019-02-11)*
  - [213.52.129.106](https://www.virustotal.com/gui/ip-address/213.52.129.106) *(Date: 2016-01-23)*
  - [85.159.209.174](https://www.virustotal.com/gui/ip-address/85.159.209.174) *(Date: 2015-02-16)*
  - [78.110.174.18](https://www.virustotal.com/gui/ip-address/78.110.174.18) *(Date: 2014-09-25)*
- **Subdomains**:
  - [eso.ac.uk](https://www.virustotal.com/gui/domain/eso.ac.uk)
  - [ftp.eso.ac.uk](https://www.virustotal.com/gui/domain/ftp.eso.ac.uk)
  - [adfs.eso.ac.uk](https://www.virustotal.com/gui/domain/adfs.eso.ac.uk)
  - [autodiscover.eso.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.eso.ac.uk)
  - [webmail.eso.ac.uk](https://www.virustotal.com/gui/domain/webmail.eso.ac.uk)
  - [www.eso.ac.uk](https://www.virustotal.com/gui/domain/www.eso.ac.uk)
---