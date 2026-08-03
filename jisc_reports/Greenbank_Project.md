# GTI Analysis Report
Generated on: 2026-07-31 13:07:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the apex domain **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)** utilizing global threat telemetry aggregated via VirusTotal/GTI. 

The evaluation returned an overall verdict of **UNDETECTED** with **NONE** severity. Zero out of 91 (0/91) security vendors flagged the primary domain or its subdomains as malicious, suspicious, or compromised. Analysis of the domain's communicating infrastructure reveals normal operational subdomains—including administrative, web, and email services—associated with historic and active IP address resolutions in UK IP space ([213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) as of April 2024, and [185.119.173.116](https://www.virustotal.com/gui/ip-address/185.119.173.116) as of September 2019). Currently, there is no evidence of active malicious exploitation, malware distribution, or command-and-control (C2) activity tied to this domain structure.

---

## II. Threat Actors and Campaigns

Based on the provided dataset, **no specific Threat Actors or Campaigns** have been observed targeting, impersonating, or utilizing **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)** or its associated network infrastructure. 

### Broader Threat Context
While no active attribution exists within the dataset:
* **Educational Sector Risks:** Academic domain spaces (specifically `.ac.uk`) are high-value targets for credential harvesting campaigns and phishing operations aiming to gain unauthorized access to institutional networks or student portal applications such as **[my.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/my.greenbankcollege.ac.uk)**.
* **Protocol Vulnerabilities:** Legacy communication subdomains such as **[ftp.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.greenbankcollege.ac.uk)** and **[pop.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/pop.greenbankcollege.ac.uk)** should be continuously evaluated to ensure unencrypted protocol access is disabled or wrapped in secure transport layers (e.g., FTPS/SFTP and POP3S) to prevent credential sniffing by opportunistic threat actors.

---

## III. Actionable Summary

To maintain the clean security posture of **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)** and safeguard its infrastructure against potential misuse, the following prioritized steps are recommended:

1. **Implement Continuous DNS & Subdomain Monitoring:** Regularly audit DNS records across all known subdomains—**[www.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/www.greenbankcollege.ac.uk)**, **[my.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/my.greenbankcollege.ac.uk)**, **[pop.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/pop.greenbankcollege.ac.uk)**, and **[ftp.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.greenbankcollege.ac.uk)**—to detect unauthorized DNS modifications or sub-domain hijacking attempts.
2. **Email & Domain Protections:** Ensure strict SPF (Sender Policy Framework), DKIM (DomainKeys Identified Mail), and DMARC (Domain-based Message Authentication, Reporting, and Conformance) policies are enforced to prevent threat actors from spoofing emails from **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)**.
3. **Network Perimeter Security:** Conduct periodic security assessments of hosting IP addresses including current mapping **[213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)**.

### Detection Engineering (YARA Rule)
Below is a draft YARA rule designed to detect references to the target domain infrastructure in suspicious artifacts, memory dumps, or phishing templates:

```yara
rule Detection_GreenbankCollege_Domain_References {
    meta:
        description = "Detects references to Greenbank College domain infrastructure in binaries or memory artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $d1 = "greenbankcollege.ac.uk" ascii wide nocase
        $sub1 = "my.greenbankcollege.ac.uk" ascii wide nocase
        $sub2 = "ftp.greenbankcollege.ac.uk" ascii wide nocase
        $sub3 = "pop.greenbankcollege.ac.uk" ascii wide nocase
        $ip1 = "213.171.195.105" ascii wide
    condition:
        any of them
}
```

### Network Monitoring & Blocklist Candidates
*Note: Because all indicators currently show clean scores (0/91), these infrastructure assets are candidates for baseline ALLOWLISTING and internal logging, rather than active network blocking.*

* **Domains to Monitor:**
  * **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)**
  * **[www.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/www.greenbankcollege.ac.uk)**
  * **[my.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/my.greenbankcollege.ac.uk)**
  * **[ftp.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.greenbankcollege.ac.uk)**
  * **[pop.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/pop.greenbankcollege.ac.uk)**
* **IP Resolutions to Audit/Monitor:**
  * **[213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)** (Active Resolution: 2024-04-14)
  * **[185.119.173.116](https://www.virustotal.com/gui/ip-address/185.119.173.116)** (Historical Resolution: 2019-09-28)

---

## IV. Key Threats Identified

The dataset was analyzed for categorized threat levels:

### Critical & High Severity Threats
* **None Identified:** No malicious files, malware samples, C2 nodes, or active exploits were found to be associated with **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)**.

### Medium & Low Severity Threats
* **Attack Surface Risk (Informational/Low):** Exposure of service-specific subdomains such as **[ftp.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.greenbankcollege.ac.uk)** (File Transfer Protocol) and **[pop.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/pop.greenbankcollege.ac.uk)** (Post Office Protocol). Legacy protocols present potential attack surface risks if not properly hardened against brute-force attacks or credential interception.

---

## V. Undetected/Benign Observations

All assets within the provided dataset were evaluated as standard, non-malicious operational infrastructure:

1. **Target Apex Domain:**
   * **[greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)** — Evaluated as clean by 91 security vendor engines. Assessed as an active, legitimate educational domain.

2. **Subdomains:**
   * **[www.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/www.greenbankcollege.ac.uk)** — Main public-facing web portal.
   * **[my.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/my.greenbankcollege.ac.uk)** — User/Student web portal service.
   * **[pop.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/pop.greenbankcollege.ac.uk)** — Institutional email retrieval service endpoint.
   * **[ftp.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.greenbankcollege.ac.uk)** — File management and transmission host.

3. **Communicating Infrastructure & IP Resolutions:**
   * **[213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)** — Latest resolution recorded on 2024-04-14; serves as standard host infrastructure.
   * **[185.119.173.116](https://www.virustotal.com/gui/ip-address/185.119.173.116)** — Historic resolution recorded on 2019-09-28; represents past web hosting infrastructure.

---

## Target (DOMAIN): [greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/greenbankcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2024-04-14)*
  - [185.119.173.116](https://www.virustotal.com/gui/ip-address/185.119.173.116) *(Date: 2019-09-28)*
- **Subdomains**:
  - [ftp.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.greenbankcollege.ac.uk)
  - [pop.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/pop.greenbankcollege.ac.uk)
  - [my.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/my.greenbankcollege.ac.uk)
  - [www.greenbankcollege.ac.uk](https://www.virustotal.com/gui/domain/www.greenbankcollege.ac.uk)
---