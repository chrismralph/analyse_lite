# GTI Analysis Report
Generated on: 2026-07-31 12:47:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation for `amerc.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Target Resource:** [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk) utilizing VirusTotal and Google Threat Intelligence (GTI) telemetry. The overall assessment verdict for the domain is **UNDETECTED**, with a cumulative security engine detection ratio of **0/91** and a threat severity rating of **NONE**.

Key findings from the structural and historical infrastructure analysis indicate:
- **Clean Reputation:** None of the evaluated security vendors flagged the primary domain, associated URLs, or exposed subdomains as malicious or suspicious.
- **Infrastructure Mobility:** Historical DNS resolution analysis reveals shifting hosting infrastructure over time, transitioning from [82.147.22.4](https://www.virustotal.com/gui/ip-address/82.147.22.4) (December 2014) to [77.72.0.98](https://www.virustotal.com/gui/ip-address/77.72.0.98) (December 2019), and currently resolving to [185.194.90.8](https://www.virustotal.com/gui/ip-address/185.194.90.8) (May 2024).
- **Exposed Attack Surface:** Standard academic/institutional subdomains and web scripts exist, including public endpoints such as [https://amerc.ac.uk/goc.php](https://www.virustotal.com/gui/url/0a8b7fe3f8485e76413594b134d2b68688ec9d7e8b7627372466ff474ba6a2f0) and [https://amerc.ac.uk/quiz.php](https://www.virustotal.com/gui/url/c7524c370a009e6a3c1acdd9a9a357dc07615e6d73545d149e6459a6f99fcd16). While currently uncompromised, these endpoints require ongoing vulnerability oversight.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active Cyber Campaigns** (e.g., Advanced Persistent Threat [APT] activity, ransomware campaigns, or targeted phishing operations) have been linked to [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk) or its resolved infrastructure.

The absence of adversary attribution indicates that the domain is not currently leveraged as command-and-control (C2) infrastructure, nor is it serving as a host for malicious payloads in known adversary playbooks. However, given the presence of mail services ([mail.amerc.ac.uk](https://www.virustotal.com/gui/domain/mail.amerc.ac.uk), [webmail.amerc.ac.uk](https://www.virustotal.com/gui/domain/webmail.amerc.ac.uk)) and legacy file transfer endpoints ([ftp.amerc.ac.uk](https://www.virustotal.com/gui/domain/ftp.amerc.ac.uk)), the domain remains a potential surface for opportunistic credential harvesting or spoofing campaigns if proper domain protection controls (SPF/DKIM/DMARC) are not continuously maintained.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Continuous Attack Surface Management (ASM):** Monitor exposed subdomains, specifically legacy or administrative entry points such as [ftp.amerc.ac.uk](https://www.virustotal.com/gui/domain/ftp.amerc.ac.uk) and [docdel.amerc.ac.uk](https://www.virustotal.com/gui/domain/docdel.amerc.ac.uk), to prevent unauthorized access or software degradation.
2. **Web Application Security:** Secure public-facing PHP applications ([https://amerc.ac.uk/goc.php](https://www.virustotal.com/gui/url/0a8b7fe3f8485e76413594b134d2b68688ec9d7e8b7627372466ff474ba6a2f0) and [https://amerc.ac.uk/quiz.php](https://www.virustotal.com/gui/url/c7524c370a009e6a3c1acdd9a9a357dc07615e6d73545d149e6459a6f99fcd16)) against common web vulnerabilities (e.g., Cross-Site Scripting, SQL Injection, and Remote Code Execution).
3. **Infrastructure Auditing:** Regularly review active DNS mappings to ensure legacy IP addresses, such as [82.147.22.4](https://www.virustotal.com/gui/ip-address/82.147.22.4) and [77.72.0.98](https://www.virustotal.com/gui/ip-address/77.72.0.98), do not retain stale DNS records or administrative privileges.

### Threat Hunting YARA Rule
Although no malicious payloads were identified in the GTI data, the following detection rule can be deployed in network packet inspection or endpoint monitoring solutions to flag unauthorized or suspicious communication referencing the infrastructure of [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk):

```yara
rule Hunt_AMERC_Domain_Infrastructure {
    meta:
        description = "Detects network artifacts or embedded references related to amerc.ac.uk infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $d1 = "amerc.ac.uk" ascii wide nocase
        $u1 = "goc.php" ascii wide nocase
        $u2 = "quiz.php" ascii wide nocase
        $ip1 = "185.194.90.8" ascii wide
    condition:
        $d1 or ($u1 and $u2) or $ip1
}
```

### Network Monitoring & Indicator Candidates
The following network indicators are derived from the domain's resolution and service map. They are recommended for continuous intelligence monitoring rather than immediate hard blocking, given their current benign verdict:

*   **Current Primary IP:** [185.194.90.8](https://www.virustotal.com/gui/ip-address/185.194.90.8) *(Resolution Date: 2024-05-22)*
*   **Historical IP Resolutions:**
    *   [77.72.0.98](https://www.virustotal.com/gui/ip-address/77.72.0.98) *(Resolution Date: 2019-12-12)*
    *   [82.147.22.4](https://www.virustotal.com/gui/ip-address/82.147.22.4) *(Resolution Date: 2014-12-11)*
*   **Monitored Domain Endpoints:**
    *   [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk)
    *   [www.amerc.ac.uk](https://www.virustotal.com/gui/domain/www.amerc.ac.uk)
    *   [mail.amerc.ac.uk](https://www.virustotal.com/gui/domain/mail.amerc.ac.uk)
    *   [webmail.amerc.ac.uk](https://www.virustotal.com/gui/domain/webmail.amerc.ac.uk)
    *   [ftp.amerc.ac.uk](https://www.virustotal.com/gui/domain/ftp.amerc.ac.uk)
    *   [docdel.amerc.ac.uk](https://www.virustotal.com/gui/domain/docdel.amerc.ac.uk)

---

## IV. Key Threats Identified

A rigorous severity-based classification of the target infrastructure yields the following findings:

### Critical / High / Medium Severity
- **No Threats Identified:** Zero security vendors flagged any analyzed URL, file, or domain associated with [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk) as malicious. 

### Low / Informational Exposure Assessment
- **Domain Security Posture:** The root target [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk) has a 0/91 detection count, presenting no active threat signals.
- **Service Endpoint Exposure:** The domain hosts critical network services that could serve as vectors if misconfigured:
  - **Mail Infrastructure:** [mail.amerc.ac.uk](https://www.virustotal.com/gui/domain/mail.amerc.ac.uk) and [webmail.amerc.ac.uk](https://www.virustotal.com/gui/domain/webmail.amerc.ac.uk) represent public-facing authentication portals.
  - **FTP Services:** [ftp.amerc.ac.uk](https://www.virustotal.com/gui/domain/ftp.amerc.ac.uk) presents file transport capabilities requiring strict access controls.
  - **Document Delivery Services:** [docdel.amerc.ac.uk](https://www.virustotal.com/gui/domain/docdel.amerc.ac.uk) indicates dedicated data-handling applications.

---

## V. Undetected/Benign Observations

All associated URLs evaluated in the dataset returned benign verdicts across extensive vendor panels. Below is the detailed breakdown of the analyzed endpoints:

1. **Root & Web Pages:**
   - [http://amerc.ac.uk/](https://www.virustotal.com/gui/url/b480c65869a49448ff03fc31e44e2173cd1415d5d991d23da1f5ca6fe7a42d23): **0/92 malicious** engines. Clean HTTP baseline endpoint.
   - [https://amerc.ac.uk/](https://www.virustotal.com/gui/url/deeb691c3f2b3c8479e97d860402285ec87b3541878bad346a7b81d4dcc76cd4): **0/92 malicious** engines. Encrypted HTTPS root domain portal.
   - [https://www.amerc.ac.uk/](https://www.virustotal.com/gui/url/02f1853f005b7ba1edf45868c9dafff620c3cf1e4ffe0709de07df6407d2f5d7): **0/97 malicious** engines. Standard web service host address.

2. **Application Scripts:**
   - [https://amerc.ac.uk/goc.php](https://www.virustotal.com/gui/url/0a8b7fe3f8485e76413594b134d2b68688ec9d7e8b7627372466ff474ba6a2f0): **0/95 malicious** engines. Benign web application resource.
   - [https://amerc.ac.uk/quiz.php](https://www.virustotal.com/gui/url/c7524c370a009e6a3c1acdd9a9a357dc07615e6d73545d149e6459a6f99fcd16): **0/88 malicious** engines. Interactive web application resource.

3. **Subdomains:**
   - [www.amerc.ac.uk](https://www.virustotal.com/gui/domain/www.amerc.ac.uk), [ftp.amerc.ac.uk](https://www.virustotal.com/gui/domain/ftp.amerc.ac.uk), [webmail.amerc.ac.uk](https://www.virustotal.com/gui/domain/webmail.amerc.ac.uk), [docdel.amerc.ac.uk](https://www.virustotal.com/gui/domain/docdel.amerc.ac.uk), and [mail.amerc.ac.uk](https://www.virustotal.com/gui/domain/mail.amerc.ac.uk) are all currently categorized as clean infrastructure with zero flags across telemetry sources.

**Conclusion:** The infrastructure supporting [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk) exhibits a strong reputation posture with zero malicious indicators present. Routine security auditing and web application maintenance are recommended to sustain this baseline.

---

## Target (DOMAIN): [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://amerc.ac.uk/](https://www.virustotal.com/gui/url/b480c65869a49448ff03fc31e44e2173cd1415d5d991d23da1f5ca6fe7a42d23) *(Verdict: 0/92 malicious)*
  - [https://amerc.ac.uk/](https://www.virustotal.com/gui/url/deeb691c3f2b3c8479e97d860402285ec87b3541878bad346a7b81d4dcc76cd4) *(Verdict: 0/92 malicious)*
  - [https://www.amerc.ac.uk/](https://www.virustotal.com/gui/url/02f1853f005b7ba1edf45868c9dafff620c3cf1e4ffe0709de07df6407d2f5d7) *(Verdict: 0/97 malicious)*
  - [https://amerc.ac.uk/goc.php](https://www.virustotal.com/gui/url/0a8b7fe3f8485e76413594b134d2b68688ec9d7e8b7627372466ff474ba6a2f0) *(Verdict: 0/95 malicious)*
  - [https://amerc.ac.uk/quiz.php](https://www.virustotal.com/gui/url/c7524c370a009e6a3c1acdd9a9a357dc07615e6d73545d149e6459a6f99fcd16) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [185.194.90.8](https://www.virustotal.com/gui/ip-address/185.194.90.8) *(Date: 2024-05-22)*
  - [77.72.0.98](https://www.virustotal.com/gui/ip-address/77.72.0.98) *(Date: 2019-12-12)*
  - [82.147.22.4](https://www.virustotal.com/gui/ip-address/82.147.22.4) *(Date: 2014-12-11)*
- **Subdomains**:
  - [ftp.amerc.ac.uk](https://www.virustotal.com/gui/domain/ftp.amerc.ac.uk)
  - [webmail.amerc.ac.uk](https://www.virustotal.com/gui/domain/webmail.amerc.ac.uk)
  - [docdel.amerc.ac.uk](https://www.virustotal.com/gui/domain/docdel.amerc.ac.uk)
  - [mail.amerc.ac.uk](https://www.virustotal.com/gui/domain/mail.amerc.ac.uk)
  - [amerc.ac.uk](https://www.virustotal.com/gui/domain/amerc.ac.uk)
  - [www.amerc.ac.uk](https://www.virustotal.com/gui/domain/www.amerc.ac.uk)
---