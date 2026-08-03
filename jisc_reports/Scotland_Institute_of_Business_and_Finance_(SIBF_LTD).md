# GTI Analysis Report
Generated on: 2026-07-31 13:32:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure Assessment of `sibf.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Data  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the infrastructure surrounding the primary domain [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk). Based on multi-engine static and dynamic detection metrics, network telemetry, and historical DNS resolution records provided by VirusTotal and Google Threat Intelligence, the target environment currently presents a **NONE** threat severity verdict (Assessment: **UNDETECTED**). 

Across 91 security vendor engines, [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk) returned zero malicious flags. Associated web endpoints—including [https://sibf.ac.uk/](https://www.virustotal.com/gui/url/4c6b5bee045192c13dc3db17797873ba0e2a032c70634e25bea69e829f69d659), [http://www.sibf.ac.uk/](https://www.virustotal.com/gui/url/2f8a25903774c997807d76f47add91e5626cf2eab6cc508bab2b8a2f542d8943), [http://sibf.ac.uk/](https://www.virustotal.com/gui/url/dbd06226fb6728ede833ead028db22300d2807c34c7048965b1c53d66686a63b), and the health endpoint [https://sibf.ac.uk/Lv4/Health](https://www.virustotal.com/gui/url/1c39be44239747707085b79a99a9015d121a9b4cfd7a1152d8d854446e3587f1)—were extensively scanned with zero engine detections (0/92 to 0/97 vendor verdicts). The domain resolved to IP address [199.188.201.136](https://www.virustotal.com/gui/ip-address/199.188.201.136) as of August 29, 2024.

Currently, there are no indicators of compromise (IOCs), active exploitation, domain hijacking, or malicious payload hosting connected to this asset. Continued monitoring of domain resolution changes and subdomains such as [bafi.sibf.ac.uk](https://www.virustotal.com/gui/domain/bafi.sibf.ac.uk) and [www.sibf.ac.uk](https://www.virustotal.com/gui/domain/www.sibf.ac.uk) is advised to ensure ongoing security posture hygiene.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided, **no Threat Actors or active cyber campaigns** have been identified or linked to [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk) or its sub-assets.

* **Advanced Persistent Threat (APT) Correlation:** Null. No known APT groups (e.g., threat clusters targeting educational or institutional entities under `.ac.uk`) have infrastructure overlap or active command-and-control (C2) mappings to the IP [199.188.201.136](https://www.virustotal.com/gui/ip-address/199.188.201.136) or associated subdomains.
* **Campaign Activity:** Null. No phishing, malware distribution, or credential harvesting campaigns were observed referencing paths such as [https://sibf.ac.uk/Lv4/Health](https://www.virustotal.com/gui/url/1c39be44239747707085b79a99a9015d121a9b4cfd7a1152d8d854446e3587f1) or root hostnames.

Should future infrastructure changes occur, continuous automated passive DNS (pDNS) monitoring will flag potential campaign activity or typosquatting attempts targeting [www.sibf.ac.uk](https://www.virustotal.com/gui/domain/www.sibf.ac.uk).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Maintain Passive Monitoring:** Since [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk) exhibits a clean security baseline, immediate blocking or quarantine measures are **not recommended**.
2. **DNS & Certificate Baseline Verification:** Audit DNS records for [bafi.sibf.ac.uk](https://www.virustotal.com/gui/domain/bafi.sibf.ac.uk) and [www.sibf.ac.uk](https://www.virustotal.com/gui/domain/www.sibf.ac.uk) to ensure proper ownership controls, SPF/DKIM/DMARC alignment, and TLS/SSL certificate lifecycle management.
3. **Endpoint Health Checks:** Ensure endpoints hosting services like [https://sibf.ac.uk/Lv4/Health](https://www.virustotal.com/gui/url/1c39be44239747707085b79a99a9015d121a9b4cfd7a1152d8d854446e3587f1) restrict access to diagnostic paths or maintain strict web application firewall (WAF) policies.

### Defensive YARA Rule Syntax
Below is a draft YARA hunting rule designed to detect unauthorized web shell activity or malicious scripts referencing the specific web path structures observed during infrastructure analysis of [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk):

```yara
rule Hunt_SIBF_Infrastructure_Webshell_Strings {
    meta:
        description = "Detects unauthorized web shell scripts targeting or impersonating SIBF infrastructure paths"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        reference = "https://www.virustotal.com/gui/domain/sibf.ac.uk"
    strings:
        $domain = "sibf.ac.uk" ascii wide nocase
        $path_health = "/Lv4/Health" ascii wide nocase
        $php_eval = "eval(base64_decode(" ascii wide
        $cmd_exec = "shell_exec(" ascii wide
    condition:
        $domain and ($path_health or $php_eval or $cmd_exec)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None. The associated host IP [199.188.201.136](https://www.virustotal.com/gui/ip-address/199.188.201.136) is currently evaluated as benign and should **not** be placed on network blocklists unless unauthorized traffic is observed in network logs.
* **Malicious Domains:** None. Neither [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk), [bafi.sibf.ac.uk](https://www.virustotal.com/gui/domain/bafi.sibf.ac.uk), nor [www.sibf.ac.uk](https://www.virustotal.com/gui/domain/www.sibf.ac.uk) should be blocked.

---

## IV. Key Threats Identified

The provided dataset contains zero flagged malicious binary payloads, scripts, or malicious network assets. Threats are categorized by severity below:

### Critical Severity
* *No items identified.*

### High Severity
* *No items identified.*

### Medium Severity
* *No items identified.*

### Low Severity
* *No items identified.*

---

## V. Undetected / Benign Observations

All assets analyzed in this dataset returned clean evaluation metrics. The following infrastructure components were identified and evaluated as benign/undetected:

### 1. Primary Domain & Subdomains
* **[sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk)**: Evaluated by 91 security engines with a 0/91 malicious score. Overall verdict: **UNDETECTED**, Severity: **NONE**.
* **[www.sibf.ac.uk](https://www.virustotal.com/gui/domain/www.sibf.ac.uk)**: Verified benign sub-domain asset associated with the primary host.
* **[bafi.sibf.ac.uk](https://www.virustotal.com/gui/domain/bafi.sibf.ac.uk)**: Validated subdomain record. No malicious indicators found.

### 2. Evaluated URLs & Web Resources
* **[https://sibf.ac.uk/](https://www.virustotal.com/gui/url/4c6b5bee045192c13dc3db17797873ba0e2a032c70634e25bea69e829f69d659)**: Scanned across 92 engines (0/92 malicious). Standard web root.
* **[http://www.sibf.ac.uk/](https://www.virustotal.com/gui/url/2f8a25903774c997807d76f47add91e5626cf2eab6cc508bab2b8a2f542d8943)**: Scanned across 97 engines (0/97 malicious). Standard HTTP web redirection/root endpoint.
* **[http://sibf.ac.uk/](https://www.virustotal.com/gui/url/dbd06226fb6728ede833ead028db22300d2807c34c7048965b1c53d66686a63b)**: Scanned across 96 engines (0/96 malicious). Standard HTTP root endpoint.
* **[https://sibf.ac.uk/Lv4/Health](https://www.virustotal.com/gui/url/1c39be44239747707085b79a99a9015d121a9b4cfd7a1152d8d854446e3587f1)**: Scanned across 97 engines (0/97 malicious). Represents an operational application health status or diagnostic monitoring endpoint.

### 3. IP Infrastructure
* **[199.188.201.136](https://www.virustotal.com/gui/ip-address/199.188.201.136)**: Active DNS resolution recorded on 2024-08-29. Associated with shared web hosting services hosting [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk). Telemetry confirms no malicious activity originating from or terminating at this IP during the evaluation period.

---

## Target (DOMAIN): [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sibf.ac.uk/](https://www.virustotal.com/gui/url/4c6b5bee045192c13dc3db17797873ba0e2a032c70634e25bea69e829f69d659) *(Verdict: 0/92 malicious)*
  - [http://www.sibf.ac.uk/](https://www.virustotal.com/gui/url/2f8a25903774c997807d76f47add91e5626cf2eab6cc508bab2b8a2f542d8943) *(Verdict: 0/97 malicious)*
  - [https://sibf.ac.uk/Lv4/Health](https://www.virustotal.com/gui/url/1c39be44239747707085b79a99a9015d121a9b4cfd7a1152d8d854446e3587f1) *(Verdict: 0/97 malicious)*
  - [http://sibf.ac.uk/](https://www.virustotal.com/gui/url/dbd06226fb6728ede833ead028db22300d2807c34c7048965b1c53d66686a63b) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [199.188.201.136](https://www.virustotal.com/gui/ip-address/199.188.201.136) *(Date: 2024-08-29)*
- **Subdomains**:
  - [sibf.ac.uk](https://www.virustotal.com/gui/domain/sibf.ac.uk)
  - [bafi.sibf.ac.uk](https://www.virustotal.com/gui/domain/bafi.sibf.ac.uk)
  - [www.sibf.ac.uk](https://www.virustotal.com/gui/domain/www.sibf.ac.uk)
---