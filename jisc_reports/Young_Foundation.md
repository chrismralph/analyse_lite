# GTI Analysis Report
Generated on: 2026-07-31 13:51:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

## I. Executive Summary

This threat intelligence assessment evaluates the risk profile and infrastructure associated with the domain **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)** and its related network assets. Based on multi-engine telemetry aggregated via VirusTotal and Google Threat Intelligence (GTI), the target domain maintains a **CLEAN / UNDETECTED** security posture, yielding a verdict of **0/91 vendor detections** and an overall severity score of **NONE**.

### Key Findings & Infrastructure Trends
* **Domain Security Posture**: **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)** and its primary host **[www.youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.youngfoundation.ac.uk)** show no active association with malicious payloads, phishing campaigns, or command-and-control (C2) operations.
* **Content Delivery & Proxies**: Current DNS resolution records (March 2026) indicate that the domain routes traffic through Cloudflare’s shared reverse-proxy infrastructure via **[104.21.68.250](https://www.virustotal.com/gui/ip-address/104.21.68.250)** and **[172.67.200.134](https://www.virustotal.com/gui/ip-address/172.67.200.134)**. This deployment provides edge security and Web Application Firewall (WAF) mitigation against Distributed Denial of Service (DDoS) threats.
* **Historical Infrastructure Shift**: Legacy telemetry reveals a migration from direct web hosting at **[212.110.173.117](https://www.virustotal.com/gui/ip-address/212.110.173.117)** (recorded in December 2020) to Cloudflare's edge proxy architecture, reflecting standard web security hardening practices.

Overall risk to the organization is assessed as **LOW/NONE**. However, continuous monitoring of shared Cloudflare nodes and DNS records is recommended to prevent domain hijacking or typosquatting campaigns.

---

## II. Threat Actors and Campaigns

At the time of analysis, **no specific Threat Actors or active Threat Campaigns** are directly linked to **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)** or its associated IP addresses in the GTI repository. 

### Analytical Observations
* **Targeting Profile**: Academic and non-profit domains (`.ac.uk`) are historically targeted by credential-harvesting campaigns and spear-phishing operators (e.g., **TA422**, **Cobalt Group**, or opportunistic initial access brokers). While no attribution to these threat actors exists for **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)**, monitoring domain registration telemetry for lookalike domains (typosquatting) remains vital.
* **Shared Infrastructure Risks**: Shared CDN nodes such as **[104.21.68.250](https://www.virustotal.com/gui/ip-address/104.21.68.250)** and **[172.67.200.134](https://www.virustotal.com/gui/ip-address/172.67.200.134)** host thousands of distinct virtual sites. While these nodes are benign in the context of this specific domain, threat actors frequently leverage free-tier CDN capabilities to obscure origin servers. Attribution should rely on Host headers and HTTP response metadata rather than IP-level association alone.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **DNS & Infrastructure Monitoring**:
   * Implement Passive DNS (pDNS) tracking on **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)** and subdomains like **[www.youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.youngfoundation.ac.uk)** to detect unauthorized A/AAAA/CNAME record changes.
   * Enable DNSSEC to mitigate DNS spoofing and cache poisoning vectors.

2. **Certificate & Domain Brand Protection**:
   * Monitor Certificate Transparency (CT) logs for fraudulent SSL/TLS certificates issued under similar brand names to preempt typosquatting/phishing operations.

3. **Origin Protection Security Controls**:
   * Ensure origin servers behind Cloudflare proxies (e.g., legacy networks historically tied to **[212.110.173.117](https://www.virustotal.com/gui/ip-address/212.110.173.117)**) restrict direct HTTP/HTTPS access to Cloudflare IP ranges using strict firewall rules.

---

### YARA Detection Rules

Because no malicious binary payloads were identified in the dataset, the following proactive YARA rule is provided to detect potential web shells, unauthorized redirection scripts, or credential harvesting forms targeting web application servers.

```yara
rule Web_Credential_Harvesting_Phish_Indicator {
    meta:
        description = "Detects generic embedded credential harvesting scripts or obfuscated web redirects"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Threat Intelligence Threat Hunting Template"
    strings:
        $phish_form1 = "<form" ascii nocase
        $phish_form2 = "type=\"password\"" ascii nocase
        $phish_post  = "method=\"post\"" ascii nocase
        $obfus_eval  = "eval(function(p,a,c,k,e,d)" ascii
        $obfus_unesc = "document.write(unescape(" ascii
    condition:
        (all of ($phish_*)) or (any of ($obfus_*))
}
```

---

### Network Blocklist Candidates

Below is the evaluation of network entities resolved in this assessment. **Note**: Broad IP blocking of shared CDN infrastructure (Cloudflare) is **not recommended** as it will result in significant false positives. Blocking should be reserved for strict domain/host-level rules or dedicated origin IPs if compromise is confirmed.

| Indicator Type | Indicator Value | Verdict / Action | Notes |
| :--- | :--- | :--- | :--- |
| **Domain** | **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)** | **Allowlist / Monitor** | Official domain; clean across 91 security vendors. |
| **Domain** | **[www.youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.youngfoundation.ac.uk)** | **Allowlist / Monitor** | Primary host subdomain; clean. |
| **IP Address** | **[104.21.68.250](https://www.virustotal.com/gui/ip-address/104.21.68.250)** | **Do Not Block (Shared CDN)** | Active Cloudflare Proxy IP. Require SNI filtering if blocking specific sub-resources. |
| **IP Address** | **[172.67.200.134](https://www.virustotal.com/gui/ip-address/172.67.200.134)** | **Do Not Block (Shared CDN)** | Active Cloudflare Proxy IP. Require SNI filtering if blocking specific sub-resources. |
| **IP Address** | **[212.110.173.117](https://www.virustotal.com/gui/ip-address/212.110.173.117)** | **Review / Monitor** | Historical origin resolution (Dec 2020). Monitor for unexpected telemetry if retained internally. |

---

## IV. Key Threats Identified

A breakdown of file telemetry associated with the domain yielded no malicious artifacts. 

### Critical Severity Threats
* *None Identified.*

### High Severity Threats
* *None Identified.*

### Medium Severity Threats
* *None Identified.*

### Low Severity Threats
* *None Identified.*

---

## V. Undetected / Benign Observations

All infrastructure components analyzed in this dataset exhibit clean detection profiles and benign functional roles within standard web hosting architecture.

### Domain & Subdomain Analysis
1. **[youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)**
   * **Verdict**: UNDETECTED (0/91 vendor flags)
   * **Role**: Primary apex domain. Associated with non-profit / academic research operations in the UK (`.ac.uk` top-level domain managed under JANET governance).
   * **Security Assessment**: Low exposure. Standard SSL/TLS termination via proxy edge.

2. **[www.youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.youngfoundation.ac.uk)**
   * **Verdict**: UNDETECTED
   * **Role**: Primary web application host.
   * **Security Assessment**: Fully consistent with legitimate web server functionality.

### IP Infrastructure Analysis
1. **[104.21.68.250](https://www.virustotal.com/gui/ip-address/104.21.68.250)** & **[172.67.200.134](https://www.virustotal.com/gui/ip-address/172.67.200.134)**
   * **Date First/Last Observed Resolution**: March 17, 2026
   * **Provider**: Cloudflare, Inc.
   * **Purpose**: Anycast Content Delivery Network (CDN) nodes providing traffic optimization, DDoS mitigation, and SSL/TLS proxying.
   * **Risk Assessment**: Benign network assets; risk stems purely from shared tenancy, requiring layer-7 application context for security policy decisions.

2. **[212.110.173.117](https://www.virustotal.com/gui/ip-address/212.110.173.117)**
   * **Date Observed Resolution**: December 10, 2020
   * **Provider**: Legacy ISP / Dedicated Hosting Infrastructure (UK)
   * **Purpose**: Historical web hosting endpoint for the organization prior to Cloudflare migration.
   * **Risk Assessment**: Benign historical artifact. Ensure that any backend administrative consoles remaining on this IP are protected via IP restricted access lists or VPN requirements.

---

## Target (DOMAIN): [youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/youngfoundation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [104.21.68.250](https://www.virustotal.com/gui/ip-address/104.21.68.250) *(Date: 2026-03-17)*
  - [172.67.200.134](https://www.virustotal.com/gui/ip-address/172.67.200.134) *(Date: 2026-03-17)*
  - [212.110.173.117](https://www.virustotal.com/gui/ip-address/212.110.173.117) *(Date: 2020-12-10)*
- **Subdomains**:
  - [www.youngfoundation.ac.uk](https://www.virustotal.com/gui/domain/www.youngfoundation.ac.uk)
---