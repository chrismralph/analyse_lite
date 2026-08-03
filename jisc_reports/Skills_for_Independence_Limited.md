# GTI Analysis Report
Generated on: 2026-07-31 13:33:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Telemetry Evaluation for `theoaks.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Assessed:** [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on the domain [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk) utilizing multi-engine threat telemetry and historical relationship telemetry. Based on current vendor consensus across 91 security engines, the overall threat assessment verdict is **UNDETECTED**, resulting in an assigned severity rating of **NONE**. 

The infrastructure associated with [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk) demonstrates a standard operational posture typical of an educational institution within the UK domain namespace (`.ac.uk`). Historical IP resolution mapping highlights a shift across infrastructure providers—transitioning from cloud hosting platforms (such as AWS and DigitalOcean) to Cloudflare content delivery and security networks (`172.x.x.x` and `104.x.x.x` ranges). Key subdomains discovered include email security controls ([mta-sts.theoaks.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.theoaks.ac.uk)) and functional administrative utilities ([bizcardgenerator.theoaks.ac.uk](https://www.virustotal.com/gui/domain/bizcardgenerator.theoaks.ac.uk)).

At present, there is no evidence of active malicious exploitation, malware distribution, phishing hosting, or command-and-control (C2) activities bound to this domain or its sub-components.

---

## II. Threat Actors and Campaigns

Based on the dataset analyzed, **no known Threat Actors or organized malicious Campaigns** are currently associated with [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk) or its subdomains.

### Contextual Threat Intelligence Analysis
While no direct threat actor attribution exists within this dataset, academic domain assets (`.ac.uk`) are historically high-value targets for specific threat actor profiles:
* **Credential Harvesting & Phishing Campaigns**: Threat groups often target academic subdomains to capture organizational single sign-on (SSO) credentials or utilize legitimate infrastructure to bypass security gateway reputation filters.
* **Subdomain Takeover & Exposure**: Internal utility subdomains, such as [bizcardgenerator.theoaks.ac.uk](https://www.virustotal.com/gui/domain/bizcardgenerator.theoaks.ac.uk), represent potential edge-attack surfaces if web applications are unpatched or hosted on dangling DNS entries.

Continuous monitoring is recommended to ensure that benign subdomains do not get compromised for secondary distribution in phishing campaigns.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1. **Maintain Subdomain Hardening & Asset Discovery**:
   Ensure that web applications hosted on auxiliary subdomains such as [bizcardgenerator.theoaks.ac.uk](https://www.virustotal.com/gui/domain/bizcardgenerator.theoaks.ac.uk) and [hello.theoaks.ac.uk](https://www.virustotal.com/gui/domain/hello.theoaks.ac.uk) adhere to strict access controls, employ updated web application frameworks, and undergo routine vulnerability scanning.
2. **Validate Email Security Policies**:
   Verify that the record hosted at [mta-sts.theoaks.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.theoaks.ac.uk) (MTA Strict Transport Security) is correctly configured alongside SPF, DKIM, and DMARC enforcement policies to mitigate spoofing risks.
3. **DNS Hygiene & Infrastructure Auditing**:
   Regularly audit historical DNS record resolutions to decommission unused or dangling A/AAAA records linking to third-party cloud hosts (e.g., historical IP resolutions on AWS or DigitalOcean).

---

### Proactive Detection Rules (YARA)

While no malicious binaries were identified in the telemetry, the following generic YARA hunting rule is provided to detect potential web-shell injections or unauthorized credential harvesting scripts deployed on public-facing academic web assets:

```yara
rule ThreatIntel_Generic_Phishing_WebShell_Hunter {
    meta:
        description = "Detects web page modifications, credential harvest forms, or PHP webshell artifacts on web infrastructure"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        reference = "Internal CTI Threat Hunting Baseline"

    strings:
        $p1 = "type=\"password\"" ascii caseinsensitive
        $p2 = "action=\"http" ascii caseinsensitive
        $s1 = "eval(base64_decode(" ascii
        $s2 = "passthru(" ascii
        $s3 = "shell_exec(" ascii
        $s4 = "system($_GET[" ascii

    condition:
        uint32(0) == 0x3f3c3f3c or // PHP header
        (
            $p1 and $p2 and 1 of ($s*)
        )
}
```

---

### Network Blocklist Candidates

> **Note on Infrastructure:** The target domain and associated URLs currently demonstrate benign verdicts (0/91 security engines). The IP addresses below represent historical DNS resolutions for [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk). Because several of these belong to shared Cloudflare edge infra, **active blocking is NOT recommended** unless malicious traffic is explicitly observed in local SIEM/PCAP logs.

#### Domain Infrastructure for Security Monitoring
* [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk)
* [www.theoaks.ac.uk](https://www.virustotal.com/gui/domain/www.theoaks.ac.uk)
* [hello.theoaks.ac.uk](https://www.virustotal.com/gui/domain/hello.theoaks.ac.uk)
* [bizcardgenerator.theoaks.ac.uk](https://www.virustotal.com/gui/domain/bizcardgenerator.theoaks.ac.uk)
* [mta-sts.theoaks.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.theoaks.ac.uk)

#### Historical & Current IP Resolutions (For Logging / SIEM Context)
* [88.80.191.51](https://www.virustotal.com/gui/ip-address/88.80.191.51) (Linode / Akamai - Historical: 2024-09-11)
* [172.67.207.60](https://www.virustotal.com/gui/ip-address/172.67.207.60) (Cloudflare - Historical: 2024-07-02)
* [104.21.66.201](https://www.virustotal.com/gui/ip-address/104.21.66.201) (Cloudflare - Historical: 2024-01-06)
* [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) (Cloudflare - Historical: 2024-01-01)
* [100.24.208.97](https://www.virustotal.com/gui/ip-address/100.24.208.97) (AWS - Historical: 2023-08-25)
* [35.172.94.1](https://www.virustotal.com/gui/ip-address/35.172.94.1) (AWS - Historical: 2023-08-25)
* [178.62.96.89](https://www.virustotal.com/gui/ip-address/178.62.96.89) (DigitalOcean - Historical: 2021-08-30)

---

## IV. Key Threats Identified

No malicious payloads, malware binaries, or malicious URLs were present in the provided intelligence dataset.

* **Critical Severity Threats:** None Detected (0)
* **High Severity Threats:** None Detected (0)
* **Medium Severity Threats:** None Detected (0)
* **Low Severity Threats:** None Detected (0)

---

## V. Undetected/Benign Observations

Detailed analysis confirms that all observed assets and endpoints associated with [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk) show clean detection metrics across security vendors.

### 1. Domain & URL Metrics
* **Target Domain:** [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk)
  * **Verdict:** 0/91 security vendors flagged this domain.
  * **Assessment:** Benign / Clean domain reputation.
* **Associated HTTP/HTTPS Endpoints:**
  * [https://www.theoaks.ac.uk/](https://www.virustotal.com/gui/url/890409b05c3fecd585a533c80b08f15f6ce2b7013e544592ad82defb0e5e085a) — 0/92 Malicious Flags
  * [http://www.theoaks.ac.uk/](https://www.virustotal.com/gui/url/1c31c6e13362ad1e4905228cb94618dee620da9ea5969a2db6f295647bda62f1) — 0/95 Malicious Flags
  * [http://theoaks.ac.uk/](https://www.virustotal.com/gui/url/54d504c069685890bc597f04fef7d0fb4af27f364ca11252f07508bfe615b978) — 0/95 Malicious Flags

### 2. Subdomain Breakdown
Analysis of the subdomains highlights legitimate operational use:
* [mta-sts.theoaks.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.theoaks.ac.uk): Supports SMTP MTA Strict Transport Security, ensuring encrypted transport of inbound emails and protecting against adversary-in-the-middle (AiTM) mail interception.
* [hello.theoaks.ac.uk](https://www.virustotal.com/gui/domain/hello.theoaks.ac.uk): Appears to serve as a marketing or outreach landing service.
* [bizcardgenerator.theoaks.ac.uk](https://www.virustotal.com/gui/domain/bizcardgenerator.theoaks.ac.uk): Internal utility for staff identity/business card generation.
* [www.theoaks.ac.uk](https://www.virustotal.com/gui/domain/www.theoaks.ac.uk) & [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk): Primary web presence endpoints.

### 3. Historical Infrastructure Evolution
The domain's historical IP routing reveals an evolving infrastructure security posture:
* **2021:** Hosted on DigitalOcean (`[178.62.96.89](https://www.virustotal.com/gui/ip-address/178.62.96.89)`).
* **2023:** Migrated to AWS EC2 instance space (`[35.172.94.1](https://www.virustotal.com/gui/ip-address/35.172.94.1)` and `[100.24.208.97](https://www.virustotal.com/gui/ip-address/100.24.208.97)`).
* **2024:** Onboarded behind Cloudflare edge proxies (`[172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1)`, `[104.21.66.201](https://www.virustotal.com/gui/ip-address/104.21.66.201)`, `[172.67.207.60](https://www.virustotal.com/gui/ip-address/172.67.207.60)`), providing Web Application Firewall (WAF) and DDoS protection capabilities.
* **Late 2024:** IP resolution observed on Linode/Akamai (`[88.80.191.51](https://www.virustotal.com/gui/ip-address/88.80.191.51)`).

### Conclusion
The target assets present a low risk profile with zero current malicious detections. Continuous automated DNS monitoring is advised to track any future sub-domain additions or routing changes.

---

## Target (DOMAIN): [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.theoaks.ac.uk/](https://www.virustotal.com/gui/url/890409b05c3fecd585a533c80b08f15f6ce2b7013e544592ad82defb0e5e085a) *(Verdict: 0/92 malicious)*
  - [http://www.theoaks.ac.uk/](https://www.virustotal.com/gui/url/1c31c6e13362ad1e4905228cb94618dee620da9ea5969a2db6f295647bda62f1) *(Verdict: 0/95 malicious)*
  - [http://theoaks.ac.uk/](https://www.virustotal.com/gui/url/54d504c069685890bc597f04fef7d0fb4af27f364ca11252f07508bfe615b978) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [88.80.191.51](https://www.virustotal.com/gui/ip-address/88.80.191.51) *(Date: 2024-09-11)*
  - [172.67.207.60](https://www.virustotal.com/gui/ip-address/172.67.207.60) *(Date: 2024-07-02)*
  - [104.21.66.201](https://www.virustotal.com/gui/ip-address/104.21.66.201) *(Date: 2024-01-06)*
  - [172.64.80.1](https://www.virustotal.com/gui/ip-address/172.64.80.1) *(Date: 2024-01-01)*
  - [100.24.208.97](https://www.virustotal.com/gui/ip-address/100.24.208.97) *(Date: 2023-08-25)*
  - [35.172.94.1](https://www.virustotal.com/gui/ip-address/35.172.94.1) *(Date: 2023-08-25)*
  - [178.62.96.89](https://www.virustotal.com/gui/ip-address/178.62.96.89) *(Date: 2021-08-30)*
- **Subdomains**:
  - [theoaks.ac.uk](https://www.virustotal.com/gui/domain/theoaks.ac.uk)
  - [mta-sts.theoaks.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.theoaks.ac.uk)
  - [hello.theoaks.ac.uk](https://www.virustotal.com/gui/domain/hello.theoaks.ac.uk)
  - [bizcardgenerator.theoaks.ac.uk](https://www.virustotal.com/gui/domain/bizcardgenerator.theoaks.ac.uk)
  - [www.theoaks.ac.uk](https://www.virustotal.com/gui/domain/www.theoaks.ac.uk)
---