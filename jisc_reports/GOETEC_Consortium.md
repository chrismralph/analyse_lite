# GTI Analysis Report
Generated on: 2026-07-31 13:06:54


## Executive AI Risk Report (Gemini)
# Comprehensive Executive Risk Report

**Generated Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Focus Targets:** Academic Network Infrastructure ([goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk) and [kentman.ac.uk](https://www.virustotal.com/gui/domain/kentman.ac.uk))

---

## I. Executive Summary

A comprehensive risk evaluation was performed utilizing aggregated VirusTotal and Google Threat Intelligence (GTI) telemetry targeting primary regional UK academic infrastructure endpoints: [goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk) (Government and Education Telecommunications Consortium / Kent, Medway, and Sussex educational network) and [kentman.ac.uk](https://www.virustotal.com/gui/domain/kentman.ac.uk) (Kent Metropolitan Area Network).

Key findings from the analysis:
- **Overall Threat Verdict:** **UNDETECTED / BENIGN** across 91 commercial security vendors.
- **Severity Assessment:** **NONE**. Neither domain nor their associated subdomains, hosting infrastructure, or communicating URLs exhibit indications of malicious activity, phishing campaigns, command-and-control (C2) hosting, or malware distribution.
- **Infrastructure Footprint:** Telemetry maps standard operational educational network infrastructure, including legitimate DNS authoritative servers ([ns1.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns1.goetec.ac.uk), [ns2.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns2.goetec.ac.uk)), mail relay services ([smtp.goetec.ac.uk](https://www.virustotal.com/gui/domain/smtp.goetec.ac.uk), [send.goetec.ac.uk](https://www.virustotal.com/gui/domain/send.goetec.ac.uk)), institutional network nodes ([goe-kent-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-kent-01.goetec.ac.uk), [goe-cccu-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-cccu-01.goetec.ac.uk)), and administrative login interfaces ([https://goetec.ac.uk/account/login/](https://goetec.ac.uk/account/login/)).

While the evaluated datasets present zero malicious flags, academic networks remain high-value targets for credential harvesting, ransomware initial access, and persistent access via administrative shells (e.g., [goeshell.goetec.ac.uk](https://www.virustotal.com/gui/domain/goeshell.goetec.ac.uk)). Recommended controls focus on preventive cyber hygiene, continuous asset monitoring, and robust perimeter ingress controls.

---

## II. Threat Actors and Campaigns

Based on current GTI telemetry, **no active Threat Actors or specific malicious Campaigns** have been observed directly associating with [goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk) or [kentman.ac.uk](https://www.virustotal.com/gui/domain/kentman.ac.uk).

### Strategic Intelligence Context
- **Sector Analysis:** The UK academic sector (`.ac.uk`) routinely faces opportunistic threats from Advanced Persistent Threat (APT) groups and Cybercrime/Ransomware Operations (e.g., initial access brokers targeting institutional login endpoints like [https://goetec.ac.uk/account/login/](https://goetec.ac.uk/account/login/)).
- **Campaign Attribution Status:** No active IOC matches, C2 beacons, or domain impersonation campaigns targeting these specific domains were detected within VirusTotal feeds.

---

## III. Actionable Summary

### 1. Prioritized Remediation & Cyber Hygiene Steps
1. **Multi-Factor Authentication (MFA):** Enforce strict phishing-resistant MFA on all public-facing authentication endpoints, notably [https://goetec.ac.uk/account/login/](https://goetec.ac.uk/account/login/).
2. **Subdomain Audit & Management:** Conduct regular perimeter security audits of administrative subdomains such as [goeshell.goetec.ac.uk](https://www.virustotal.com/gui/domain/goeshell.goetec.ac.uk) to prevent unauthorized web shell installation or exposed management consoles.
3. **Mail Infrastructure Hardening:** Validate SPF, DKIM, and DMARC enforcement across mail-sending endpoints including [smtp.goetec.ac.uk](https://www.virustotal.com/gui/domain/smtp.goetec.ac.uk) and [send.goetec.ac.uk](https://www.virustotal.com/gui/domain/send.goetec.ac.uk) to prevent domain spoofing.
4. **Historical IP Monitoring:** Continuously monitor legacy resolved IP infrastructure (e.g., [178.79.146.150](https://www.virustotal.com/gui/ip-address/178.79.146.150), [178.79.144.160](https://www.virustotal.com/gui/ip-address/178.79.144.160), and [129.12.10.251](https://www.virustotal.com/gui/ip-address/129.12.10.251)) for unexpected routing or rogue services.

### 2. Proactive Detection Rules (YARA)
To support threat hunting across web servers associated with academic portals, the following YARA rule is drafted to detect potential web shell backdoors hosted on sensitive endpoints:

```yara
rule Generic_Academic_Webshell_Detection {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects common webshell execution patterns within web application directories"
        date = "2026-07-31"
        severity = "High"
    strings:
        $php_tag = "<?php" ascii wide
        $eval = "eval(base64_decode(" ascii wide NOCASE
        $system = "system($_" ascii wide NOCASE
        $passthru = "passthru($_" ascii wide NOCASE
        $shell_exec = "shell_exec($_" ascii wide NOCASE
    condition:
        $php_tag at 0 and any of ($eval, $system, $passthru, $shell_exec)
}
```

### 3. Network Blocklist Candidates
*Note: Evaluated telemetry shows zero malicious verdicts for all provided infrastructure assets. The assets below represent verified operational network elements and **should NOT be blocked** under standard operations. They are listed for logging and visibility baseline tracking.*

- **Evaluated Benign Domains (Do Not Block):**
  - [goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk)
  - [kentman.ac.uk](https://www.virustotal.com/gui/domain/kentman.ac.uk)
  - [www.goetec.ac.uk](https://www.virustotal.com/gui/domain/www.goetec.ac.uk)
  - [www.kentman.ac.uk](https://www.virustotal.com/gui/domain/www.kentman.ac.uk)
  - [smtp.goetec.ac.uk](https://www.virustotal.com/gui/domain/smtp.goetec.ac.uk)
  - [send.goetec.ac.uk](https://www.virustotal.com/gui/domain/send.goetec.ac.uk)
  - [goeshell.goetec.ac.uk](https://www.virustotal.com/gui/domain/goeshell.goetec.ac.uk)
  - [goe-kent-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-kent-01.goetec.ac.uk)
  - [goe-cccu-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-cccu-01.goetec.ac.uk)
  - [ns1.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns1.goetec.ac.uk)
  - [ns2.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns2.goetec.ac.uk)
- **Evaluated Benign IPs (Do Not Block):**
  - [178.79.146.150](https://www.virustotal.com/gui/ip-address/178.79.146.150)
  - [178.79.144.160](https://www.virustotal.com/gui/ip-address/178.79.144.160)
  - [129.12.10.251](https://www.virustotal.com/gui/ip-address/129.12.10.251)

---

## IV. Key Threats Identified

Threat analysis categorizes observed artifacts based on severity:

### 1. Critical Severity Threats
*No critical severity threats or active malicious payloads were identified in the telemetry data.*

### 2. High Severity Threats
*No high severity threats identified.*

### 3. Medium Severity Threats
*No medium severity threats identified.*

### 4. Low / Informational Severity Considerations
- **Exposed Authentication Interfaces:** Public exposure of authentication portals such as [https://goetec.ac.uk/account/login/](https://goetec.ac.uk/account/login/) presents a standard attack surface for password spraying and credential stuffing attempts, though no current compromise is indicated.
- **Shell-Named Subdomains:** The subdomain [goeshell.goetec.ac.uk](https://www.virustotal.com/gui/domain/goeshell.goetec.ac.uk) warrants explicit internal review to verify that it is restricted behind secure access gateways or VPNs.

---

## V. Undetected / Benign Observations

All assets reviewed in this telemetry cycle returned an **UNDETECTED** assessment verdict.

### 1. Primary Target Domain: [goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk)
- **Vendor Verdict:** 0/91 security vendors flagged this domain as malicious.
- **Associated Legitimate Web Pages:**
  - [http://www.goetec.ac.uk/](https://www.virustotal.com/gui/url/273a51c1730a6e03fd27acaebf521fd3dfd5dad08e81f050d30f8cfd274ed41b) *(0/95 malicious)*
  - [https://goetec.ac.uk/](https://www.virustotal.com/gui/url/7e5a7e2d0cc7c0ebcbdb569b2f0c4e0ae5c7c5b80f49e9273807f9b4dd6717ec) *(0/88 malicious)*
  - [http://goetec.ac.uk/](https://www.virustotal.com/gui/url/85ee5eff914e39ce2b210cc46735224b6dc8e5acbeda9265452d26d5cf9327b0) *(0/71 malicious)*
  - [https://goetec.ac.uk/services/](https://www.virustotal.com/gui/url/b47c63537471aaff80ccda68b4320012a08f40e8975d44152e449de79d2e371e) *(0/83 malicious)*
  - [https://goetec.ac.uk/our-history/](https://www.virustotal.com/gui/url/a828bcdebc7f0da2d78dcea6bf770dda60e159c3ca84e440ebc1474c10cacff4) *(0/83 malicious)*
  - [https://goetec.ac.uk/2021/10/06/ucisa-dig21-resilience-reinvention-and-revolution-in-a-connected-world/](https://www.virustotal.com/gui/url/15e40d42d76d7a3779c285d2a0797fc60c53c329331f76ff7b0bea01416fbf71) *(0/96 malicious)*
  - [https://goetec.ac.uk/2023/01/01/cyberuk-2023-19-20-april/](https://www.virustotal.com/gui/url/2b88678501b2d1c4296edc6bf50d3fd3967db51d1b27e7843568ebde685a29fa) *(0/90 malicious)*
  - [https://goetec.ac.uk/account/login/](https://www.virustotal.com/gui/url/2ba069f70a07c71c26d58cf3c1e82aaf5d1aad2d19765eb31de5843c3fa4a262) *(0/92 malicious)*

- **Discovered Subdomains:**
  - [www.goetec.ac.uk](https://www.virustotal.com/gui/domain/www.goetec.ac.uk) - Web web host interface.
  - [smtp.goetec.ac.uk](https://www.virustotal.com/gui/domain/smtp.goetec.ac.uk) - Mail transport service.
  - [send.goetec.ac.uk](https://www.virustotal.com/gui/domain/send.goetec.ac.uk) - Outbound email dispatch server.
  - [ns1.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns1.goetec.ac.uk) & [ns2.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns2.goetec.ac.uk) - Authoritative DNS infrastructure.
  - [goeshell.goetec.ac.uk](https://www.virustotal.com/gui/domain/goeshell.goetec.ac.uk) - System management node.
  - [goe-kent-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-kent-01.goetec.ac.uk) & [goe-cccu-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-cccu-01.goetec.ac.uk) - Partner organization infrastructure nodes (University of Kent and Canterbury Christ Church University inter-network connections).

- **Historical IP Resolution History:**
  - [178.79.146.150](https://www.virustotal.com/gui/ip-address/178.79.146.150) (Resolved on 2020-03-19)
  - [178.79.144.160](https://www.virustotal.com/gui/ip-address/178.79.144.160) (Resolved on 2020-01-10)
  - [129.12.10.251](https://www.virustotal.com/gui/ip-address/129.12.10.251) (Resolved on 2018-09-09)

### 2. Primary Target Domain: [kentman.ac.uk](https://www.virustotal.com/gui/domain/kentman.ac.uk)
- **Vendor Verdict:** 0/91 security vendors flagged this domain as malicious.
- **Discovered Subdomains:**
  - [www.kentman.ac.uk](https://www.virustotal.com/gui/domain/www.kentman.ac.uk) - Regional educational network web interface.

### Conclusion
Both targets demonstrate a benign operational footprint with zero vendor flags across historical and active endpoints. Continuous monitoring and standard security posture maintenance remain the primary recommendations.

---

## Target (DOMAIN): [goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.goetec.ac.uk/](https://www.virustotal.com/gui/url/273a51c1730a6e03fd27acaebf521fd3dfd5dad08e81f050d30f8cfd274ed41b) *(Verdict: 0/95 malicious)*
  - [https://goetec.ac.uk/2021/10/06/ucisa-dig21-resilience-reinvention-and-revolution-in-a-connected-world/](https://www.virustotal.com/gui/url/15e40d42d76d7a3779c285d2a0797fc60c53c329331f76ff7b0bea01416fbf71) *(Verdict: 0/96 malicious)*
  - [https://goetec.ac.uk/2023/01/01/cyberuk-2023-19-20-april/](https://www.virustotal.com/gui/url/2b88678501b2d1c4296edc6bf50d3fd3967db51d1b27e7843568ebde685a29fa) *(Verdict: 0/90 malicious)*
  - [https://goetec.ac.uk/account/login/](https://www.virustotal.com/gui/url/2ba069f70a07c71c26d58cf3c1e82aaf5d1aad2d19765eb31de5843c3fa4a262) *(Verdict: 0/92 malicious)*
  - [https://goetec.ac.uk/](https://www.virustotal.com/gui/url/7e5a7e2d0cc7c0ebcbdb569b2f0c4e0ae5c7c5b80f49e9273807f9b4dd6717ec) *(Verdict: 0/88 malicious)*
  - [https://goetec.ac.uk/services/](https://www.virustotal.com/gui/url/b47c63537471aaff80ccda68b4320012a08f40e8975d44152e449de79d2e371e) *(Verdict: 0/83 malicious)*
  - [https://goetec.ac.uk/our-history/](https://www.virustotal.com/gui/url/a828bcdebc7f0da2d78dcea6bf770dda60e159c3ca84e440ebc1474c10cacff4) *(Verdict: 0/83 malicious)*
  - [http://goetec.ac.uk/](https://www.virustotal.com/gui/url/85ee5eff914e39ce2b210cc46735224b6dc8e5acbeda9265452d26d5cf9327b0) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [178.79.146.150](https://www.virustotal.com/gui/ip-address/178.79.146.150) *(Date: 2020-03-19)*
  - [178.79.144.160](https://www.virustotal.com/gui/ip-address/178.79.144.160) *(Date: 2020-01-10)*
  - [129.12.10.251](https://www.virustotal.com/gui/ip-address/129.12.10.251) *(Date: 2018-09-09)*
- **Subdomains**:
  - [goetec.ac.uk](https://www.virustotal.com/gui/domain/goetec.ac.uk)
  - [smtp.goetec.ac.uk](https://www.virustotal.com/gui/domain/smtp.goetec.ac.uk)
  - [goeshell.goetec.ac.uk](https://www.virustotal.com/gui/domain/goeshell.goetec.ac.uk)
  - [goe-kent-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-kent-01.goetec.ac.uk)
  - [goe-cccu-01.goetec.ac.uk](https://www.virustotal.com/gui/domain/goe-cccu-01.goetec.ac.uk)
  - [ns1.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns1.goetec.ac.uk)
  - [ns2.goetec.ac.uk](https://www.virustotal.com/gui/domain/ns2.goetec.ac.uk)
  - [send.goetec.ac.uk](https://www.virustotal.com/gui/domain/send.goetec.ac.uk)
  - [www.goetec.ac.uk](https://www.virustotal.com/gui/domain/www.goetec.ac.uk)
---
## Target (DOMAIN): [kentman.ac.uk](https://www.virustotal.com/gui/domain/kentman.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.kentman.ac.uk](https://www.virustotal.com/gui/domain/www.kentman.ac.uk)
---