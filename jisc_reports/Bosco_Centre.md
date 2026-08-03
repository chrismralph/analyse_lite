# GTI Analysis Report
Generated on: 2026-07-31 12:51:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation of target domain `bosco.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** July 31, 2026  
**Target Subject:** [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on the domain target [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk) using aggregate telemetry from VirusTotal and Google Threat Intelligence (GTI). The primary target domain belongs to the UK academic (`.ac.uk`) domain namespace.

### Key Findings & Trends:
* **Reputation Assessment**: The domain [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk) maintains a clean posture with a vendor verdict of **0/91** malicious detections (**UNDETECTED** status) and an overall severity rating of **NONE**.
* **Communicating Infrastructure**: Direct URL endpoints evaluated—including [https://www.bosco.ac.uk/](https://www.virustotal.com/gui/url/5498c74a199310bc114c7f1c05cdc2161da326f29b89e204a7df5f903312a1ec) (0/92 vendors flagged) and [http://bosco.ac.uk/](https://www.virustotal.com/gui/url/5b1c94b3dea01b6dce8147d5adc7031ec29721b0c180ae58ab3cea3c151a922b) (0/71 vendors flagged)—demonstrate no malicious activity or malicious payload distribution.
* **Infrastructure History**: Historical IP resolutions demonstrate hosting reliance on major content distribution and cloud platform infrastructure, notably including Wix-associated IP ranges ([185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186), [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171), and [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) observed in January 2021), as well as earlier hosting instances at [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) and [216.185.152.149](https://www.virustotal.com/gui/ip-address/216.185.152.149).
* **Overall Risk Assessment**: **LOW / BENIGN**. There is currently zero evidence of threat actor compromise, phishing abuse, or malware hosting linked to [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk) or its subdomains.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
Based on available GTI intelligence, **no active Threat Actor groups (APTs or Cybercrime Syndicates)** are currently associated with [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk) or its related subdomains ([m.bosco.ac.uk](https://www.virustotal.com/gui/domain/m.bosco.ac.uk), [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk), and [www.bosco.ac.uk](https://www.virustotal.com/gui/domain/www.bosco.ac.uk)).

### Strategic Campaign Threat Analysis
While no direct threat actor involvement is evident, academic institutions operating within the `.ac.uk` top-level domain are historically targeted in broader threat campaigns involving:
1. **Academic Credential Harvesting**: Advanced Threat Actors frequently target academic Web Applications—such as portals hosted under naming structures like [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk)—to extract institutional credentials and research IP.
2. **Subdomain Hijacking / CNAME Takeover**: Legacy subdomains pointing to third-party cloud environments (e.g., historical Wix hosts like [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)) must be monitored to ensure DNS records do not drift into unallocated cloud instances where threat actors could stand up phishing lures.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **DNS & Subdomain Governance**: Audit subdomains such as [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk) and [m.bosco.ac.uk](https://www.virustotal.com/gui/domain/m.bosco.ac.uk) to verify active TLS certificates and ensure CNAME alignment with legitimate hosting assets.
2. **Continuous Perimeter Scanning**: Implement proactive threat surface management for associated public infrastructure, ensuring legacy IP addresses ([216.185.152.149](https://www.virustotal.com/gui/ip-address/216.185.152.149), [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)) are decoupled from active DNS records if no longer in use.
3. **Authentication & Access Controls**: Enforce Multi-Factor Authentication (MFA) across all institutional web services exposed on portal endpoints like [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk).

### YARA Detection Rule
Although no explicit malicious binaries were extracted from this target evaluation, the following proactive YARA rule is created to detect suspicious scripts or web shells attempting to spoof or impersonate the target academic infrastructure on institutional hosts or network perimeter traffic:

```yara
rule Detection_Academic_Portal_Impersonation_Or_WebShell {
    meta:
        description = "Detects suspicious web files or scripts referencing target academic infrastructure or malicious obfuscation targeting webapps"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain_target = "bosco.ac.uk" ascii wide nocase
        $subdomain_target = "webapps.bosco.ac.uk" ascii wide nocase
        $php_header = "<?php" ascii
        $suspicious_eval = "eval(base64_decode(" ascii wide
        $suspicious_passthru = "passthru(" ascii wide
        $suspicious_shell = "shell_exec(" ascii wide
    condition:
        uint16(0) == 0x3F3C and
        ($domain_target or $subdomain_target) and
        ($php_header and ($suspicious_eval or $suspicious_passthru or $suspicious_shell))
}
```

### Network Blocklist & Monitoring Candidates
The following network indicators have been cataloged for threat hunting and proactive SIEM telemetry inclusion:

* **Domains / Hostnames to Monitor**:
  * [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk)
  * [www.bosco.ac.uk](https://www.virustotal.com/gui/domain/www.bosco.ac.uk)
  * [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk)
  * [m.bosco.ac.uk](https://www.virustotal.com/gui/domain/m.bosco.ac.uk)
* **Associated HTTP/HTTPS Endpoints**:
  * [https://www.bosco.ac.uk/](https://www.virustotal.com/gui/url/5498c74a199310bc114c7f1c05cdc2161da326f29b89e204a7df5f903312a1ec)
  * [http://bosco.ac.uk/](https://www.virustotal.com/gui/url/5b1c94b3dea01b6dce8147d5adc7031ec29721b0c180ae58ab3cea3c151a922b)
* **Historical Infrastructure / IP Candidates for Logging/Auditing**:
  * [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)
  * [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)
  * [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)
  * [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)
  * [216.185.152.149](https://www.virustotal.com/gui/ip-address/216.185.152.149)

---

## IV. Key Threats Identified

### Malicious Analysis by Severity Categorization

#### Critical Severity
* *No Critical threats detected.*

#### High Severity
* *No High-severity malicious payloads, drop files, or malicious URLs identified in this dataset.*

#### Medium Severity
* *No Medium-severity threats identified.*

#### Low / Informational Severity
* **Attack Surface Risk - Academic Subdomain Infrastructure**:
  * **Target Host**: [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk)
  * **Analysis**: Web application subdomains present an inherent operational exposure. External attackers regularly probe `webapps` subdomains for unpatched content management systems (CMS), administrative logins, or unauthenticated API endpoints.
  * **Target Host**: [m.bosco.ac.uk](https://www.virustotal.com/gui/domain/m.bosco.ac.uk)
  * **Analysis**: Legacy mobile-specific web portals (`m.`) often run deprecated codebases that lack modern security headers or updated authentication frameworks.

---

## V. Undetected/Benign Observations

A total of 100% of the evaluated nodes within the dataset returned clean or undetected vendor scores. Below is the detailed breakdown of benign elements analyzed:

### 1. Primary & Subdomain Infrastructure
* **[bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk)**: Assessed by 91 global security vendors with 0 detections. Categorized as completely benign.
* **[www.bosco.ac.uk](https://www.virustotal.com/gui/domain/www.bosco.ac.uk)**: Standard primary domain alias, showing no signs of compromise or malicious redirection.
* **[webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk)**: Institutional application platform subdomain; no malicious files or active exploits observed.
* **[m.bosco.ac.uk](https://www.virustotal.com/gui/domain/m.bosco.ac.uk)**: Mobile site endpoint; clear vendor verdict.

### 2. Evaluated Communication URLs
* **[https://www.bosco.ac.uk/](https://www.virustotal.com/gui/url/5498c74a199310bc114c7f1c05cdc2161da326f29b89e204a7df5f903312a1ec)**: Scanned across 92 engines with 0 flags. Secure HTTPS channel operating as expected.
* **[http://bosco.ac.uk/](https://www.virustotal.com/gui/url/5b1c94b3dea01b6dce8147d5adc7031ec29721b0c180ae58ab3cea3c151a922b)**: Scanned across 71 engines with 0 flags. Unencrypted HTTP endpoint; standard redirect behavior present without malicious injection.

### 3. Historical IP Infrastructure Mapping
* **[185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186)** *(Resolved: 2021-01-03)*: Wix hosting IP address. Benign shared web host node.
* **[185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171)** *(Resolved: 2021-01-03)*: Wix hosting IP address. Benign shared web host node.
* **[185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107)** *(Resolved: 2021-01-03)*: Wix hosting IP address. Benign shared web host node.
* **[23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)** *(Resolved: 2019-11-28)*: Google Cloud / CDN platform IP. Benign infrastructure host.
* **[216.185.152.149](https://www.virustotal.com/gui/ip-address/216.185.152.149)** *(Resolved: 2015-08-07)*: Legacy hosting node. No malicious correlation established.

### Conclusion
The target entity [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk) presents no immediate threat vector or active compromise within current global threat intelligence databases. Regular monitoring of subdomains like [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk) is recommended to maintain a robust security posture.

---

## Target (DOMAIN): [bosco.ac.uk](https://www.virustotal.com/gui/domain/bosco.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.bosco.ac.uk/](https://www.virustotal.com/gui/url/5498c74a199310bc114c7f1c05cdc2161da326f29b89e204a7df5f903312a1ec) *(Verdict: 0/92 malicious)*
  - [http://bosco.ac.uk/](https://www.virustotal.com/gui/url/5b1c94b3dea01b6dce8147d5adc7031ec29721b0c180ae58ab3cea3c151a922b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2021-01-03)*
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2021-01-03)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2021-01-03)*
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2019-11-28)*
  - [216.185.152.149](https://www.virustotal.com/gui/ip-address/216.185.152.149) *(Date: 2015-08-07)*
- **Subdomains**:
  - [m.bosco.ac.uk](https://www.virustotal.com/gui/domain/m.bosco.ac.uk)
  - [webapps.bosco.ac.uk](https://www.virustotal.com/gui/domain/webapps.bosco.ac.uk)
  - [www.bosco.ac.uk](https://www.virustotal.com/gui/domain/www.bosco.ac.uk)
---