# GTI Analysis Report
Generated on: 2026-07-31 13:32:43


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on telemetry gathered for two target academic domains: [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk) and [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk). 

### High-Level Overview & Findings
- **Overall Threat Level**: **NONE / LOW RISK**
- **Target Assessments**:
  - [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk): Flagged as **0/91 (UNDETECTED)** by security vendors.
  - [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk): Flagged as **0/91 (UNDETECTED)** by security vendors.
- **Infrastructure Context**: Both primary domains belong to the UK higher education sector (`.ac.uk`). Telemetry reveals routine operational subdomains—including security appliances, email routing hubs, and learning management systems (LMS)—and legacy IP resolutions dating back to 2015–2019.
- **Key Takeaway**: No malicious binaries, malicious URLs, active threat campaigns, or security vendor detections were observed across the evaluated infrastructure. The domain assets currently present a clean risk profile.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
An analysis of the dataset revealed **no explicit Threat Actor attribution** associated with either [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk) or [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk). Neither target domain correlates with Advanced Persistent Threat (APT) groups, cybercrime syndicates, or commercial access brokers.

### Campaign Analysis
There are **no active or historical malicious campaigns** documented within the telemetry. The absence of malicious URL detections across tested endpoints—such as [https://sarum.ac.uk/](https://www.virustotal.com/gui/url/2dd630f1b9e8bb32afd13d470ae256066cca105d500be01433b81a51d7c6c84d), [https://www.sarum.ac.uk/](https://www.virustotal.com/gui/url/a0c4420a601610d262d7e5f2a751ea572a27c4022b4a3bce98e3fa58bd3da46f), [http://sarum.ac.uk/](https://www.virustotal.com/gui/url/79490037651ba07c7847d1393ff2a2d21d14e64ef024db83e55d89ba0d34665b), and [http://www.sarum.ac.uk/](https://www.virustotal.com/gui/url/b0c01d45c144191e06c2c0fd26d19bdde3fcc534c977b4bef083aee3fd5c2c9c)—indicates that these domains are not currently leveraged as command-and-control (C2) nodes, phishing landing pages, or payload distribution points.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Subdomain Security Baseline Audit**: Ensure subdomains such as [barracuda.sarum.ac.uk](https://www.virustotal.com/gui/domain/barracuda.sarum.ac.uk), [mailgw.sarum.ac.uk](https://www.virustotal.com/gui/domain/mailgw.sarum.ac.uk), and [stetslearn.stets.ac.uk](https://www.virustotal.com/gui/domain/stetslearn.stets.ac.uk) are protected by updated TLS certificates, proper authentication, and modern web application firewalls (WAF).
2. **DNS & Stale Record Cleanup**: Verify historical IP mappings—such as [217.160.0.217](https://www.virustotal.com/gui/ip-address/217.160.0.217), [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1), [96.31.88.110](https://www.virustotal.com/gui/ip-address/96.31.88.110), and [72.52.241.78](https://www.virustotal.com/gui/ip-address/72.52.241.78)—to prevent potential dangling DNS / subdomain takeover vulnerabilities.
3. **Email Security Alignment**: Enforce robust SPF, DKIM, and DMARC enforcement policies across mail gateways like [smtpauth.sarum.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.sarum.ac.uk), [smtp2.sarum.ac.uk](https://www.virustotal.com/gui/domain/smtp2.sarum.ac.uk), and [mx10.sarum.ac.uk](https://www.virustotal.com/gui/domain/mx10.sarum.ac.uk) to prevent domain spoofing.

### Draft YARA Rule
The following YARA rule is drafted for proactively monitoring potential domain spoofing or unauthorized reference to these target academic domain strings within memory or dropped artifacts:

```yara
rule ThreatIntel_Academic_Domain_Monitoring {
    meta:
        description = "Detects references to target academic domain strings in binaries or memory artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFO"
        target_domain_1 = "sarum.ac.uk"
        target_domain_2 = "stets.ac.uk"

    strings:
        $d1 = "sarum.ac.uk" ascii wide nocase
        $d2 = "stets.ac.uk" ascii wide nocase
        $sub1 = "barracuda.sarum.ac.uk" ascii wide nocase
        $sub2 = "stetslearn.stets.ac.uk" ascii wide nocase

    condition:
        any of ($d1, $d2, $sub1, $sub2)
}
```

### Infrastructure Monitoring Candidates
While these indicators are **not currently malicious**, SOC teams should retain them in SIEM/DNS logging baselines for telemetry and anomaly detection:

- **Domains**:
  - [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk)
  - [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk)
- **Resolved IP Addresses**:
  - [217.160.0.217](https://www.virustotal.com/gui/ip-address/217.160.0.217)
  - [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1)
  - [96.31.88.110](https://www.virustotal.com/gui/ip-address/96.31.88.110)
  - [72.52.241.78](https://www.virustotal.com/gui/ip-address/72.52.241.78)

---

## IV. Key Threats Identified

No malicious files, payloads, or critical vulnerabilities were identified in the telemetry data.

### Severity Categorization Breakdown
- **CRITICAL SEVERITY**: None (0 Threats)
- **HIGH SEVERITY**: None (0 Threats)
- **MEDIUM SEVERITY**: None (0 Threats)
- **LOW / BENIGN SEVERITY**:
  - Target domains [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk) (0/91) and [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk) (0/91).
  - Web endpoints [https://sarum.ac.uk/](https://www.virustotal.com/gui/url/2dd630f1b9e8bb32afd13d470ae256066cca105d500be01433b81a51d7c6c84d) (0/92), [https://www.sarum.ac.uk/](https://www.virustotal.com/gui/url/a0c4420a601610d262d7e5f2a751ea572a27c4022b4a3bce98e3fa58bd3da46f) (0/92), [http://sarum.ac.uk/](https://www.virustotal.com/gui/url/79490037651ba07c7847d1393ff2a2d21d14e64ef024db83e55d89ba0d34665b) (0/92), and [http://www.sarum.ac.uk/](https://www.virustotal.com/gui/url/b0c01d45c144191e06c2c0fd26d19bdde3fcc534c977b4bef083aee3fd5c2c9c) (0/97).

---

## V. Undetected/Benign Observations

### Infrastructure & Topology Analysis

#### 1. Target Domain: [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk)
The root domain [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk) exhibits structure consistent with an academic institution's operational network infrastructure:
- **Email & Security Gateway Subdomains**:
  - Security Filtering: [barracuda.sarum.ac.uk](https://www.virustotal.com/gui/domain/barracuda.sarum.ac.uk)
  - Mail Gateways & Servers: [mailgw.sarum.ac.uk](https://www.virustotal.com/gui/domain/mailgw.sarum.ac.uk), [gate.sarum.ac.uk](https://www.virustotal.com/gui/domain/gate.sarum.ac.uk), [gateway.sarum.ac.uk](https://www.virustotal.com/gui/domain/gateway.sarum.ac.uk), [mail3.sarum.ac.uk](https://www.virustotal.com/gui/domain/mail3.sarum.ac.uk), [mail8.sarum.ac.uk](https://www.virustotal.com/gui/domain/mail8.sarum.ac.uk), [mx10.sarum.ac.uk](https://www.virustotal.com/gui/domain/mx10.sarum.ac.uk), [post.sarum.ac.uk](https://www.virustotal.com/gui/domain/post.sarum.ac.uk)
  - Authenticated SMTP Services: [smtpauth.sarum.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.sarum.ac.uk), [smtp2.sarum.ac.uk](https://www.virustotal.com/gui/domain/smtp2.sarum.ac.uk)
- **Web & Administrative Subdomains**:
  - Portal & Servers: [www2.sarum.ac.uk](https://www.virustotal.com/gui/domain/www2.sarum.ac.uk), [server2.sarum.ac.uk](https://www.virustotal.com/gui/domain/server2.sarum.ac.uk), [cp.sarum.ac.uk](https://www.virustotal.com/gui/domain/cp.sarum.ac.uk), [url7182.sarum.ac.uk](https://www.virustotal.com/gui/domain/url7182.sarum.ac.uk)
- **Historical IP Resolutions**:
  - [217.160.0.217](https://www.virustotal.com/gui/ip-address/217.160.0.217) (Resolved on 2019-10-01)
  - [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) (Resolved on 2019-03-27)

#### 2. Target Domain: [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk)
The domain [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk) represents an educational network host showing limited public subdomains and legacy IP resolutions:
- **Subdomains**:
  - Web Server: [www.stets.ac.uk](https://www.virustotal.com/gui/domain/www.stets.ac.uk)
  - Learning Portal: [stetslearn.stets.ac.uk](https://www.virustotal.com/gui/domain/stetslearn.stets.ac.uk)
- **Historical IP Resolutions**:
  - [96.31.88.110](https://www.virustotal.com/gui/ip-address/96.31.88.110) (Resolved on 2017-10-28)
  - [72.52.241.78](https://www.virustotal.com/gui/ip-address/72.52.241.78) (Resolved on 2015-08-06)

### Conclusion
All evaluated assets are non-malicious, active standard infrastructure. No defensive intervention or blocking is required at this time beyond standard attack surface monitoring.

---

## Target (DOMAIN): [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sarum.ac.uk/](https://www.virustotal.com/gui/url/2dd630f1b9e8bb32afd13d470ae256066cca105d500be01433b81a51d7c6c84d) *(Verdict: 0/92 malicious)*
  - [https://www.sarum.ac.uk/](https://www.virustotal.com/gui/url/a0c4420a601610d262d7e5f2a751ea572a27c4022b4a3bce98e3fa58bd3da46f) *(Verdict: 0/92 malicious)*
  - [http://sarum.ac.uk/](https://www.virustotal.com/gui/url/79490037651ba07c7847d1393ff2a2d21d14e64ef024db83e55d89ba0d34665b) *(Verdict: 0/92 malicious)*
  - [http://www.sarum.ac.uk/](https://www.virustotal.com/gui/url/b0c01d45c144191e06c2c0fd26d19bdde3fcc534c977b4bef083aee3fd5c2c9c) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [217.160.0.217](https://www.virustotal.com/gui/ip-address/217.160.0.217) *(Date: 2019-10-01)*
  - [195.8.66.1](https://www.virustotal.com/gui/ip-address/195.8.66.1) *(Date: 2019-03-27)*
- **Subdomains**:
  - [sarum.ac.uk](https://www.virustotal.com/gui/domain/sarum.ac.uk)
  - [url7182.sarum.ac.uk](https://www.virustotal.com/gui/domain/url7182.sarum.ac.uk)
  - [www2.sarum.ac.uk](https://www.virustotal.com/gui/domain/www2.sarum.ac.uk)
  - [cp.sarum.ac.uk](https://www.virustotal.com/gui/domain/cp.sarum.ac.uk)
  - [post.sarum.ac.uk](https://www.virustotal.com/gui/domain/post.sarum.ac.uk)
  - [barracuda.sarum.ac.uk](https://www.virustotal.com/gui/domain/barracuda.sarum.ac.uk)
  - [mail3.sarum.ac.uk](https://www.virustotal.com/gui/domain/mail3.sarum.ac.uk)
  - [server2.sarum.ac.uk](https://www.virustotal.com/gui/domain/server2.sarum.ac.uk)
  - [mailgw.sarum.ac.uk](https://www.virustotal.com/gui/domain/mailgw.sarum.ac.uk)
  - [gate.sarum.ac.uk](https://www.virustotal.com/gui/domain/gate.sarum.ac.uk)
  - [smtpauth.sarum.ac.uk](https://www.virustotal.com/gui/domain/smtpauth.sarum.ac.uk)
  - [gateway.sarum.ac.uk](https://www.virustotal.com/gui/domain/gateway.sarum.ac.uk)
  - [smtp2.sarum.ac.uk](https://www.virustotal.com/gui/domain/smtp2.sarum.ac.uk)
  - [mx10.sarum.ac.uk](https://www.virustotal.com/gui/domain/mx10.sarum.ac.uk)
  - [mail8.sarum.ac.uk](https://www.virustotal.com/gui/domain/mail8.sarum.ac.uk)
---
## Target (DOMAIN): [stets.ac.uk](https://www.virustotal.com/gui/domain/stets.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [96.31.88.110](https://www.virustotal.com/gui/ip-address/96.31.88.110) *(Date: 2017-10-28)*
  - [72.52.241.78](https://www.virustotal.com/gui/ip-address/72.52.241.78) *(Date: 2015-08-06)*
- **Subdomains**:
  - [stetslearn.stets.ac.uk](https://www.virustotal.com/gui/domain/stetslearn.stets.ac.uk)
  - [www.stets.ac.uk](https://www.virustotal.com/gui/domain/www.stets.ac.uk)
---