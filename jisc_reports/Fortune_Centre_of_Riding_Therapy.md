# GTI Analysis Report
Generated on: 2026-07-31 13:05:48


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This report provides an analysis of threat intelligence telemetry sourced from VirusTotal/GTI regarding three target domain assets under the UK higher education top-level domain (`.ac.uk`): [fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrt.ac.uk), [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk), and [fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/fortunecentre.ac.uk). 

Across all evaluated target domains, infrastructure mappings, subdomains, and associated web resource URLs, **0 out of 91 (or 0 out of 97)** security vendors flagged any activity as malicious. The overall assessment verdict across all evaluated targets is **UNDETECTED**, resulting in a threat severity rating of **NONE**. 

The infrastructure analyzed consists primarily of legitimate academic network operational components, including mail exchange (MX) servers, VPN remote-access endpoints, database management information systems (DBMIS), and legitimate web tracking/sharing URLs. No active malware binaries, command-and-control (C2) servers, or malicious campaigns were identified in the evaluated dataset.

---

## II. Threat Actors and Campaigns

Based strictly on the telemetry provided, **no Threat Actors or specialized threat campaigns** have been identified or linked to the target domains [fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrt.ac.uk), [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk), or [fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/fortunecentre.ac.uk). 

All resolved IP addresses and subdomains align with standard enterprise/academic operations rather than infrastructure staging commonly associated with Advanced Persistent Threats (APTs) or cybercrime groups. Continuous monitoring is recommended to ensure these legitimate academic assets are not hijacked or spoofed for future spear-phishing operations.

---

## III. Actionable Summary

### Prioritized Remediation & Risk Mitigation Steps

1. **Maintain Baseline Telemetry Logging**: Continue monitoring access logs for remote access endpoints, specifically [vpn.fcrt.ac.uk](https://www.virustotal.com/gui/domain/vpn.fcrt.ac.uk) and [dbmis.fcrt.ac.uk](https://www.virustotal.com/gui/domain/dbmis.fcrt.ac.uk), to detect potential unauthorized access attempts or credential stuffing campaigns.
2. **Email Server Hardening**: Implement strict SPF, DKIM, and DMARC policies across all mail infrastructure domains, including [mx.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mx.fcrt.ac.uk), [fcrtmx01.fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrtmx01.fcrt.ac.uk), [mail.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mail.fcrt.ac.uk), [smtp.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/smtp.fortunecentre.ac.uk), [post.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/post.fortunecentre.ac.uk), and [email.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/email.fortunecentre.ac.uk), to prevent domain spoofing.
3. **Tracking Parameter Review**: Audit outbound marketing or newsletter links containing encoded parameters (such as those observed under [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk)) to ensure open redirects are not exposed to external exploitation.

### Draft YARA Rule
Although no malicious executable files were identified in the telemetry, the following YARA rule can be deployed to flag or baseline memory and network artifacts referencing these domain infrastructures and specific tracking path formats in enterprise traffic:

```yara
rule Observed_Academic_Infrastructure_Artifacts {
    meta:
        description = "Detects network artifacts and URL paths associated with monitored academic domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "INFORMATIONAL"
    strings:
        $domain_fcrt = "fcrt.ac.uk" ascii wide
        $domain_fortune = "fortune.ac.uk" ascii wide
        $domain_fortunecentre = "fortunecentre.ac.uk" ascii wide
        $url_path_track = "/so/e5PkzR7G8/c?w=" ascii wide
    condition:
        any of ($domain_*) or $url_path_track
}
```

### Network Blocklist Candidates
*Note: None of the following domains or IP addresses are flagged as malicious (0 vendor detections). They are listed here for infrastructure tracking and access baseline visibility rather than active blocking.*

* **Domains/Subdomains for Monitoring**:
  * [fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrt.ac.uk)
  * [mx.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mx.fcrt.ac.uk)
  * [vpn.fcrt.ac.uk](https://www.virustotal.com/gui/domain/vpn.fcrt.ac.uk)
  * [dbmis.fcrt.ac.uk](https://www.virustotal.com/gui/domain/dbmis.fcrt.ac.uk)
  * [fcrtmx01.fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrtmx01.fcrt.ac.uk)
  * [mail.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mail.fcrt.ac.uk)
  * [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk)
  * [www.fortune.ac.uk](https://www.virustotal.com/gui/domain/www.fortune.ac.uk)
  * [fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/fortunecentre.ac.uk)
  * [smtp.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/smtp.fortunecentre.ac.uk)
  * [gateway.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/gateway.fortunecentre.ac.uk)
  * [post.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/post.fortunecentre.ac.uk)
  * [email.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/email.fortunecentre.ac.uk)
* **Resolved IP Infrastructure**:
  * [216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21)
  * [216.239.34.21](https://www.virustotal.com/gui/ip-address/216.239.34.21)
  * [216.239.36.21](https://www.virustotal.com/gui/ip-address/216.239.36.21)
  * [216.239.38.21](https://www.virustotal.com/gui/ip-address/216.239.38.21)
  * [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147)

---

## IV. Key Threats Identified

### Critical Severity Threats
*No critical severity threats or malicious payloads were present in the evaluated dataset.*

### High Severity Threats
*No high severity threats or malicious payloads were present in the evaluated dataset.*

### Medium Severity Threats
*No medium severity threats or malicious payloads were present in the evaluated dataset.*

### Low Severity Threats
*No low severity threats or malicious payloads were present in the evaluated dataset.*

---

## V. Undetected/Benign Observations

All assets evaluated within this intelligence cycle were determined to be benign or undetected. Analysis of the individual infrastructure components is detailed below:

### 1. Target Domain: [fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrt.ac.uk)
* **Verdict**: UNDETECTED (0/91 security vendors) | **Severity**: NONE
* **Infrastructure Analysis**: Historical resolution records show mapping to Google infrastructure block IPs: [216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21), [216.239.34.21](https://www.virustotal.com/gui/ip-address/216.239.34.21), [216.239.36.21](https://www.virustotal.com/gui/ip-address/216.239.36.21), and [216.239.38.21](https://www.virustotal.com/gui/ip-address/216.239.38.21).
* **Subdomains & Functional Purpose**:
  * [mx.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mx.fcrt.ac.uk), [fcrtmx01.fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrtmx01.fcrt.ac.uk), [mail.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mail.fcrt.ac.uk): Inbound/outbound mail handling services.
  * [vpn.fcrt.ac.uk](https://www.virustotal.com/gui/domain/vpn.fcrt.ac.uk): Remote network access portal for staff/students.
  * [dbmis.fcrt.ac.uk](https://www.virustotal.com/gui/domain/dbmis.fcrt.ac.uk): Management Information System database endpoint.

### 2. Target Domain: [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk)
* **Verdict**: UNDETECTED (0/91 security vendors) | **Severity**: NONE
* **Infrastructure Analysis**: Resolved to IP [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147). Subdomains include the main apex domain [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk) and [www.fortune.ac.uk](https://www.virustotal.com/gui/domain/www.fortune.ac.uk).
* **Associated Web Resources & URLs** (Verdict 0/97 malicious across all endpoints):
  * [http://www.fortune.ac.uk/](https://www.virustotal.com/gui/url/b56accec8bb18855a0a315be0c426c4fc3bbdd2cc876802392f4ef1481d533f4)
  * [https://www.fortune.ac.uk/](https://www.virustotal.com/gui/url/cbc08a8fea2333ae318ad8cb69fc1c1d25a85760df402165eb9eae62c28ff57b)
  * [https://fortune.ac.uk/so/e5PkzR7G8/c?w=xDhZdICD5m2Du6d0dDIWUwAclwUM6ps4dm4oWWszQR4.eyJ1IjoiaHR0cHM6Ly93d3cuZmFjZWJvb2suY29tL3NoYXJlci9zaGFyZXIucGhwP3U9aHR0cHM6Ly9mb3J0dW5lLmFjLnVrL3NvL2U1UGt6UjdHOD9sYW5ndWFnZVRhZz1lbiIsInIiOiIzN2I2YzFiZC01OWQ0LTQ4MWYtOGRkYi01ZTQwYjUxMzg4YjIiLCJtIjoibWFpbCIsImMiOiJmMDcxYjAxMC1kNzBmLTQ0ZTctYjBjMi0yODhiYzQyOGVjZDcifQ](https://www.virustotal.com/gui/url/bc286cf14abc5cf3f0f6a5acdaa8b59735307999d1d2db1f47f20f6ad4387782)
  * [https://fortune.ac.uk/so/e5PkzR7G8/c?w=GjyOqSCsaHfhWAcPfOR-omH0hMLHvYHwQvYH1l_lYAs.eyJ1IjoiaHR0cHM6Ly93d3cuZm9ydHVuZS5hYy51ay8iLCJtIjoibWFpbCIsImMiOiJmMDcxYjAxMC1kNzBmLTQ0ZTctYjBjMi0yODhiYzQyOGVjZDcifQ](https://www.virustotal.com/gui/url/71e2c2b96f01c42f293fcf3fa2111bf3a359f78f45282c93ac5c524435072443)
  * [https://fortune.ac.uk/so/e5PkzR7G8/c?w=Ei3XIL-xvHHNMWfhi4TjeOT29ivy8EHrebWFbUmNlEU.eyJ1IjoiaHR0cHM6Ly9mb3J0dW5lLmFjLnVrL3NvL2U1UGt6UjdHOD9sYW5ndWFnZVRhZz1lbiIsIm0iOiJtYWlsIiwiYyI6ImYwNzFiMDEwLWQ3MGYtNDRlNy1iMGMyLTI4OGJjNDI4ZWNkNyJ9](https://www.virustotal.com/gui/url/b51d7e12049627d28f146fc2654b3a352cbdc257206fab71c4f05c0a434d3219)
* **Functional Purpose**: The long tracking URLs incorporate Base64-encoded JSON strings commonly utilized by web platforms or email distribution systems (e.g., tracking click-through rates, language tags, and social sharing redirects to Facebook). Technical inspection of decoded parameters confirms routine web analytics and communication management functionality.

### 3. Target Domain: [fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/fortunecentre.ac.uk)
* **Verdict**: UNDETECTED (0/91 security vendors) | **Severity**: NONE
* **Subdomains & Functional Purpose**:
  * [smtp.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/smtp.fortunecentre.ac.uk), [post.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/post.fortunecentre.ac.uk), [email.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/email.fortunecentre.ac.uk): Subdomains dedicated to email transport and messaging infrastructure.
  * [gateway.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/gateway.fortunecentre.ac.uk): Network security/edge gateway portal.

---

## Target (DOMAIN): [fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21) *(Date: 2019-10-25)*
  - [216.239.38.21](https://www.virustotal.com/gui/ip-address/216.239.38.21) *(Date: 2019-10-25)*
  - [216.239.36.21](https://www.virustotal.com/gui/ip-address/216.239.36.21) *(Date: 2019-10-25)*
  - [216.239.34.21](https://www.virustotal.com/gui/ip-address/216.239.34.21) *(Date: 2019-10-25)*
- **Subdomains**:
  - [mx.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mx.fcrt.ac.uk)
  - [vpn.fcrt.ac.uk](https://www.virustotal.com/gui/domain/vpn.fcrt.ac.uk)
  - [dbmis.fcrt.ac.uk](https://www.virustotal.com/gui/domain/dbmis.fcrt.ac.uk)
  - [fcrtmx01.fcrt.ac.uk](https://www.virustotal.com/gui/domain/fcrtmx01.fcrt.ac.uk)
  - [mail.fcrt.ac.uk](https://www.virustotal.com/gui/domain/mail.fcrt.ac.uk)
---
## Target (DOMAIN): [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fortune.ac.uk/so/e5PkzR7G8/c?w=xDhZdICD5m2Du6d0dDIWUwAclwUM6ps4dm4oWWszQR4.eyJ1IjoiaHR0cHM6Ly93d3cuZmFjZWJvb2suY29tL3NoYXJlci9zaGFyZXIucGhwP3U9aHR0cHM6Ly9mb3J0dW5lLmFjLnVrL3NvL2U1UGt6UjdHOD9sYW5ndWFnZVRhZz1lbiIsInIiOiIzN2I2YzFiZC01OWQ0LTQ4MWYtOGRkYi01ZTQwYjUxMzg4YjIiLCJtIjoibWFpbCIsImMiOiJmMDcxYjAxMC1kNzBmLTQ0ZTctYjBjMi0yODhiYzQyOGVjZDcifQ](https://www.virustotal.com/gui/url/bc286cf14abc5cf3f0f6a5acdaa8b59735307999d1d2db1f47f20f6ad4387782) *(Verdict: 0/97 malicious)*
  - [https://fortune.ac.uk/so/e5PkzR7G8/c?w=GjyOqSCsaHfhWAcPfOR-omH0hMLHvYHwQvYH1l_lYAs.eyJ1IjoiaHR0cHM6Ly93d3cuZm9ydHVuZS5hYy51ay8iLCJtIjoibWFpbCIsImMiOiJmMDcxYjAxMC1kNzBmLTQ0ZTctYjBjMi0yODhiYzQyOGVjZDcifQ](https://www.virustotal.com/gui/url/71e2c2b96f01c42f293fcf3fa2111bf3a359f78f45282c93ac5c524435072443) *(Verdict: 0/97 malicious)*
  - [https://fortune.ac.uk/so/e5PkzR7G8/c?w=Ei3XIL-xvHHNMWfhi4TjeOT29ivy8EHrebWFbUmNlEU.eyJ1IjoiaHR0cHM6Ly9mb3J0dW5lLmFjLnVrL3NvL2U1UGt6UjdHOD9sYW5ndWFnZVRhZz1lbiIsIm0iOiJtYWlsIiwiYyI6ImYwNzFiMDEwLWQ3MGYtNDRlNy1iMGMyLTI4OGJjNDI4ZWNkNyJ9](https://www.virustotal.com/gui/url/b51d7e12049627d28f146fc2654b3a352cbdc257206fab71c4f05c0a434d3219) *(Verdict: 0/97 malicious)*
  - [http://www.fortune.ac.uk/](https://www.virustotal.com/gui/url/b56accec8bb18855a0a315be0c426c4fc3bbdd2cc876802392f4ef1481d533f4) *(Verdict: 0/97 malicious)*
  - [https://www.fortune.ac.uk/](https://www.virustotal.com/gui/url/cbc08a8fea2333ae318ad8cb69fc1c1d25a85760df402165eb9eae62c28ff57b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [23.236.62.147](https://www.virustotal.com/gui/ip-address/23.236.62.147) *(Date: 2019-11-25)*
- **Subdomains**:
  - [fortune.ac.uk](https://www.virustotal.com/gui/domain/fortune.ac.uk)
  - [www.fortune.ac.uk](https://www.virustotal.com/gui/domain/www.fortune.ac.uk)
---
## Target (DOMAIN): [fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/fortunecentre.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [smtp.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/smtp.fortunecentre.ac.uk)
  - [gateway.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/gateway.fortunecentre.ac.uk)
  - [post.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/post.fortunecentre.ac.uk)
  - [email.fortunecentre.ac.uk](https://www.virustotal.com/gui/domain/email.fortunecentre.ac.uk)
---