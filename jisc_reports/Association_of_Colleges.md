# GTI Analysis Report
Generated on: 2026-07-31 12:46:38


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Assessment

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of targeted UK academic infrastructure, focusing on the primary domain targets [acer.ac.uk](https://www.virustotal.com/gui/domain/acer.ac.uk) and [can.ac.uk](https://www.virustotal.com/gui/domain/can.ac.uk). 

Overall, the core domain assets present a minimal immediate threat profile, with both apex domains evaluated as **UNDETECTED** (0/91 security vendors flagging active malicious activity). However, low-level suspicious activity was identified on specific sub-components of [can.ac.uk](https://www.virustotal.com/gui/domain/can.ac.uk), specifically [http://pem.can.ac.uk/](https://www.virustotal.com/gui/url/5fa0f1e6af95632dc6a534e443a048ea9ce212185f5685e41544a76e68787aab) (1/97 vendors) and [https://can.ac.uk/](https://www.virustotal.com/gui/url/0ad08789178e1d6008461a1d56fe67e8137b253ffb26b9643472c7fc6a34c621) (1/87 vendors). While these low detection ratios often suggest localized false positives or stale web-reputation heuristics, they warrant monitoring to ensure target resources are not being leveraged for compromised web hosting, credential harvesting, or unauthorized redirection.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry, **no specific Threat Actors or active cyber espionage/cybercrime Campaigns** were directly linked to these assets in the analyzed data. 

* **Analysis**: Academic `.ac.uk` domains are frequently targeted by threat actors for credential harvesting, abuse of university SMTP infrastructure, or staging phishing pages. However, the absence of attributed threat clusters or associated malicious file artifacts indicates that neither [acer.ac.uk](https://www.virustotal.com/gui/domain/acer.ac.uk) nor [can.ac.uk](https://www.virustotal.com/gui/domain/can.ac.uk) is currently functioning as an active Command and Control (C2) node or distribution point for tracked Advanced Persistent Threat (APT) groups.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **URL Investigation**: Conduct internal web application and access log audits for the endpoint [http://pem.can.ac.uk/](https://www.virustotal.com/gui/url/5fa0f1e6af95632dc6a534e443a048ea9ce212185f5685e41544a76e68787aab) to ensure no unauthorized web shells or phishing artifacts are present.
2. **Infrastructure Auditing**: Review legacy IP bindings for [acer.ac.uk](https://www.virustotal.com/gui/domain/acer.ac.uk), specifically [213.246.102.108](https://www.virustotal.com/gui/ip-address/213.246.102.108) and [85.233.160.129](https://www.virustotal.com/gui/ip-address/85.233.160.129), ensuring stale DNS records are decommissioned.
3. **Subdomain Hardening**: Implement strict security policies (HSTS, SPF/DKIM/DMARC) across subdomains like [mailgate.acer.ac.uk](https://www.virustotal.com/gui/domain/mailgate.acer.ac.uk) and [portal.acer.ac.uk](https://www.virustotal.com/gui/domain/portal.acer.ac.uk).

### Draft YARA Rule
The following YARA rule is designed for threat hunting across web gateway logs and page contents to detect potential unauthorized phishing pages or landing forms mimicking these academic environments.

```yara
rule Hunt_Academic_Phishing_Landing
{
    meta:
        author = "Senior CTI Analyst"
        description = "Detects potential targeted phishing or unauthorized landing pages for target academic domains"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $domain1 = "acer.ac.uk" ascii nocase
        $domain2 = "can.ac.uk" ascii nocase
        $sub1 = "portal.acer.ac.uk" ascii nocase
        $sub2 = "mailgate.acer.ac.uk" ascii nocase
        
        $login1 = "type=\"password\"" ascii nocase
        $login2 = "name=\"login\"" ascii nocase
        $login3 = "username" ascii nocase
    condition:
        any of ($domain*) or any of ($sub*) and 2 of ($login*)
}
```

### Network Blocklist Candidates

#### Suspicious URL Indicators
* [http://pem.can.ac.uk/](https://www.virustotal.com/gui/url/5fa0f1e6af95632dc6a534e443a048ea9ce212185f5685e41544a76e68787aab)
* [https://can.ac.uk/](https://www.virustotal.com/gui/url/0ad08789178e1d6008461a1d56fe67e8137b253ffb26b9643472c7fc6a34c621)

#### Historical IP Resolutions (For Monitoring/Auditing)
* [213.246.102.108](https://www.virustotal.com/gui/ip-address/213.246.102.108)
* [85.233.160.129](https://www.virustotal.com/gui/ip-address/85.233.160.129)

---

## IV. Key Threats Identified

No high or critical severity malicious files or payloads were identified in the telemetry. However, minor security flags were identified and categorized as follows:

### Low Severity Threats

1. **[http://pem.can.ac.uk/](https://www.virustotal.com/gui/url/5fa0f1e6af95632dc6a534e443a048ea9ce212185f5685e41544a76e68787aab)**
   * **Verdict**: 1/97 Security Vendors Flagged
   * **Threat Severity**: Low
   * **Analysis**: This sub-resource registered a single security vendor detection. It may represent a legacy path, administrative interface, or localized false-positive detection by a heuristic engine. Continuous web application monitoring is recommended to confirm no unauthorized files exist at this endpoint.

2. **[https://can.ac.uk/](https://www.virustotal.com/gui/url/0ad08789178e1d6008461a1d56fe67e8137b253ffb26b9643472c7fc6a34c621)**
   * **Verdict**: 1/87 Security Vendors Flagged
   * **Threat Severity**: Low
   * **Analysis**: The HTTPS scheme for the root domain received a singular vendor flag. Given that the apex domain target [can.ac.uk](https://www.virustotal.com/gui/domain/can.ac.uk) itself has an overall verdict of 0/91, this URL flag is likely an unconfirmed heuristic anomaly.

---

## V. Undetected/Benign Observations

A significant portion of the analyzed infrastructure demonstrated clean vendor scores and standard operational attributes.

### 1. [acer.ac.uk](https://www.virustotal.com/gui/domain/acer.ac.uk)
* **Status**: **UNDETECTED** (0/91 Vendors)
* **Severity**: **NONE**
* **Associated Infrastructure & Subdomains**:
  * [mailgate.acer.ac.uk](https://www.virustotal.com/gui/domain/mailgate.acer.ac.uk) — Standard email gateway naming convention.
  * [portal.acer.ac.uk](https://www.virustotal.com/gui/domain/portal.acer.ac.uk) — Authentication/user access portal endpoint.
  * [demon-gw.acer.ac.uk](https://www.virustotal.com/gui/domain/demon-gw.acer.ac.uk) — Legacy network gateway infrastructure.
  * [www.acer.ac.uk](https://www.virustotal.com/gui/domain/www.acer.ac.uk) — Primary public web server.
* **Historical IP Resolutions**:
  * [213.246.102.108](https://www.virustotal.com/gui/ip-address/213.246.102.108) (Recorded 2019-09-15)
  * [85.233.160.129](https://www.virustotal.com/gui/ip-address/85.233.160.129) (Recorded 2015-08-07)

### 2. [can.ac.uk](https://www.virustotal.com/gui/domain/can.ac.uk)
* **Status**: **UNDETECTED** (0/91 Vendors)
* **Severity**: **NONE**
* **Associated Infrastructure & Subdomains**:
  * [www.can.ac.uk](https://www.virustotal.com/gui/domain/www.can.ac.uk) — Primary public web server.
  * [http://can.ac.uk/](https://www.virustotal.com/gui/url/a01555a58c7b731de4f9861f2d24572cfdf1c68650195afcd88e69fdcd717e00) — HTTP root URL (0/71 malicious vendor detections).

---

## Target (DOMAIN): [acer.ac.uk](https://www.virustotal.com/gui/domain/acer.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.246.102.108](https://www.virustotal.com/gui/ip-address/213.246.102.108) *(Date: 2019-09-15)*
  - [85.233.160.129](https://www.virustotal.com/gui/ip-address/85.233.160.129) *(Date: 2015-08-07)*
- **Subdomains**:
  - [mailgate.acer.ac.uk](https://www.virustotal.com/gui/domain/mailgate.acer.ac.uk)
  - [portal.acer.ac.uk](https://www.virustotal.com/gui/domain/portal.acer.ac.uk)
  - [demon-gw.acer.ac.uk](https://www.virustotal.com/gui/domain/demon-gw.acer.ac.uk)
  - [www.acer.ac.uk](https://www.virustotal.com/gui/domain/www.acer.ac.uk)
---
## Target (DOMAIN): [can.ac.uk](https://www.virustotal.com/gui/domain/can.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://pem.can.ac.uk/](https://www.virustotal.com/gui/url/5fa0f1e6af95632dc6a534e443a048ea9ce212185f5685e41544a76e68787aab) *(Verdict: 1/97 malicious)*
  - [https://can.ac.uk/](https://www.virustotal.com/gui/url/0ad08789178e1d6008461a1d56fe67e8137b253ffb26b9643472c7fc6a34c621) *(Verdict: 1/87 malicious)*
  - [http://can.ac.uk/](https://www.virustotal.com/gui/url/a01555a58c7b731de4f9861f2d24572cfdf1c68650195afcd88e69fdcd717e00) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.can.ac.uk](https://www.virustotal.com/gui/domain/www.can.ac.uk)
---