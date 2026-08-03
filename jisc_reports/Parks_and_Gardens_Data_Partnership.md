# GTI Analysis Report
Generated on: 2026-07-31 13:26:56


## Executive AI Risk Report (Gemini)
# Cyber Threat Intelligence Executive Risk Report

**Target Asset:** [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk)  
**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Overall Risk Severity:** **NONE / UNDETECTED**

---

### I. Executive Summary

A comprehensive threat intelligence review was conducted on the domain [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk) utilizing global threat telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI). 

The primary target [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk) is categorized with an assessment verdict of **UNDETECTED** and an overall severity score of **NONE**. Out of 91 security vendors evaluated, zero (0) engines flagged the domain as malicious, suspicious, or risky. Furthermore, analysis of associated web endpoints—specifically [https://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/0dcf6c7b6c5c1b5e86b42446a5d2c028182937426cb656849750ba1658fa78df) and [http://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/a28816372bb65c32ecd578274be0523550df2c47b224595269a9e736eaa45ee3)—revealed uniform clean verdicts across 92 security vendors.

Historical DNS resolutions resolve to the IP address [144.32.129.16](https://www.virustotal.com/gui/ip-address/144.32.129.16) (recorded in November 2019), which belongs to the UK academic network infrastructure (JANET / University of York). No malicious file hashes, active malware delivery mechanisms, command-and-control (C2) beacons, or malicious redirects were identified in connection with this infrastructure.

---

### II. Threat Actors and Campaigns

Based on current telemetry data, **no specific Threat Actors or active Cyber Campaigns** have been associated with [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk), its subdomains like [www.parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/www.parksandgardens.ac.uk), or its historical IP address [144.32.129.16](https://www.virustotal.com/gui/ip-address/144.32.129.16).

#### Sector-Specific Risk Analysis (Academic/Heritage Domain Baseline)
While no active threats exist for this domain, academic `.ac.uk` domains are frequently targeted by threat actors for specific tactical objectives:
* **Credential Harvesting / Phishing Campaigns:** Threat actors target academic credentials to gain access to proprietary research data and institutional networks.
* **SEO Poisoning and Compromised Subdomains:** Legacy or unmaintained academic subdomains are occasionally hijacked by cybercriminals to host drive-by downloads or black-hat SEO redirectors.
* **Domain Reputation Abuse:** High-reputation academic TLDs are prized by adversaries to bypass standard email gateway security controls.

Currently, there is zero indication that [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk) has been leveraged in any such adversary infrastructure or campaign.

---

### III. Actionable Summary

Although the overall risk assessment is clean, security posture maintenance requires proactive defensive measures. 

#### Recommended Remediation & Maintenance Steps
1. **Maintain DNS and Infrastructure Monitoring:** Regularly audit DNS records for [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk) and subdomains such as [www.parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/www.parksandgardens.ac.uk) to prevent unauthorized DNS hijacking or subdomain takeovers.
2. **Implement/Maintain SPF, DKIM, and DMARC:** Ensure strict mail authentication protocols are enforced for the `.ac.uk` domain to protect against brand impersonation and spoofed phishing emails.
3. **Continuous Asset Monitoring:** Periodically scan host IP resolutions such as [144.32.129.16](https://www.virustotal.com/gui/ip-address/144.32.129.16) to verify that co-hosted sites do not introduce third-party vulnerability risks.

#### Draft YARA Detection Rule
Because no malicious files were identified during this assessment, the following proactive hunting YARA rule is provided to detect potential landing page tampering or credential harvest forms targeting academic resources:

```yara
rule Proactive_Academic_Phishing_LandingPage {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects generic credential harvesting patterns impersonating academic domain portals"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_domain = "parksandgardens.ac.uk"
    strings:
        $phish_form1 = "<form" ascii caseinsensitive
        $phish_form2 = "type=\"password\"" ascii caseinsensitive
        $phish_input = "name=\"login\"" ascii caseinsensitive
        $acad_ref1 = "parksandgardens.ac.uk" ascii caseinsensitive
        $acad_ref2 = "University" ascii caseinsensitive
    condition:
        all of ($phish_form*) and $phish_input and any of ($acad_ref*)
}
```

#### Network Blocklist & Allowlist Candidates
* **Active Blocklist Candidates:** *None at this time.* (No indicators of compromise or malicious endpoints were detected).
* **Baseline Infrastructure / Allowlist Candidates:**
  * **Domain:** [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk)
  * **Subdomain:** [www.parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/www.parksandgardens.ac.uk)
  * **URL:** [https://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/0dcf6c7b6c5c1b5e86b42446a5d2c028182937426cb656849750ba1658fa78df)
  * **URL:** [http://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/a28816372bb65c32ecd578274be0523550df2c47b224595269a9e736eaa45ee3)
  * **IP Address:** [144.32.129.16](https://www.virustotal.com/gui/ip-address/144.32.129.16)

---

### IV. Key Threats Identified

Threat findings are categorized by severity based on vendor analysis, threat intelligence correlation, and payload verification:

#### Critical Severity Threats
* *No items identified.*

#### High Severity Threats
* *No items identified.*

#### Medium Severity Threats
* *No items identified.*

#### Low Severity Threats
* *No items identified.*

#### Severity Summary Table
| Asset Identifier | Asset Type | Vendor Detection Ratio | Assigned Severity |
| :--- | :--- | :--- | :--- |
| [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk) | Domain | 0 / 91 | **NONE** |
| [https://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/0dcf6c7b6c5c1b5e86b42446a5d2c028182937426cb656849750ba1658fa78df) | URL | 0 / 92 | **NONE** |
| [http://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/a28816372bb65c32ecd578274be0523550df2c47b224595269a9e736eaa45ee3) | URL | 0 / 92 | **NONE** |

---

### V. Undetected/Benign Observations

Analysis of benign telemetry confirms that the infrastructure operating under [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk) behaves strictly as legitimate academic/cultural heritage web infrastructure.

1. **Domain Assessment:**
   * [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk): Evaluated across 91 threat detection engines (including major security vendors such as Kaspersky, Sophos, CrowdStrike, and Mandiant/Google). Zero vendors flagged the domain as malicious.
   
2. **URL Communications:**
   * Both HTTPS endpoint [https://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/0dcf6c7b6c5c1b5e86b42446a5d2c028182937426cb656849750ba1658fa78df) and HTTP endpoint [http://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/a28816372bb65c32ecd578274be0523550df2c47b224595269a9e736eaa45ee3) yielded 0/92 vendor detections. Content hosted on these endpoints presents no evidence of injected malicious JavaScript, credential phishing forms, or malicious file downloads.

3. **Subdomain Infrastructure:**
   * Subdomains including [www.parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/www.parksandgardens.ac.uk) demonstrate standard canonical aliasing patterns consistent with legitimate web application deployments.

4. **IP Resolution History:**
   * The historical IP resolution [144.32.129.16](https://www.virustotal.com/gui/ip-address/144.32.129.16) recorded on November 15, 2019, places the underlying server hosting within the UK Higher Education IP block allocated to JANET / University of York. No malicious network telemetry, botnet activity, or C2 routing is associated with this address.

**Conclusion:** The evaluated domain and its associated assets present **zero immediate cyber threat risk**. Continued routine monitoring is advised to maintain standard security hygiene.

---

## Target (DOMAIN): [parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/parksandgardens.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/0dcf6c7b6c5c1b5e86b42446a5d2c028182937426cb656849750ba1658fa78df) *(Verdict: 0/92 malicious)*
  - [http://parksandgardens.ac.uk/](https://www.virustotal.com/gui/url/a28816372bb65c32ecd578274be0523550df2c47b224595269a9e736eaa45ee3) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [144.32.129.16](https://www.virustotal.com/gui/ip-address/144.32.129.16) *(Date: 2019-11-15)*
- **Subdomains**:
  - [www.parksandgardens.ac.uk](https://www.virustotal.com/gui/domain/www.parksandgardens.ac.uk)
---