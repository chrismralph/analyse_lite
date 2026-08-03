# GTI Analysis Report
Generated on: 2026-07-31 12:28:34


## Executive AI Risk Report (Gemini)
# Executive Threat Intelligence & Risk Assessment Report

**Target Domain:** [rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rochdalesfc.ac.uk)  
**Assessment Date:** July 31, 2026  
**Analyst:** Senior Cyber Threat Intelligence (CTI) Analyst  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the educational institution domain [rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rochdalesfc.ac.uk) using aggregated Global Threat Intelligence (GTI) and VirusTotal telemetry. 

The evaluation yielded a vendor detection ratio of **0/91**, establishing an overall assessment verdict of **UNDETECTED** with a threat severity rating of **NONE**. Analysis of associated URLs, subdomains, and historical IP resolutions indicates standard operational infrastructure supporting an educational organization (Rochdale Sixth Form College). 

While no active malicious activity, command-and-control (C2) infrastructure, or malware hosting was identified, the exposure of critical administrative infrastructure—such as Virtual Private Networks (VPNs) and Remote Desktop Gateways—represents a inherent external attack surface. Defense teams must maintain continuous monitoring and strict security controls across all exposed remote access endpoints.

---

## II. Threat Actors and Campaigns

Based on the telemetry provided for [rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rochdalesfc.ac.uk), **no active threat actors or malicious campaigns** are currently correlated with this domain or its sub-infrastructure.

* **Attribution & Campaign Correlation:** No indicators of compromise (IOCs) linking this domain to known Advanced Persistent Threat (APT) groups, initial access brokers (IABs), or cybercrime cartels were identified.
* **Sector Threat Context:** Educational domains of this nature are frequently targeted by threat actors seeking initial access via password spraying, phishing against learning management portals (e.g., Virtual Learning Environments / LMS), or exploiting unpatched vulnerabilities in exposed Remote Desktop services. Continuous vigilance is recommended despite the current clean verdict.

---

## III. Actionable Summary

### Prioritized Remediation & Defensive Recommendations
1. **Enforce Multi-Factor Authentication (MFA):** Ensure robust MFA is strictly enforced across all remote access and administrative subdomains, specifically [vpn.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.rochdalesfc.ac.uk), [vpn1.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/vpn1.rochdalesfc.ac.uk), [rdsgw.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rdsgw.rochdalesfc.ac.uk), and [alwayson.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/alwayson.rochdalesfc.ac.uk).
2. **Web Application Firewall (WAF) & CMS Hardening:** Protect CMS instances host under [https://rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/5ec4be5e45dc0feffa2de4073712a3f1600da4d876530187583e9e2128ee39af). Ensure plugins associated with file uploads (e.g., document paths like [https://rochdalesfc.ac.uk/wp-content/uploads/2017/05/Altus-Finance-Director-Job-Description.pdf](https://www.virustotal.com/gui/url/5e19d7cf0e8b7454f9fc14da07bc4cf0c75973ac87a4a6786fc30c2fd864f4f0)) are frequently updated to mitigate WordPress/CMS vulnerabilities.
3. **HTTP to HTTPS Redirection:** Secure HTTP instances such as [http://cedar.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/46083ab7d6115b0d34b6ccd6488426bac07bfde491f3bdf02598c6c2a3ab305a) and [http://www.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/29182c62570047ea91188c1286493e716db18cad5ca7336a3bc3f915fd364720) by enforcing strict HTTPS/HSTS policies.

### Proactive Detection Engineering (YARA Rule)
The following YARA rule is crafted to proactively detect suspicious JavaScript objects or execution elements within PDF documents hosted on educational portals:

```yara
rule Suspicious_PDF_Embedded_JavaScript {
    meta:
        description = "Detects embedded JavaScript streams within PDF files uploaded to web servers"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $pdf_header = { 25 50 44 46 }
        $js_stream1 = "/JavaScript" ascii wide
        $js_stream2 = "/JS" ascii wide
        $action = "/Action" ascii wide
    condition:
        $pdf_header at 0 and ($js_stream1 or $js_stream2) and $action
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following IP addresses are historical resolution endpoints for [rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rochdalesfc.ac.uk). They are clean, but listed here for asset inventory auditing and SIEM traffic profiling:*
* [34.250.43.194](https://www.virustotal.com/gui/ip-address/34.250.43.194) (Amazon AWS infrastructure - 2021-11-17)
* [185.59.60.222](https://www.virustotal.com/gui/ip-address/185.59.60.222) (2021-02-23)
* [52.57.55.47](https://www.virustotal.com/gui/ip-address/52.57.55.47) (Amazon AWS infrastructure - 2019-11-28)
* [88.98.26.27](https://www.virustotal.com/gui/ip-address/88.98.26.27) (2015-08-07)

---

## IV. Key Threats Identified

A breakdown of findings categorized by severity level:

### Critical Severity Threats
* **None Identified.** Zero malicious engine detections across all scanned infrastructure.

### High Severity Threats
* **None Identified.**

### Medium Severity Threats
* **None Identified.**

### Low / Informational Severity (Attack Surface Exposure)
* **Remote Management Access Infrastructure:** 
  The presence of publicly accessible endpoints including [vpn.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.rochdalesfc.ac.uk), [vpn1.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/vpn1.rochdalesfc.ac.uk), [alwayson.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/alwayson.rochdalesfc.ac.uk), and Remote Desktop Gateway [rdsgw.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rdsgw.rochdalesfc.ac.uk) increases exposure to potential brute-force, password-spraying, or zero-day exploitation risks.
* **Malformed Protocol Endpoint:** 
  Telemetry observed a URL entry formatted with inline credentials/user parameters: [http://studentadmin@rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/2a6c9ffdbc682fa663c8308c2a46e95bbf2e136f37fff800895b6864662cd5cb). While returning 0/96 vendor detections, non-standard userinfo strings in web requests can occasionally be leveraged in user-obfuscation phishing tactics.

---

## V. Undetected / Benign Observations

All observed subdomains and associated URLs demonstrate standard academic operational characteristics. The key subdomains and URLs analyzed include:

### 1. Learning Management & Academic Portals
* [https://vle.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/26beb07c7510ab236d6a0bf9a9e5f62a619ae8df4407646334dbef08334e2f1f) (0/93 vendors)
* [moodle.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rochdalesfc.ac.uk)
* [lms.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/lms.rochdalesfc.ac.uk)
* [https://cedar.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/29718b795724be5161379af82ac5effead6c58d8d0c866da39d25b946f6b49fd) & [http://cedar.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/46083ab7d6115b0d34b6ccd6488426bac07bfde491f3bdf02598c6c2a3ab305a) (0/96 vendors)
* [cedartest.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest.rochdalesfc.ac.uk)

### 2. General Public Web & Administrative Content
* [https://www.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/21a1edac721be91af819d11ea84e8395ee1f168e9077a467ad8b739aa72a44b6) (0/97 vendors)
* [https://rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/5ec4be5e45dc0feffa2de4073712a3f1600da4d876530187583e9e2128ee39af) & [http://rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/5660f29b476e9a12167531647f25407062c79f66cb410a11a69dbc450912f963) (0/96 vendors)
* [https://rochdalesfc.ac.uk/courses/](https://www.virustotal.com/gui/url/2c10142b41fb34ce4c978b0678446a468875606d4a2a6cef011944f17ee5cbf1) (0/93 vendors)
* [https://rochdalesfc.ac.uk/a-new-secondary-school-for-middleton/](https://www.virustotal.com/gui/url/3e3747bcd4d63181a9ccc82724c6df94a36c2fddfe56be2bbceca581b65c8a7f) (0/89 vendors)
* [https://rochdalesfc.ac.uk/coursepage/?id=26](https://www.virustotal.com/gui/url/993bf2abb2dc6316a1953a1fa19d7e95fc7a0698f98c11b12bdfa3e4754a50c9) (0/83 vendors)
* [https://rochdalesfc.ac.uk/contact/](https://www.virustotal.com/gui/url/12bf130a569ba2d9e96d792f75c5a7d10d9288cf6987ad1858439232349a8f3d) (0/83 vendors)
* [https://rochdalesfc.ac.uk/who-we-are/](https://www.virustotal.com/gui/url/2d8e2b669e7748b60f3295b2943cb47d5eb295bf4be2fde319b8fe7856b7f478) (0/71 vendors)
* Document storage: [https://rochdalesfc.ac.uk/wp-content/uploads/2017/05/Altus-Finance-Director-Job-Description.pdf](https://www.virustotal.com/gui/url/5e19d7cf0e8b7454f9fc14da07bc4cf0c75973ac87a4a6786fc30c2fd864f4f0) (0/71 vendors)

### 3. IT Infrastructure & Communication Subdomains
* [drive.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/drive.rochdalesfc.ac.uk)
* [g.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/g.rochdalesfc.ac.uk)
* [enterpriseenrollment.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.rochdalesfc.ac.uk)
* [da.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/da.rochdalesfc.ac.uk)
* [sip.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/sip.rochdalesfc.ac.uk)
* [autodiscover.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rochdalesfc.ac.uk)
* [blog.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/blog.rochdalesfc.ac.uk)
* [it.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/it.rochdalesfc.ac.uk)

**Conclusion:** The infrastructure supporting [rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rochdalesfc.ac.uk) exhibits no operational indicators of malicious intent or compromise. Routine exposure maintenance and asset hardening remain the recommended security baseline.

---

## Target (DOMAIN): [rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rochdalesfc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/29182c62570047ea91188c1286493e716db18cad5ca7336a3bc3f915fd364720) *(Verdict: 0/92 malicious)*
  - [https://vle.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/26beb07c7510ab236d6a0bf9a9e5f62a619ae8df4407646334dbef08334e2f1f) *(Verdict: 0/93 malicious)*
  - [https://www.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/21a1edac721be91af819d11ea84e8395ee1f168e9077a467ad8b739aa72a44b6) *(Verdict: 0/97 malicious)*
  - [https://cedar.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/29718b795724be5161379af82ac5effead6c58d8d0c866da39d25b946f6b49fd) *(Verdict: 0/96 malicious)*
  - [http://cedar.rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/46083ab7d6115b0d34b6ccd6488426bac07bfde491f3bdf02598c6c2a3ab305a) *(Verdict: 0/96 malicious)*
  - [https://rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/5ec4be5e45dc0feffa2de4073712a3f1600da4d876530187583e9e2128ee39af) *(Verdict: 0/96 malicious)*
  - [http://studentadmin@rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/2a6c9ffdbc682fa663c8308c2a46e95bbf2e136f37fff800895b6864662cd5cb) *(Verdict: 0/96 malicious)*
  - [http://rochdalesfc.ac.uk/](https://www.virustotal.com/gui/url/5660f29b476e9a12167531647f25407062c79f66cb410a11a69dbc450912f963) *(Verdict: 0/96 malicious)*
  - [https://rochdalesfc.ac.uk/courses/](https://www.virustotal.com/gui/url/2c10142b41fb34ce4c978b0678446a468875606d4a2a6cef011944f17ee5cbf1) *(Verdict: 0/93 malicious)*
  - [https://rochdalesfc.ac.uk/a-new-secondary-school-for-middleton/](https://www.virustotal.com/gui/url/3e3747bcd4d63181a9ccc82724c6df94a36c2fddfe56be2bbceca581b65c8a7f) *(Verdict: 0/89 malicious)*
  - [https://rochdalesfc.ac.uk/coursepage/?id=26](https://www.virustotal.com/gui/url/993bf2abb2dc6316a1953a1fa19d7e95fc7a0698f98c11b12bdfa3e4754a50c9) *(Verdict: 0/83 malicious)*
  - [https://rochdalesfc.ac.uk/contact/](https://www.virustotal.com/gui/url/12bf130a569ba2d9e96d792f75c5a7d10d9288cf6987ad1858439232349a8f3d) *(Verdict: 0/83 malicious)*
  - [https://rochdalesfc.ac.uk/who-we-are/](https://www.virustotal.com/gui/url/2d8e2b669e7748b60f3295b2943cb47d5eb295bf4be2fde319b8fe7856b7f478) *(Verdict: 0/71 malicious)*
  - [https://rochdalesfc.ac.uk/wp-content/uploads/2017/05/Altus-Finance-Director-Job-Description.pdf](https://www.virustotal.com/gui/url/5e19d7cf0e8b7454f9fc14da07bc4cf0c75973ac87a4a6786fc30c2fd864f4f0) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [34.250.43.194](https://www.virustotal.com/gui/ip-address/34.250.43.194) *(Date: 2021-11-17)*
  - [185.59.60.222](https://www.virustotal.com/gui/ip-address/185.59.60.222) *(Date: 2021-02-23)*
  - [52.57.55.47](https://www.virustotal.com/gui/ip-address/52.57.55.47) *(Date: 2019-11-28)*
  - [88.98.26.27](https://www.virustotal.com/gui/ip-address/88.98.26.27) *(Date: 2015-08-07)*
- **Subdomains**:
  - [drive.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/drive.rochdalesfc.ac.uk)
  - [g.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/g.rochdalesfc.ac.uk)
  - [moodle.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/moodle.rochdalesfc.ac.uk)
  - [enterpriseenrollment.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.rochdalesfc.ac.uk)
  - [da.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/da.rochdalesfc.ac.uk)
  - [sip.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/sip.rochdalesfc.ac.uk)
  - [vpn1.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/vpn1.rochdalesfc.ac.uk)
  - [cedartest.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/cedartest.rochdalesfc.ac.uk)
  - [rdsgw.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/rdsgw.rochdalesfc.ac.uk)
  - [vpn.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/vpn.rochdalesfc.ac.uk)
  - [alwayson.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/alwayson.rochdalesfc.ac.uk)
  - [autodiscover.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.rochdalesfc.ac.uk)
  - [blog.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/blog.rochdalesfc.ac.uk)
  - [it.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/it.rochdalesfc.ac.uk)
  - [lms.rochdalesfc.ac.uk](https://www.virustotal.com/gui/domain/lms.rochdalesfc.ac.uk)
---