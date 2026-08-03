# GTI Analysis Report
Generated on: 2026-07-31 13:36:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

An in-depth security analysis was conducted on the domain target **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)** utilizing global threat intelligence (GTI) aggregated datasets. The assessment evaluated the target's domain reputation, associated infrastructure resolutions, communicating subdomains, and historical endpoint health.

### Key Findings
* **Overall Verdict**: **UNDETECTED / BENIGN** (0/91 security vendors flagged the primary domain as malicious).
* **Overall Severity**: **NONE**
* **Target Profile**: The target domain **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)** represents an academic entity affiliated with St Chad’s College, Durham University.
* **Infrastructure Assessment**: Historical IP resolutions demonstrate cloud migration patterns from traditional hosting infrastructure to Google Cloud Platform (GCP). Subdomains reflect typical institutional infrastructure (e.g., alumni portal, Junior Common Room, and Senior/Postgraduate Common Room services).
* **Threat Activity**: No active malicious files, compromised endpoints, active C2 operations, or phishing hostings were detected in the telemetry provided.

---

## II. Threat Actors and Campaigns

Based on the provided dataset, **no explicit Threat Actors or Threat Campaigns** are linked to **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)** or its associated infrastructure.

### Tactical Context & Surface Analysis
While no threat actor footprint (e.g., APT activity, cybercrime syndicates) is currently associated with **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)**, academic infrastructure frequently remains an attractive target for threat actors for the following reasons:
1. **Credential Harvesting Campaigns**: Subdomains such as **[alumni.stchads.ac.uk](https://www.virustotal.com/gui/domain/alumni.stchads.ac.uk)** are common targets for spear-phishing actors seeking to harvest user credentials.
2. **Dangling DNS / Subdomain Hijacking**: Legacy subdomains such as **[oldwebsite.stchads.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.stchads.ac.uk)** can represent an operational risk if DNS CNAMEs point to decommissioned third-party cloud instances, enabling takeover attacks.

Currently, vendor consensus confirms zero threat actor activity across all infrastructure endpoints linked to this domain.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Recommendations

1. **Subdomain Lifecycle Management (Informational Defense)**:
   * Perform an audit on legacy subdomains, specifically **[oldwebsite.stchads.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.stchads.ac.uk)**, to ensure DNS entries do not resolve to unclaimed third-party cloud resources (dangling DNS risk).
   * Verify that decommissioned subdomains are unlinked from active routing tables.

2. **DNS & Infrastructure Hygiene**:
   * Review current DNS records for **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)** to ensure robust SPF, DKIM, and DMARC (`p=reject` or `p=quarantine`) policies are enforced to prevent email spoofing targeting alumni and staff endpoints.
   * Continuous monitoring of historical IP infrastructure including **[35.227.249.147](https://www.virustotal.com/gui/ip-address/35.227.249.147)** and **[35.214.95.101](https://www.virustotal.com/gui/ip-address/35.214.95.101)**.

### Proactive Detection Engineering (YARA Rule Syntax)

To maintain proactive surveillance against potential web shell deployments or credential harvester forms targeting higher-education login web assets (e.g., portal pages under **[alumni.stchads.ac.uk](https://www.virustotal.com/gui/domain/alumni.stchads.ac.uk)**), the following YARA rules are crafted for endpoint and web server inspect monitoring:

```yara
rule Web_Academic_Phishing_Form_Detector {
    meta:
        description = "Detects generic credential harvesting forms impersonating academic web portals"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"
        target_domain = "stchads.ac.uk"

    strings:
        $p1 = "<form" ascii case-insensitive
        $p2 = "type=\"password\"" ascii case-insensitive
        $p3 = "method=\"post\"" ascii case-insensitive
        $s1 = "stchads" ascii case-insensitive
        $s2 = "login" ascii case-insensitive
        $s3 = "single sign-on" ascii case-insensitive

    condition:
        all of ($p*) and 2 of ($s*)
}
```

```yara
rule Suspicious_Webshell_Academic_Infrastructure {
    meta:
        description = "Detects common PHP webshell indicators on web server directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"

    strings:
        $php = "<?php" ascii
        $s1 = "passthru" ascii
        $s2 = "shell_exec" ascii
        $s3 = "system(" ascii
        $s4 = "base64_decode" ascii
        $s5 = "eval(" ascii

    condition:
        $php at 0 and 3 of ($s*)
}
```

### Network Blocklist Candidates

> **Note**: Because zero security vendors have flagged these assets as malicious, active perimeter blocking is **not recommended** at this time to prevent disruption of legitimate academic traffic. The following list represents the complete network infrastructure associated with **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)** for threat hunting and telemetry logging baseline.

#### Infrastructure IP Addresses (For Monitoring Log Baselines):
* **[35.227.249.147](https://www.virustotal.com/gui/ip-address/35.227.249.147)** (Google Cloud Platform - Last observed: 2023-09-15)
* **[35.214.95.101](https://www.virustotal.com/gui/ip-address/35.214.95.101)** (Google Cloud Platform - Last observed: 2021-08-24)
* **[31.170.123.10](https://www.virustotal.com/gui/ip-address/31.170.123.10)** (Hostinger/Legacy Hosting - Last observed: 2019-09-28)
* **[81.95.157.177](https://www.virustotal.com/gui/ip-address/81.95.157.177)** (Legacy Infrastructure - Last observed: 2015-11-12)

#### Domains / Subdomains for Baseline Monitoring:
* **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)**
* **[www.stchads.ac.uk](https://www.virustotal.com/gui/domain/www.stchads.ac.uk)**
* **[alumni.stchads.ac.uk](https://www.virustotal.com/gui/domain/alumni.stchads.ac.uk)**
* **[jcr.stchads.ac.uk](https://www.virustotal.com/gui/domain/jcr.stchads.ac.uk)**
* **[mcr.stchads.ac.uk](https://www.virustotal.com/gui/domain/mcr.stchads.ac.uk)**
* **[dcamp.stchads.ac.uk](https://www.virustotal.com/gui/domain/dcamp.stchads.ac.uk)**
* **[oldwebsite.stchads.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.stchads.ac.uk)**

---

## IV. Key Threats Identified

A comprehensive evaluation across security engines yielded **no active malicious files or malware samples** associated with the target infrastructure.

### Risk Analysis Categorization

#### Critical Severity
* *No threats identified.*

#### High Severity
* *No threats identified.*

#### Medium Severity
* *No threats identified.*

#### Low / Informational Risk
* **Legacy Subdomain Exposure**: The subdomains **[oldwebsite.stchads.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.stchads.ac.uk)** and **[dcamp.stchads.ac.uk](https://www.virustotal.com/gui/domain/dcamp.stchads.ac.uk)** represent unmanaged or legacy digital assets. Unmonitored endpoints often lack modern patch schedules and present opportunities for initial access brokers if left active unnecessarily.

---

## V. Undetected/Benign Observations

All observed endpoints, associated URLs, historical IP addresses, and subdomains are classified as **UNDETECTED** and show no signs of compromise or malicious intent across 90+ security vendor engines.

### Evaluated Web Resources (0 Detections)
* **[https://stchads.ac.uk/](https://www.virustotal.com/gui/url/2523219a42521c85468be4aa3a910556bf4fe101bc8dbbf03f7e1f1fc1f0d8e5)** - 0/92 vendor detections. Primary root HTTPS endpoint.
* **[http://stchads.ac.uk/](https://www.virustotal.com/gui/url/6f49a346793aba8371ac88cc1c05c0eb97917eb5179137dcc0d1346450707322)** - 0/92 vendor detections. Standard HTTP redirect entry point.
* **[https://www.stchads.ac.uk/](https://www.virustotal.com/gui/url/b689acba73b6a47fcb898c791d669655637139b6fac81f2ef75aa2a5db99da9e)** - 0/93 vendor detections. Main web portal interface.
* **[https://alumni.stchads.ac.uk/](https://www.virustotal.com/gui/url/11e140efe3020542040c1cd77272045dce11b6b6b234a6d5c68873e9ae848c09)** - 0/97 vendor detections. Institutional alumni relations web application.
* **[http://stchads.ac.uk/fellowships.html](https://www.virustotal.com/gui/url/f4983a2a34d0e6f028a96fa79214c8d7e7d881df32145f5f0006402004e1faa3)** - 0/91 vendor detections. Static informational page hosted on the primary web server.

### Subdomain Infrastructure Analysis
* **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)**: Apex academic domain.
* **[www.stchads.ac.uk](https://www.virustotal.com/gui/domain/www.stchads.ac.uk)**: Production web server.
* **[alumni.stchads.ac.uk](https://www.virustotal.com/gui/domain/alumni.stchads.ac.uk)**: Community and alumni portal.
* **[jcr.stchads.ac.uk](https://www.virustotal.com/gui/domain/jcr.stchads.ac.uk)** & **[mcr.stchads.ac.uk](https://www.virustotal.com/gui/domain/mcr.stchads.ac.uk)**: Common Room student body management web applications.
* **[dcamp.stchads.ac.uk](https://www.virustotal.com/gui/domain/dcamp.stchads.ac.uk)**: Specialized internal or departmental resource host.
* **[oldwebsite.stchads.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.stchads.ac.uk)**: Legacy web hosting service.

### Historical IP Resolution Analysis
* **[35.227.249.147](https://www.virustotal.com/gui/ip-address/35.227.249.147)**: Google Cloud Platform (us-east1 / Europe cluster routing). Active in late 2023.
* **[35.214.95.101](https://www.virustotal.com/gui/ip-address/35.214.95.101)**: Google Cloud Platform (europe-west2 - UK region). Active in 2021.
* **[31.170.123.10](https://www.virustotal.com/gui/ip-address/31.170.123.10)**: Shared Web Hosting infrastructure (Hostinger). Active in 2019.
* **[81.95.157.177](https://www.virustotal.com/gui/ip-address/81.95.157.177)**: Legacy UK-based hosting infrastructure. Active in 2015.

### Conclusion
The target domain **[stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)** exhibits a healthy security posture with zero current indicators of compromise (IoCs). Routine security maintenance and monitoring of historical subdomains remain the primary operational recommendations.

---

## Target (DOMAIN): [stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stchads.ac.uk/](https://www.virustotal.com/gui/url/2523219a42521c85468be4aa3a910556bf4fe101bc8dbbf03f7e1f1fc1f0d8e5) *(Verdict: 0/92 malicious)*
  - [http://stchads.ac.uk/](https://www.virustotal.com/gui/url/6f49a346793aba8371ac88cc1c05c0eb97917eb5179137dcc0d1346450707322) *(Verdict: 0/92 malicious)*
  - [https://www.stchads.ac.uk/](https://www.virustotal.com/gui/url/b689acba73b6a47fcb898c791d669655637139b6fac81f2ef75aa2a5db99da9e) *(Verdict: 0/93 malicious)*
  - [https://alumni.stchads.ac.uk/](https://www.virustotal.com/gui/url/11e140efe3020542040c1cd77272045dce11b6b6b234a6d5c68873e9ae848c09) *(Verdict: 0/97 malicious)*
  - [http://stchads.ac.uk/fellowships.html](https://www.virustotal.com/gui/url/f4983a2a34d0e6f028a96fa79214c8d7e7d881df32145f5f0006402004e1faa3) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [35.227.249.147](https://www.virustotal.com/gui/ip-address/35.227.249.147) *(Date: 2023-09-15)*
  - [35.214.95.101](https://www.virustotal.com/gui/ip-address/35.214.95.101) *(Date: 2021-08-24)*
  - [31.170.123.10](https://www.virustotal.com/gui/ip-address/31.170.123.10) *(Date: 2019-09-28)*
  - [81.95.157.177](https://www.virustotal.com/gui/ip-address/81.95.157.177) *(Date: 2015-11-12)*
- **Subdomains**:
  - [stchads.ac.uk](https://www.virustotal.com/gui/domain/stchads.ac.uk)
  - [oldwebsite.stchads.ac.uk](https://www.virustotal.com/gui/domain/oldwebsite.stchads.ac.uk)
  - [dcamp.stchads.ac.uk](https://www.virustotal.com/gui/domain/dcamp.stchads.ac.uk)
  - [jcr.stchads.ac.uk](https://www.virustotal.com/gui/domain/jcr.stchads.ac.uk)
  - [mcr.stchads.ac.uk](https://www.virustotal.com/gui/domain/mcr.stchads.ac.uk)
  - [alumni.stchads.ac.uk](https://www.virustotal.com/gui/domain/alumni.stchads.ac.uk)
  - [www.stchads.ac.uk](https://www.virustotal.com/gui/domain/www.stchads.ac.uk)
---