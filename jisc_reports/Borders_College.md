# GTI Analysis Report
Generated on: 2026-07-31 12:51:41


## Executive AI Risk Report (Gemini)
# Executive Risk Report

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date:** 2026-07-31  
**Dataset:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Assessment  

---

## I. Executive Summary

This report delivers a threat intelligence analysis based on telemetry data gathered for three primary internet-facing target domains belonging to the UK higher education sector: [bolt.ac.uk](https://www.virustotal.com/gui/domain/bolt.ac.uk), [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk), and [scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/scottishborderscampus.ac.uk).

Key findings from the GTI analysis indicate a clean security baseline:
- **Zero Malicious Flags:** 0 out of 91 security vendors flagged any of the target primary domains as malicious.
- **Verdict:** All target domains are assessed as **UNDETECTED** with a threat severity level of **NONE**.
- **Shared Infrastructure:** The targets share historical and active web hosting infrastructure, notably IP addresses [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) and [212.227.95.133](https://www.virustotal.com/gui/ip-address/212.227.95.133) (associated with standard web hosting providers such as IONOS / 1&1).
- **Attack Surface Exposure:** While no malicious payloads, command-and-control (C2) nodes, or threat campaigns were identified, the infrastructure reveals a broad operational attack surface across multiple exposed subdomains (e.g., remote access endpoints, building management systems, VPNs, and mail interfaces).

Overall risk assessment for the target ecosystem remains **LOW**, with recommendations focused on preventative surface management and continuous asset monitoring.

---

## II. Threat Actors and Campaigns

Based on the provided telemetry, **no specific Threat Actors or active Cyber Campaigns were detected** in connection with the analyzed domains, URLs, or IP addresses. 

### Contextual Attack Surface Vulnerability
Although no threat group is currently linked to these assets, educational infrastructure such as [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk) represents a frequent target for opportunistic threat actors (e.g., Initial Access Brokers, Ransomware Affiliates, and Credential Harvesters). 

Specific targets of potential interest within this infrastructure include:
- **Credential Harvesting Targets:** Student and staff entry points such as [http://bolt.ac.uk/current-students/student-portal/](https://www.virustotal.com/gui/url/83a523c59fd7ce3a922b39d28531817f2453c9f5df1df052ae665ff6361c0ea6) and [http://bolt.ac.uk/staff/college-email/](https://www.virustotal.com/gui/url/988fa5ac498c6dcde60e873a8a63383c3e832a000932051bb8b69b8023ddffd4).
- **Remote Access Exploitation:** Gateway interfaces such as [vpn.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.borderscollege.ac.uk), [vpn2.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn2.borderscollege.ac.uk), and [remote.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/remote.borderscollege.ac.uk).
- **Operational Technology / Infrastructure Control:** Subdomains managing physical/academic operations, such as [sbc-1013-bms.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sbc-1013-bms.borderscollege.ac.uk) (Building Management System) and [celcat.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/celcat.borderscollege.ac.uk) (Timetabling system).

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps

1. **Enforce HTTPS across all HTTP Endpoints:** Legacy HTTP URLs such as [http://bolt.ac.uk/](https://www.virustotal.com/gui/url/1b0c40366bca6d630893b7f3a3f243149e958fddfb7581b1a000678baad7940c) and [http://borderscollege.ac.uk/](https://www.virustotal.com/gui/url/777f137bc2bce9aaa703cfe76e717f5539b1f95d07bf89518fab59cb3f602b02) should implement strict HTTP Strict Transport Security (HSTS) redirects to encrypted endpoints.
2. **Secure Remote Access Points:** Audit authentication policies on [vpn.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.borderscollege.ac.uk) and [remote.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/remote.borderscollege.ac.uk), enforcing mandatory Multi-Factor Authentication (MFA).
3. **Restrict OT / BMS Surface Exposure:** Isolate [sbc-1013-bms.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sbc-1013-bms.borderscollege.ac.uk) behind internal networks or strict IP allowlisting to prevent direct internet exposure of administrative interfaces.
4. **Deploy Proactive Endpoint & Web Detection:** Implement monitoring rules to detect web shell activity or phishing attempts targeting academic login portals.

### Draft YARA Detection Syntax

Although no active malware files were found in the dataset, the following detection rule is provided to proactively monitor academic web servers for unauthorized credential harvesting scripts and PHP web shell implementations:

```yara
rule Academic_Portal_WebShell_And_Phishing_Hunter {
    meta:
        description = "Proactive detection for compromised web portals and embedded webshell scripts on educational web servers."
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"

    strings:
        $portal1 = "student-portal" ascii wide nocase
        $portal2 = "college-email" ascii wide nocase
        $shell1 = "eval(base64_decode(" ascii wide
        $shell2 = "passthru(" ascii wide
        $shell3 = "shell_exec(" ascii wide
        $phish1 = "type=\"password\" name=\"passwd\"" ascii wide nocase

    condition:
        any of ($portal*) and any of ($shell*, $phish1)
}
```

### Network Blocklist Candidates

> **CRITICAL WARNING:** **Do NOT block the IP addresses or domains listed below.** All identified IPs and domains correspond to clean, legitimate educational infrastructure. Adding these to blocklists will cause operational disruption and self-inflicted denial-of-service.

#### Identified Institutional Infrastructure (For Telemetry Monitoring / Allowlisting):
- **Primary Domains:**
  - [bolt.ac.uk](https://www.virustotal.com/gui/domain/bolt.ac.uk)
  - [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk)
  - [scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/scottishborderscampus.ac.uk)
- **Resolved IP Infrastructure:**
  - [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234)
  - [178.239.165.202](https://www.virustotal.com/gui/ip-address/178.239.165.202)
  - [18.133.200.227](https://www.virustotal.com/gui/ip-address/18.133.200.227)
  - [212.227.95.133](https://www.virustotal.com/gui/ip-address/212.227.95.133)
  - [178.239.164.152](https://www.virustotal.com/gui/ip-address/178.239.164.152)

---

## IV. Key Threats Identified

The dataset was analyzed for malicious binaries, scripts, and network indicators. Findings are categorized by severity:

### Critical Severity
*No threats identified.*

### High Severity
*No threats identified.*

### Medium / Low Severity
- **Unencrypted HTTP Services:** Detections show plain HTTP web interactions across several targets, including [http://bolt.ac.uk/](https://www.virustotal.com/gui/url/1b0c40366bca6d630893b7f3a3f243149e958fddfb7581b1a000678baad7940c), [http://borderscollege.ac.uk/](https://www.virustotal.com/gui/url/777f137bc2bce9aaa703cfe76e717f5539b1f95d07bf89518fab59cb3f602b02), and [http://scottishborderscampus.ac.uk/](https://www.virustotal.com/gui/url/4c00b75c4db85dd929e219c47577cd2c37235d1ffe719bf729ba6773bbc40aa4). Unencrypted endpoints present minor risks regarding man-in-the-middle (MitM) positioning or credential interception on public networks.

---

## V. Undetected/Benign Observations

All targets and associated endpoints evaluated in this dataset returned clean verdicts. Below is an inventory and contextual analysis of the observed infrastructure:

### Target 1: [bolt.ac.uk](https://www.virustotal.com/gui/domain/bolt.ac.uk)
- **Verdict:** UNDETECTED (0/91 vendors flagged)
- **Subdomains:** [www.bolt.ac.uk](https://www.virustotal.com/gui/domain/www.bolt.ac.uk)
- **Associated URLs:**
  - [http://bolt.ac.uk/](https://www.virustotal.com/gui/url/1b0c40366bca6d630893b7f3a3f243149e958fddfb7581b1a000678baad7940c) *(0/87 malicious)*
  - [http://bolt.ac.uk/staff/college-email/](https://www.virustotal.com/gui/url/988fa5ac498c6dcde60e873a8a63383c3e832a000932051bb8b69b8023ddffd4) *(0/98 malicious)*
  - [http://bolt.ac.uk/about-our-college/equality-matters/](https://www.virustotal.com/gui/url/85656d1c55ac32dd78d2e2112c6748e5ad27a77491c84c6b56573a96d2b9889c) *(0/88 malicious)*
  - [http://bolt.ac.uk/current-students/student-portal/](https://www.virustotal.com/gui/url/83a523c59fd7ce3a922b39d28531817f2453c9f5df1df052ae665ff6361c0ea6) *(0/93 malicious)*
- **Resolved IPs:** [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) *(2019-12-04)*, [178.239.165.202](https://www.virustotal.com/gui/ip-address/178.239.165.202) *(2019-09-16)*

### Target 2: [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk)
- **Verdict:** UNDETECTED (0/91 vendors flagged)
- **Associated URLs:**
  - [http://borderscollege.ac.uk/](https://www.virustotal.com/gui/url/777f137bc2bce9aaa703cfe76e717f5539b1f95d07bf89518fab59cb3f602b02) *(0/92 malicious)*
  - [https://borderscollege.ac.uk/](https://www.virustotal.com/gui/url/6f206a6917b9d0a05ed0df63768682a9a319db19f9ca3d29dd9cbb612d0a532c) *(0/92 malicious)*
  - [https://www.borderscollege.ac.uk/](https://www.virustotal.com/gui/url/cfa88b1698e90ac18e11aad2946aee69b2d230c7d39038ec4cda99509b3b889f) *(0/93 malicious)*
  - [http://www.borderscollege.ac.uk/](https://www.virustotal.com/gui/url/af4af752d8649f0d7e8f7cfc7847f14ed045d301a2de7c68640ab85c22482d36) *(0/93 malicious)*
- **Resolved IPs:** [18.133.200.227](https://www.virustotal.com/gui/ip-address/18.133.200.227) *(2021-12-09)*, [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) *(2019-12-25)*, [212.227.95.133](https://www.virustotal.com/gui/ip-address/212.227.95.133) *(2019-09-05)*, [178.239.164.152](https://www.virustotal.com/gui/ip-address/178.239.164.152) *(2013-05-14)*
- **Discovered Subdomains:**
  - Security / Email Standards: [mta-sts.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.borderscollege.ac.uk), [mail.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/mail.borderscollege.ac.uk)
  - Remote Access & Gateways: [vpn.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.borderscollege.ac.uk), [vpn2.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn2.borderscollege.ac.uk), [remote.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/remote.borderscollege.ac.uk), [webaccess.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/webaccess.borderscollege.ac.uk)
  - Internal Systems / Operational Infrastructure: [sbc-1013-bms.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sbc-1013-bms.borderscollege.ac.uk), [uptime.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/uptime.borderscollege.ac.uk), [guestwifi.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/guestwifi.borderscollege.ac.uk), [online.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/online.borderscollege.ac.uk), [celcat.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/celcat.borderscollege.ac.uk), [dev.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/dev.borderscollege.ac.uk), [sbc-cln.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sbc-cln.borderscollege.ac.uk), [sip.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sip.borderscollege.ac.uk), [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk)

### Target 3: [scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/scottishborderscampus.ac.uk)
- **Verdict:** UNDETECTED (0/91 vendors flagged)
- **Subdomains:** [scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/scottishborderscampus.ac.uk), [www.scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/www.scottishborderscampus.ac.uk)
- **Associated URLs:**
  - [http://scottishborderscampus.ac.uk/](https://www.virustotal.com/gui/url/4c00b75c4db85dd929e219c47577cd2c37235d1ffe719bf729ba6773bbc40aa4) *(0/92 malicious)*
  - [https://scottishborderscampus.ac.uk/](https://www.virustotal.com/gui/url/5b9baffa7deb1d84f85c39d48ea9dba31be114e3c7888e53f98cc78fb465790e) *(0/92 malicious)*
- **Resolved IPs:** [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) *(2019-10-30)*, [212.227.95.133](https://www.virustotal.com/gui/ip-address/212.227.95.133) *(2019-09-29)*

### Conclusion
The target domains represent legitimate, uncompromised public higher education web infrastructure. Regular attack surface audits and web access security posture management are recommended to maintain this security posture.

---

## Target (DOMAIN): [bolt.ac.uk](https://www.virustotal.com/gui/domain/bolt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bolt.ac.uk/staff/college-email/](https://www.virustotal.com/gui/url/988fa5ac498c6dcde60e873a8a63383c3e832a000932051bb8b69b8023ddffd4) *(Verdict: 0/98 malicious)*
  - [http://bolt.ac.uk/about-our-college/equality-matters/](https://www.virustotal.com/gui/url/85656d1c55ac32dd78d2e2112c6748e5ad27a77491c84c6b56573a96d2b9889c) *(Verdict: 0/88 malicious)*
  - [http://bolt.ac.uk/](https://www.virustotal.com/gui/url/1b0c40366bca6d630893b7f3a3f243149e958fddfb7581b1a000678baad7940c) *(Verdict: 0/87 malicious)*
  - [http://bolt.ac.uk/current-students/student-portal/](https://www.virustotal.com/gui/url/83a523c59fd7ce3a922b39d28531817f2453c9f5df1df052ae665ff6361c0ea6) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) *(Date: 2019-12-04)*
  - [178.239.165.202](https://www.virustotal.com/gui/ip-address/178.239.165.202) *(Date: 2019-09-16)*
- **Subdomains**:
  - [www.bolt.ac.uk](https://www.virustotal.com/gui/domain/www.bolt.ac.uk)
---
## Target (DOMAIN): [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://borderscollege.ac.uk/](https://www.virustotal.com/gui/url/777f137bc2bce9aaa703cfe76e717f5539b1f95d07bf89518fab59cb3f602b02) *(Verdict: 0/92 malicious)*
  - [https://borderscollege.ac.uk/](https://www.virustotal.com/gui/url/6f206a6917b9d0a05ed0df63768682a9a319db19f9ca3d29dd9cbb612d0a532c) *(Verdict: 0/92 malicious)*
  - [https://www.borderscollege.ac.uk/](https://www.virustotal.com/gui/url/cfa88b1698e90ac18e11aad2946aee69b2d230c7d39038ec4cda99509b3b889f) *(Verdict: 0/93 malicious)*
  - [http://www.borderscollege.ac.uk/](https://www.virustotal.com/gui/url/af4af752d8649f0d7e8f7cfc7847f14ed045d301a2de7c68640ab85c22482d36) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [18.133.200.227](https://www.virustotal.com/gui/ip-address/18.133.200.227) *(Date: 2021-12-09)*
  - [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) *(Date: 2019-12-25)*
  - [212.227.95.133](https://www.virustotal.com/gui/ip-address/212.227.95.133) *(Date: 2019-09-05)*
  - [178.239.164.152](https://www.virustotal.com/gui/ip-address/178.239.164.152) *(Date: 2013-05-14)*
- **Subdomains**:
  - [mta-sts.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.borderscollege.ac.uk)
  - [sbc-1013-bms.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sbc-1013-bms.borderscollege.ac.uk)
  - [uptime.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/uptime.borderscollege.ac.uk)
  - [borderscollege.ac.uk](https://www.virustotal.com/gui/domain/borderscollege.ac.uk)
  - [vpn2.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn2.borderscollege.ac.uk)
  - [guestwifi.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/guestwifi.borderscollege.ac.uk)
  - [online.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/online.borderscollege.ac.uk)
  - [remote.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/remote.borderscollege.ac.uk)
  - [celcat.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/celcat.borderscollege.ac.uk)
  - [webaccess.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/webaccess.borderscollege.ac.uk)
  - [vpn.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.borderscollege.ac.uk)
  - [dev.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/dev.borderscollege.ac.uk)
  - [sbc-cln.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sbc-cln.borderscollege.ac.uk)
  - [sip.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/sip.borderscollege.ac.uk)
  - [mail.borderscollege.ac.uk](https://www.virustotal.com/gui/domain/mail.borderscollege.ac.uk)
---
## Target (DOMAIN): [scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/scottishborderscampus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://scottishborderscampus.ac.uk/](https://www.virustotal.com/gui/url/4c00b75c4db85dd929e219c47577cd2c37235d1ffe719bf729ba6773bbc40aa4) *(Verdict: 0/92 malicious)*
  - [https://scottishborderscampus.ac.uk/](https://www.virustotal.com/gui/url/5b9baffa7deb1d84f85c39d48ea9dba31be114e3c7888e53f98cc78fb465790e) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [217.160.0.234](https://www.virustotal.com/gui/ip-address/217.160.0.234) *(Date: 2019-10-30)*
  - [212.227.95.133](https://www.virustotal.com/gui/ip-address/212.227.95.133) *(Date: 2019-09-29)*
- **Subdomains**:
  - [scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/scottishborderscampus.ac.uk)
  - [www.scottishborderscampus.ac.uk](https://www.virustotal.com/gui/domain/www.scottishborderscampus.ac.uk)
---