# GTI Analysis Report
Generated on: 2026-07-31 13:31:10


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Prepared by:** Senior Cyber Threat Intelligence (CTI) Analyst  
**Date of Telemetry Assessment:** July 31, 2026  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence evaluation of targeted UK academic infrastructure domain assets based on aggregated VirusTotal / Google Threat Intelligence (GTI) data collected on July 31, 2026. The primary subjects of this analysis include three core `.ac.uk` domain entities: [hotbed.ac.uk](https://www.virustotal.com/gui/domain/hotbed.ac.uk), [rcs.ac.uk](https://www.virustotal.com/gui/domain/rcs.ac.uk), and [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk) (representing the Royal Conservatoire of Scotland and its historical precursor, the Royal Scottish Academy of Music and Drama).

### Core Findings & Security Posture
* **Overall Assessment Verdict:** **UNDETECTED** across all targeted primary domains, subdomains, associated URLs, and IP resolution histories.
* **Overall Severity:** **NONE**. Security vendor consensus reflects a 0/91 (or higher) malicious detection rate across all security scanning engines.
* **Infrastructure Composition:** The dataset encompasses 3 primary apex domains, 30 subdomains, 16 distinct URLs, and 5 historical IPv4 address resolutions.
* **Strategic Risk Implications:** While no active security vendor detections or malicious indicator matches were identified in this sample, academic environments are frequently targeted by advanced threat actors for credential theft, identity spoofing, and initial access brokerage. The presence of unencrypted HTTP services, legacy subdomains, and old IP mapping history represents potential attack surface operational drift that requires hygiene maintenance.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
A rigorous cross-reference of the telemetry data against global threat actor intelligence yields **no direct evidence** linking [hotbed.ac.uk](https://www.virustotal.com/gui/domain/hotbed.ac.uk), [rcs.ac.uk](https://www.virustotal.com/gui/domain/rcs.ac.uk), or [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk) to active Advanced Persistent Threat (APT) groups or cybercrime threat actors (such as initial access brokers or ransomware affiliates).

### Campaign Analysis
* **Observed Threat Activity:** **None**. Zero security vendors out of up to 98 engine checks flagged any associated URLs or subdomains as hostiles or malware distributors.
* **Sector Risk Profile:** Though no active campaigns were detected in this snapshot, higher education infrastructure (specifically single sign-on portals such as Shibboleth identity providers like [shib.rsamd.ac.uk](https://www.virustotal.com/gui/domain/shib.rsamd.ac.uk) and student management systems like [myday.rcs.ac.uk](https://www.virustotal.com/gui/domain/myday.rcs.ac.uk)) remains a high-value target for credential-harvesting campaigns. Threat actors frequently monitor institutional domain shifts (such as rebranding from [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk) to [rcs.ac.uk](https://www.virustotal.com/gui/domain/rcs.ac.uk)) to create typosquatted or phishing domains exploiting legacy user habits.

---

## III. Actionable Summary

### Prioritized Remediation & Mitigation Steps

1. **Decommission and Harden Legacy Attack Surface:**
   * Audit and evaluate active DNS records for legacy subdomains such as [old.rcs.ac.uk](https://www.virustotal.com/gui/domain/old.rcs.ac.uk), [test.rcs.ac.uk](https://www.virustotal.com/gui/domain/test.rcs.ac.uk), [testmatric.rcs.ac.uk](https://www.virustotal.com/gui/domain/testmatric.rcs.ac.uk), and [testmoodle.rsamd.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.rsamd.ac.uk) to prevent subdomain takeover or unauthorized access via unpatched test frameworks.
2. **Enforce HTTPS Across All Endpoints:**
   * Migrate unencrypted HTTP resources—such as [http://rcs.ac.uk/](https://www.virustotal.com/gui/url/3790c72caa98fd8a7e550c5b33e0130367d31b1f54bf6752d383a3fb1f28a9e2), [http://forms.rcs.ac.uk/](https://www.virustotal.com/gui/url/e946aa586106a3e2db1d94dc86276284e1ac1fc676bb6c123f713cb3d4b535d1), [http://pure.rcs.ac.uk/](https://www.virustotal.com/gui/url/df3808db49911f8c285d3d2e00eac3a3be8337d4cdfd18ac66ae2797c77de189), [http://www.rcs.ac.uk/](https://www.virustotal.com/gui/url/8c2e715b03ea382d6a50413cac4332e96b4bcb1123fe55cac34614b34ea88f95), and [http://rsamd.ac.uk/](https://www.virustotal.com/gui/url/db1bb3a3208dc796437d8139df87500614fffb078429159822cac9ea8e709cab)—to mandatory HTTPS via HTTP Strict Transport Security (HSTS).
3. **Stale DNS Resolution Cleanup:**
   * Verify whether older IP resolutions—including [138.68.137.70](https://www.virustotal.com/gui/ip-address/138.68.137.70) (DigitalOcean), [109.203.100.95](https://www.virustotal.com/gui/ip-address/109.203.100.95), [92.63.140.252](https://www.virustotal.com/gui/ip-address/92.63.140.252), and [185.52.24.25](https://www.virustotal.com/gui/ip-address/185.52.24.25)—are still actively controlled by institutional assets or if dangling A records need removal.

### YARA Detection Syntax
To proactively guard against threat actors staging credential harvesting kits or phishing pages that mimic institutional portals associated with these domains, deploy the following YARA rule:

```yara
rule Suspicious_Academic_Portal_Spoofing {
    meta:
        description = "Detects potential credential harvesting or phishing web pages spoofing RCS and RSAMD institutional identity"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI-Analysis-Academic-Infrastructure"
    strings:
        $inst1 = "Royal Conservatoire of Scotland" ascii wide nocase
        $inst2 = "Royal Scottish Academy of Music and Drama" ascii wide nocase
        $auth1 = "shibboleth" ascii wide nocase
        $auth2 = "myday" ascii wide nocase
        $form = "<form" ascii wide nocase
        $pass = "type=\"password\"" ascii wide nocase
    condition:
        ($form and $pass) and (1 of ($inst*)) and (1 of ($auth*))
}
```

### Network Monitoring & Allowlist Candidates
Because all current indicators demonstrate clean status, the following IP addresses and root domains should be continuously monitored in perimeter telemetry and added to corporate allowlists/DNS monitoring policies rather than active blocklists:

* **Primary Apex Domains:**
  * [hotbed.ac.uk](https://www.virustotal.com/gui/domain/hotbed.ac.uk)
  * [rcs.ac.uk](https://www.virustotal.com/gui/domain/rcs.ac.uk)
  * [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk)
* **Resolved Infrastructure IPs:**
  * [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5) (AWS / Anycast - Recent: 2024-07-16)
  * [138.68.137.70](https://www.virustotal.com/gui/ip-address/138.68.137.70) (DigitalOcean - Historical: 2019-11-15)
  * [109.203.100.95](https://www.virustotal.com/gui/ip-address/109.203.100.95) (Historical: 2018-11-27)
  * [92.63.140.252](https://www.virustotal.com/gui/ip-address/92.63.140.252) (Historical: 2015-09-11)
  * [185.52.24.25](https://www.virustotal.com/gui/ip-address/185.52.24.25) (Historical: 2014-07-16)

---

## IV. Key Threats Identified

### Critical Severity
* **No Critical Threats Observed:** No malicious payloads, binary execution chains, or active command-and-control (C2) servers were detected in the dataset.

### High Severity
* **No High Severity Threats Observed:** Zero file hashes or URLs returned positive detection flags across vendor engines.

### Medium Severity
* **No Medium Severity Malware Identified:** Vendor scores remain universally 0/91+.

### Low / Informational Risks

1. **Legacy Domain & Subdomain Exposure:**
   * Assets attached to [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk) (e.g., [shib.rsamd.ac.uk](https://www.virustotal.com/gui/domain/shib.rsamd.ac.uk), [mail.rsamd.ac.uk](https://www.virustotal.com/gui/domain/mail.rsamd.ac.uk), [proxy.rsamd.ac.uk](https://www.virustotal.com/gui/domain/proxy.rsamd.ac.uk)) represent legacy infrastructure. Unmaintained subdomains are susceptible to sub-domain hijacking if pointing to expired third-party SaaS services.
2. **Unencrypted HTTP Protocols:**
   * Multiple endpoints, including [http://rcs.ac.uk/](https://www.virustotal.com/gui/url/3790c72caa98fd8a7e550c5b33e0130367d31b1f54bf6752d383a3fb1f28a9e2), [http://forms.rcs.ac.uk/](https://www.virustotal.com/gui/url/e946aa586106a3e2db1d94dc86276284e1ac1fc676bb6c123f713cb3d4b535d1), and [http://rsamd.ac.uk/](https://www.virustotal.com/gui/url/db1bb3a3208dc796437d8139df87500614fffb078429159822cac9ea8e709cab), transmit data without TLS enforcement, creating risk for Adversary-in-the-Middle (AiTM) sniffing on public networks.
3. **Exposed Administrative Email Link:**
   * URL endpoint [http://mailto:CNelson1@rcs.ac.uk/](https://www.virustotal.com/gui/url/366e01a5d1ff3097fce70f3c2b68e6bca4a4790330c2a5e44185ae4017796990) presents an exposed internal email identifier, making staff vulnerable to direct spear-phishing or social engineering efforts.
4. **Unclassified Hash String URL Artifact:**
   * Telemetry item [f18f92a61ecfa14061f0553c3524b14eea3526963b1994eef1f75e129da833e2](https://www.virustotal.com/gui/url/f18f92a61ecfa14061f0553c3524b14eea3526963b1994eef1f75e129da833e2) is listed with an **Undetected** verdict. While currently clean, unique hash-formatted web endpoints should be routinely monitored for dynamic payload delivery.

---

## V. Undetected / Benign Observations

A total analysis of the subdomains, associated URLs, and IP resolutions demonstrates that all components function as benign educational digital assets:

### 1. [hotbed.ac.uk](https://www.virustotal.com/gui/domain/hotbed.ac.uk) Target Cluster
* **Domain Verdict:** 0/91 (Undetected).
* **Associated Infrastructure:**
  * Subdomain: [www.hotbed.ac.uk](https://www.virustotal.com/gui/domain/www.hotbed.ac.uk) (Clean academic hosting infrastructure).

### 2. [rcs.ac.uk](https://www.virustotal.com/gui/domain/rcs.ac.uk) Target Cluster
* **Domain Verdict:** 0/91 (Undetected).
* **Subdomain Infrastructure Breakdown:**
  * Administrative & Authentication: [portal.rcs.ac.uk](https://www.virustotal.com/gui/url/193d8a37d0afd6d5d6ab38c6fb1e6c39350770e498b2eb1aa6d3b1ae57e32a8b), [myday.rcs.ac.uk](https://www.virustotal.com/gui/domain/myday.rcs.ac.uk), [payments.rcs.ac.uk](https://www.virustotal.com/gui/domain/payments.rcs.ac.uk), [reportandsupport.rcs.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rcs.ac.uk).
  * Institutional & Academic Portals: [inspire.rcs.ac.uk](https://www.virustotal.com/gui/url/430db435e8880ac3acfe8c8394e1b77df303e05dd685c83d327414f0d9b0411f), [shortcourses.rcs.ac.uk](https://www.virustotal.com/gui/url/45df12a23ec002eace994060a98cdac0958f3b80eba22e83e69f2b043ed40642), [handbooks.rcs.ac.uk](https://www.virustotal.com/gui/domain/handbooks.rcs.ac.uk), [donate.rcs.ac.uk](https://www.virustotal.com/gui/domain/donate.rcs.ac.uk), [fairaccess.rcs.ac.uk](https://www.virustotal.com/gui/domain/fairaccess.rcs.ac.uk), [singingforhealthscotland.rcs.ac.uk](https://www.virustotal.com/gui/domain/singingforhealthscotland.rcs.ac.uk).
  * Operational & Network Assets: [eduroam2.rcs.ac.uk](https://www.virustotal.com/gui/domain/eduroam2.rcs.ac.uk), [sip.rcs.ac.uk](https://www.virustotal.com/gui/domain/sip.rcs.ac.uk), [images.rcs.ac.uk](https://www.virustotal.com/gui/domain/images.rcs.ac.uk), [redirect.rcs.ac.uk](https://www.virustotal.com/gui/domain/redirect.rcs.ac.uk).
  * Testing & Staging Environment: [testmatric.rcs.ac.uk](https://www.virustotal.com/gui/domain/testmatric.rcs.ac.uk), [test.rcs.ac.uk](https://www.virustotal.com/gui/domain/test.rcs.ac.uk), [old.rcs.ac.uk](https://www.virustotal.com/gui/domain/old.rcs.ac.uk), [live.rcs.ac.uk](https://www.virustotal.com/gui/domain/live.rcs.ac.uk).
* **Associated Web Endpoints:**
  * Secure HTTPS Web Pages: [https://rcs.ac.uk/](https://www.virustotal.com/gui/url/1fc12d30ddbab2e3e1628f445a4ecf9ca979e6d38df21d683a622bdc79e07f6e) (0/92), [https://www.rcs.ac.uk/](https://www.virustotal.com/gui/url/6f92b6f0fef8ee97fe12c3074ed82f0304fe7b4260a3256f0cfca28ac3a22f49) (0/92), [https://myday.rcs.ac.uk/](https://www.virustotal.com/gui/url/06f621dc0ed44bb21e28b738a19e69b1a7a7c175c6e2fc5a210f1a6a80b0a1df) (0/92), [https://inspire.rcs.ac.uk/](https://www.virustotal.com/gui/url/430db435e8880ac3acfe8c8394e1b77df303e05dd685c83d327414f0d9b0411f) (0/94), [https://portal.rcs.ac.uk/](https://www.virustotal.com/gui/url/193d8a37d0afd6d5d6ab38c6fb1e6c39350770e498b2eb1aa6d3b1ae57e32a8b) (0/95), [https://shortcourses.rcs.ac.uk/](https://www.virustotal.com/gui/url/45df12a23ec002eace994060a98cdac0958f3b80eba22e83e69f2b043ed40642) (0/96).
  * Standard HTTP Services: [http://rcs.ac.uk/](https://www.virustotal.com/gui/url/3790c72caa98fd8a7e550c5b33e0130367d31b1f54bf6752d383a3fb1f28a9e2) (0/92), [http://forms.rcs.ac.uk/](https://www.virustotal.com/gui/url/e946aa586106a3e2db1d94dc86276284e1ac1fc676bb6c123f713cb3d4b535d1) (0/92), [http://pure.rcs.ac.uk/](https://www.virustotal.com/gui/url/df3808db49911f8c285d3d2e00eac3a3be8337d4cdfd18ac66ae2797c77de189) (0/92), [http://rcs.ac.uk/policy/privacy](https://www.virustotal.com/gui/url/17419a11914a5f9d1d3319b3be835c3cc47e61ef41065dee8125229fb8399262) (0/94), [http://www.rcs.ac.uk/](https://www.virustotal.com/gui/url/8c2e715b03ea382d6a50413cac4332e96b4bcb1123fe55cac34614b34ea88f95) (0/98), [http://mailto:CNelson1@rcs.ac.uk/](https://www.virustotal.com/gui/url/366e01a5d1ff3097fce70f3c2b68e6bca4a4790330c2a5e44185ae4017796990) (0/89).
* **IP Resolutions:**
  * Active/Recent: [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5) (2024-07-16)
  * Legacy: [138.68.137.70](https://www.virustotal.com/gui/ip-address/138.68.137.70) (2019-11-15), [109.203.100.95](https://www.virustotal.com/gui/ip-address/109.203.100.95) (2018-11-27), [92.63.140.252](https://www.virustotal.com/gui/ip-address/92.63.140.252) (2015-09-11), [185.52.24.25](https://www.virustotal.com/gui/ip-address/185.52.24.25) (2014-07-16).

### 3. [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk) Target Cluster
* **Domain Verdict:** 0/91 (Undetected).
* **Associated Subdomains:**
  * Institutional & Legacy Web: [www.rsamd.ac.uk](https://www.virustotal.com/gui/domain/www.rsamd.ac.uk), [web.rsamd.ac.uk](https://www.virustotal.com/gui/domain/web.rsamd.ac.uk), [my-academy.rsamd.ac.uk](https://www.virustotal.com/gui/domain/my-academy.rsamd.ac.uk), [paperclip.rsamd.ac.uk](https://www.virustotal.com/gui/domain/paperclip.rsamd.ac.uk).
  * Mail & Authentication Services: [shib.rsamd.ac.uk](https://www.virustotal.com/gui/domain/shib.rsamd.ac.uk), [email.rsamd.ac.uk](https://www.virustotal.com/gui/domain/email.rsamd.ac.uk), [mail.rsamd.ac.uk](https://www.virustotal.com/gui/domain/mail.rsamd.ac.uk), [connect.rsamd.ac.uk](https://www.virustotal.com/gui/domain/connect.rsamd.ac.uk), [proxy.rsamd.ac.uk](https://www.virustotal.com/gui/domain/proxy.rsamd.ac.uk), [border.rsamd.ac.uk](https://www.virustotal.com/gui/domain/border.rsamd.ac.uk).
  * Academic & Testing Systems: [testmoodle.rsamd.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.rsamd.ac.uk), [matric.rsamd.ac.uk](https://www.virustotal.com/gui/domain/matric.rsamd.ac.uk), [broadcast.rsamd.ac.uk](https://www.virustotal.com/gui/domain/broadcast.rsamd.ac.uk), [jakob.rsamd.ac.uk](https://www.virustotal.com/gui/domain/jakob.rsamd.ac.uk).
* **Associated Web Endpoints:**
  * [http://rsamd.ac.uk/](https://www.virustotal.com/gui/url/db1bb3a3208dc796437d8139df87500614fffb078429159822cac9ea8e709cab) (0/92)
  * [https://rsamd.ac.uk/](https://www.virustotal.com/gui/url/5482125230031715e41f054c173f8b792e86d4b5e54adb86b11c0fe886accff3) (0/92)

### Conclusion
The target domains and associated network infrastructure currently exhibit a clean operational posture with zero identified threat indicators. Security teams should prioritize standard operational hygiene, focusing on HTTP-to-HTTPS redirection, monitoring for typosquatted domain registrations, and DNS hygiene on legacy subdomains.

---

## Target (DOMAIN): [hotbed.ac.uk](https://www.virustotal.com/gui/domain/hotbed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.hotbed.ac.uk](https://www.virustotal.com/gui/domain/www.hotbed.ac.uk)
---
## Target (DOMAIN): [rcs.ac.uk](https://www.virustotal.com/gui/domain/rcs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rcs.ac.uk/](https://www.virustotal.com/gui/url/3790c72caa98fd8a7e550c5b33e0130367d31b1f54bf6752d383a3fb1f28a9e2) *(Verdict: 0/92 malicious)*
  - [https://rcs.ac.uk/](https://www.virustotal.com/gui/url/1fc12d30ddbab2e3e1628f445a4ecf9ca979e6d38df21d683a622bdc79e07f6e) *(Verdict: 0/92 malicious)*
  - [http://forms.rcs.ac.uk/](https://www.virustotal.com/gui/url/e946aa586106a3e2db1d94dc86276284e1ac1fc676bb6c123f713cb3d4b535d1) *(Verdict: 0/92 malicious)*
  - [https://www.rcs.ac.uk/](https://www.virustotal.com/gui/url/6f92b6f0fef8ee97fe12c3074ed82f0304fe7b4260a3256f0cfca28ac3a22f49) *(Verdict: 0/92 malicious)*
  - [https://myday.rcs.ac.uk/](https://www.virustotal.com/gui/url/06f621dc0ed44bb21e28b738a19e69b1a7a7c175c6e2fc5a210f1a6a80b0a1df) *(Verdict: 0/92 malicious)*
  - [http://pure.rcs.ac.uk/](https://www.virustotal.com/gui/url/df3808db49911f8c285d3d2e00eac3a3be8337d4cdfd18ac66ae2797c77de189) *(Verdict: 0/92 malicious)*
  - [http://rcs.ac.uk/policy/privacy](https://www.virustotal.com/gui/url/17419a11914a5f9d1d3319b3be835c3cc47e61ef41065dee8125229fb8399262) *(Verdict: 0/94 malicious)*
  - [https://inspire.rcs.ac.uk/](https://www.virustotal.com/gui/url/430db435e8880ac3acfe8c8394e1b77df303e05dd685c83d327414f0d9b0411f) *(Verdict: 0/94 malicious)*
  - [https://portal.rcs.ac.uk/](https://www.virustotal.com/gui/url/193d8a37d0afd6d5d6ab38c6fb1e6c39350770e498b2eb1aa6d3b1ae57e32a8b) *(Verdict: 0/95 malicious)*
  - [http://www.rcs.ac.uk/](https://www.virustotal.com/gui/url/8c2e715b03ea382d6a50413cac4332e96b4bcb1123fe55cac34614b34ea88f95) *(Verdict: 0/98 malicious)*
  - [https://shortcourses.rcs.ac.uk/](https://www.virustotal.com/gui/url/45df12a23ec002eace994060a98cdac0958f3b80eba22e83e69f2b043ed40642) *(Verdict: 0/96 malicious)*
  - [f18f92a61ecfa14061f0553c3524b14eea3526963b1994eef1f75e129da833e2](https://www.virustotal.com/gui/url/f18f92a61ecfa14061f0553c3524b14eea3526963b1994eef1f75e129da833e2) *(Verdict: Undetected)*
  - [http://mailto:CNelson1@rcs.ac.uk/](https://www.virustotal.com/gui/url/366e01a5d1ff3097fce70f3c2b68e6bca4a4790330c2a5e44185ae4017796990) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [75.2.60.5](https://www.virustotal.com/gui/ip-address/75.2.60.5) *(Date: 2024-07-16)*
  - [138.68.137.70](https://www.virustotal.com/gui/ip-address/138.68.137.70) *(Date: 2019-11-15)*
  - [109.203.100.95](https://www.virustotal.com/gui/ip-address/109.203.100.95) *(Date: 2018-11-27)*
  - [92.63.140.252](https://www.virustotal.com/gui/ip-address/92.63.140.252) *(Date: 2015-09-11)*
  - [185.52.24.25](https://www.virustotal.com/gui/ip-address/185.52.24.25) *(Date: 2014-07-16)*
- **Subdomains**:
  - [testmatric.rcs.ac.uk](https://www.virustotal.com/gui/domain/testmatric.rcs.ac.uk)
  - [myday.rcs.ac.uk](https://www.virustotal.com/gui/domain/myday.rcs.ac.uk)
  - [images.rcs.ac.uk](https://www.virustotal.com/gui/domain/images.rcs.ac.uk)
  - [redirect.rcs.ac.uk](https://www.virustotal.com/gui/domain/redirect.rcs.ac.uk)
  - [singingforhealthscotland.rcs.ac.uk](https://www.virustotal.com/gui/domain/singingforhealthscotland.rcs.ac.uk)
  - [fairaccess.rcs.ac.uk](https://www.virustotal.com/gui/domain/fairaccess.rcs.ac.uk)
  - [handbooks.rcs.ac.uk](https://www.virustotal.com/gui/domain/handbooks.rcs.ac.uk)
  - [old.rcs.ac.uk](https://www.virustotal.com/gui/domain/old.rcs.ac.uk)
  - [test.rcs.ac.uk](https://www.virustotal.com/gui/domain/test.rcs.ac.uk)
  - [live.rcs.ac.uk](https://www.virustotal.com/gui/domain/live.rcs.ac.uk)
  - [reportandsupport.rcs.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.rcs.ac.uk)
  - [donate.rcs.ac.uk](https://www.virustotal.com/gui/domain/donate.rcs.ac.uk)
  - [eduroam2.rcs.ac.uk](https://www.virustotal.com/gui/domain/eduroam2.rcs.ac.uk)
  - [sip.rcs.ac.uk](https://www.virustotal.com/gui/domain/sip.rcs.ac.uk)
  - [payments.rcs.ac.uk](https://www.virustotal.com/gui/domain/payments.rcs.ac.uk)
---
## Target (DOMAIN): [rsamd.ac.uk](https://www.virustotal.com/gui/domain/rsamd.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://rsamd.ac.uk/](https://www.virustotal.com/gui/url/db1bb3a3208dc796437d8139df87500614fffb078429159822cac9ea8e709cab) *(Verdict: 0/92 malicious)*
  - [https://rsamd.ac.uk/](https://www.virustotal.com/gui/url/5482125230031715e41f054c173f8b792e86d4b5e54adb86b11c0fe886accff3) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [paperclip.rsamd.ac.uk](https://www.virustotal.com/gui/domain/paperclip.rsamd.ac.uk)
  - [connect.rsamd.ac.uk](https://www.virustotal.com/gui/domain/connect.rsamd.ac.uk)
  - [proxy.rsamd.ac.uk](https://www.virustotal.com/gui/domain/proxy.rsamd.ac.uk)
  - [my-academy.rsamd.ac.uk](https://www.virustotal.com/gui/domain/my-academy.rsamd.ac.uk)
  - [matric.rsamd.ac.uk](https://www.virustotal.com/gui/domain/matric.rsamd.ac.uk)
  - [broadcast.rsamd.ac.uk](https://www.virustotal.com/gui/domain/broadcast.rsamd.ac.uk)
  - [testmoodle.rsamd.ac.uk](https://www.virustotal.com/gui/domain/testmoodle.rsamd.ac.uk)
  - [shib.rsamd.ac.uk](https://www.virustotal.com/gui/domain/shib.rsamd.ac.uk)
  - [email.rsamd.ac.uk](https://www.virustotal.com/gui/domain/email.rsamd.ac.uk)
  - [web.rsamd.ac.uk](https://www.virustotal.com/gui/domain/web.rsamd.ac.uk)
  - [mail.rsamd.ac.uk](https://www.virustotal.com/gui/domain/mail.rsamd.ac.uk)
  - [jakob.rsamd.ac.uk](https://www.virustotal.com/gui/domain/jakob.rsamd.ac.uk)
  - [border.rsamd.ac.uk](https://www.virustotal.com/gui/domain/border.rsamd.ac.uk)
  - [www.rsamd.ac.uk](https://www.virustotal.com/gui/domain/www.rsamd.ac.uk)
---