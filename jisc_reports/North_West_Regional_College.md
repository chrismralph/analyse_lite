# GTI Analysis Report
Generated on: 2026-07-31 13:24:45


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

---

## I. Executive Summary

This Executive Risk Report presents a threat intelligence analysis of target domain assets—specifically [nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc.ac.uk) (North West Regional College) and [salts.ac.uk](https://www.virustotal.com/gui/domain/salts.ac.uk). Based on cross-referenced global threat database telemetry from VirusTotal and Google Threat Intelligence (GTI), both primary domain targets currently hold a **0/91 security vendor detection score** and are classified with an overall assessment verdict of **UNDETECTED** (Severity: **NONE**).

While no active malicious campaigns or confirmed malware infections were identified directly targeting or originating from these domains, intelligence analysis reveals a broad attack surface across subdomains and infrastructure resolutions. Telemetry identified associated communicating artifacts, such as [149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630.apk (149e0a40639c...)](https://www.virustotal.com/gui/file/149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630) and [ded2af0cfc86 (ded2af0cfc86...)](https://www.virustotal.com/gui/file/ded2af0cfc86056f730d61ae0842e7f76f997a3f2df41f89407d8149e39d721a), alongside multiple test environments (e.g., [ebsontrackprospect-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.nwrc.ac.uk) and [staging.nwrc.ac.uk](https://www.virustotal.com/gui/domain/staging.nwrc.ac.uk)). These publicly reachable test environments and unflagged communicating binaries represent operational security considerations that warrant active hygiene and attack-surface reduction.

---

## II. Threat Actors and Campaigns

At the time of generation, **no explicit Threat Actors or structured cyber threat Campaigns** have been associated with or observed actively exploiting [nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc.ac.uk) or [salts.ac.uk](https://www.virustotal.com/gui/domain/salts.ac.uk) in the dataset provided.

### Sector-Specific Threat Analysis:
Although no Advanced Persistent Threat (APT) groups or financially motivated crime groups (e.g., ransomware syndicates) are linked to these assets, higher and further education sector institutions (e.g., `.ac.uk` domain space) remain frequent targets for:
1. **Credential Harvesting & Phishing**: Exploiting user portals like [student.nwrc.ac.uk](https://www.virustotal.com/gui/domain/student.nwrc.ac.uk) and [enrol.nwrc.ac.uk](https://www.virustotal.com/gui/domain/enrol.nwrc.ac.uk) to bypass multi-factor authentication.
2. **Subdomain Hijacking / Staging Exploitation**: Target subdomains dedicated to testing or staging—such as [staging.nwrc.ac.uk](https://www.virustotal.com/gui/domain/staging.nwrc.ac.uk) or [ebsonewebservices-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.nwrc.ac.uk)—frequently suffer from misconfigurations or unpatched vulnerabilities that threat actors leverage as beachheads.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Attack Surface Management & Subdomain Hardening**:
   - Audit publicly exposed staging and test subdomains, including [staging.nwrc.ac.uk](https://www.virustotal.com/gui/domain/staging.nwrc.ac.uk), [ebsontrackteach-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.nwrc.ac.uk), [ebsontrackhub-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.nwrc.ac.uk), [ebsonewebservices-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.nwrc.ac.uk), and [ebsontrackprospect-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.nwrc.ac.uk). Ensure these environments are restricted behind VPNs or IP allowlists.
2. **Mobile & Telemetry Endpoint Inspection**:
   - Perform internal static and dynamic analysis on mobile packages like [149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630.apk (149e0a40639c...)](https://www.virustotal.com/gui/file/149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630) to verify whether they represent official, benign institutional mobile applications or unauthorized modified clients.
3. **Infrastructure & Resolution Monitoring**:
   - Continuously monitor DNS records and outbound network connections resolving to infrastructure IPs [83.136.254.94](https://www.virustotal.com/gui/ip-address/83.136.254.94) and [94.237.48.39](https://www.virustotal.com/gui/ip-address/94.237.48.39).

### Threat Detection Rules (YARA)

The following YARA rule is drafted to identify potential Android or generic binary packages attempting network communications with the target infrastructure:

```yara
rule Detect_Academic_Communicating_Artifact {
    meta:
        description = "Detects mobile APKs and binaries referencing target academic infrastructure domains"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash1 = "149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630"
        reference_hash2 = "ded2af0cfc86056f730d61ae0842e7f76f997a3f2df41f89407d8149e39d721a"
    strings:
        $zip_header = { 50 4B 03 04 }
        $domain_nwrc = "nwrc.ac.uk" ascii wide nocase
        $domain_salts = "salts.ac.uk" ascii wide nocase
    condition:
        $zip_header at 0 and ($domain_nwrc or $domain_salts)
}
```

### Network Blocklist & Monitoring Candidates

*   **IP Addresses (For Monitoring/Logging)**:
    *   [83.136.254.94](https://www.virustotal.com/gui/ip-address/83.136.254.94)
    *   [94.237.48.39](https://www.virustotal.com/gui/ip-address/94.237.48.39)
*   **Subdomain Surveillance Candidates**:
    *   [staging.nwrc.ac.uk](https://www.virustotal.com/gui/domain/staging.nwrc.ac.uk)
    *   [ebsontrackteach-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.nwrc.ac.uk)
    *   [ebsontrackhub-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.nwrc.ac.uk)
    *   [ebsonewebservices-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.nwrc.ac.uk)
    *   [ebsontrackprospect-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.nwrc.ac.uk)

---

## IV. Key Threats Identified

A breakdown of analyzed files, categorized by severity based on vendor verdicts and operational threat potential:

### 🔴 High / Critical Severity Threats
*   *No files currently meet the threshold for High or Critical severity.* Zero security vendors across the global database have flagged any associated file as malicious.

### 🟡 Medium Severity / Suspicious Potential Artifacts
*   *None confirmed.*

### 🔵 Low / Informational Severity Artifacts

1. **[149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630.apk (149e0a40639c...)](https://www.virustotal.com/gui/file/149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630)**
   - **Verdict**: 0/77 malicious engines (UNDETECTED)
   - **Analysis**: An Android Package (APK) file observed establishing network requests to [nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc.ac.uk). Although unflagged by security vendors, mobile application files interacting with organizational domains should be periodically verified against official app distribution pipelines to prevent unauthorized side-loaded application abuse.

2. **[ded2af0cfc86 (ded2af0cfc86...)](https://www.virustotal.com/gui/file/ded2af0cfc86056f730d61ae0842e7f76f997a3f2df41f89407d8149e39d721a)**
   - **Verdict**: 0/73 malicious engines (UNDETECTED)
   - **Analysis**: Communicating binary artifact linked to target network infrastructure. Vendor analysis confirms zero malicious behavior detections, denoting likely legitimate system activity or benign user interactions.

---

## V. Undetected / Benign Observations

### Target Domains & URLs
Both primary target domains and all evaluated associated URLs showed clean health records across security vendors:

*   **Primary Domains**:
    *   [nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc.ac.uk) (0/91 vendors malicious)
    *   [salts.ac.uk](https://www.virustotal.com/gui/domain/salts.ac.uk) (0/91 vendors malicious)
*   **Web Services & URLs**:
    *   [https://nwrc.ac.uk/](https://www.virustotal.com/gui/url/f623187b5bb44330911359cd329d02c0be23e89d24f296853cf619bcaa420dd3) (0/92)
    *   [https://www.nwrc.ac.uk/](https://www.virustotal.com/gui/url/b0bb8233bd3c6d2629647eaf5e5a669beb76863776bea75e195f11b3961542e5) (0/92)
    *   [https://foodovation.nwrc.ac.uk/](https://www.virustotal.com/gui/url/d583bd28aad6b144a4e59c06ee9e8631d72af0b4dcb361f35e6a667a49a9896d) (0/92)
    *   [http://nwrc.ac.uk/](https://www.virustotal.com/gui/url/88e3d1eede8ca91dc23b6084a4de92c3c3d6dde28316b8c46887e91498df15c6) (0/92)
    *   [http://www.nwrc.ac.uk/](https://www.virustotal.com/gui/url/2f4988c59e596a032377eba26498d5147cf00342bf227c2934b71bc4d22af1fd) (0/95)
    *   [https://ebsontrackprospect-test.nwrc.ac.uk/](https://www.virustotal.com/gui/url/5acdb1be23a80ef847f4dfb334e7dee1828c629fa62c1365467938088d9bb759) (0/98)
    *   [https://ebsontrackhub-test.nwrc.ac.uk/](https://www.virustotal.com/gui/url/f64d2e88f5c11d39a9cba22364e1db0d7a034d6e1c4eb0050b5f4621790cce02) (0/97)
    *   [https://bsc.nwrc.ac.uk/](https://www.virustotal.com/gui/url/ac4923db154e363001ce7b7b0938a564d321b22f0c246e6f6daba2700b83baa1) (0/97)
    *   [https://ebsontrackprospect.nwrc.ac.uk/](https://www.virustotal.com/gui/url/916e3ea9aa14c07ceeed655571819b1e633297739f8f6a9ec126a6faee591a02) (0/96)

### Functional Subdomain Categorization
Analysis of the subdomain architecture reveals standard higher education operational modules:

1. **Student & Academic Portals**:
   - [student.nwrc.ac.uk](https://www.virustotal.com/gui/domain/student.nwrc.ac.uk), [enrol.nwrc.ac.uk](https://www.virustotal.com/gui/domain/enrol.nwrc.ac.uk), and [connect.nwrc.ac.uk](https://www.virustotal.com/gui/domain/connect.nwrc.ac.uk) host core educational services for student registration and resource management.
2. **EBS Ontrack Platform Infrastructure**:
   - The institution relies heavily on Tribal Education's EBS Ontrack suite for student administration. Related subdomains include [ebsontrackhub.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub.nwrc.ac.uk), [ebsontrackteach-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.nwrc.ac.uk), [ebsontrackhub-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.nwrc.ac.uk), [ebsonewebservices-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.nwrc.ac.uk), and [ebsontrackprospect-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.nwrc.ac.uk).
3. **Specialized & Media Services**:
   - Subdomains such as [foodovation.nwrc.ac.uk](https://www.virustotal.com/gui/domain/foodovation.nwrc.ac.uk) (a regional innovation center platform), [media.nwrc.ac.uk](https://www.virustotal.com/gui/domain/media.nwrc.ac.uk), [secure.nwrc.ac.uk](https://www.virustotal.com/gui/domain/secure.nwrc.ac.uk), [nwrc-vwhd.nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc-vwhd.nwrc.ac.uk), and telephony endpoint [sip.nwrc.ac.uk](https://www.virustotal.com/gui/domain/sip.nwrc.ac.uk) represent functional operational assets without malicious flags.

---

## Target (DOMAIN): [nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nwrc.ac.uk/](https://www.virustotal.com/gui/url/f623187b5bb44330911359cd329d02c0be23e89d24f296853cf619bcaa420dd3) *(Verdict: 0/92 malicious)*
  - [https://www.nwrc.ac.uk/](https://www.virustotal.com/gui/url/b0bb8233bd3c6d2629647eaf5e5a669beb76863776bea75e195f11b3961542e5) *(Verdict: 0/92 malicious)*
  - [https://foodovation.nwrc.ac.uk/](https://www.virustotal.com/gui/url/d583bd28aad6b144a4e59c06ee9e8631d72af0b4dcb361f35e6a667a49a9896d) *(Verdict: 0/92 malicious)*
  - [http://nwrc.ac.uk/](https://www.virustotal.com/gui/url/88e3d1eede8ca91dc23b6084a4de92c3c3d6dde28316b8c46887e91498df15c6) *(Verdict: 0/92 malicious)*
  - [http://www.nwrc.ac.uk/](https://www.virustotal.com/gui/url/2f4988c59e596a032377eba26498d5147cf00342bf227c2934b71bc4d22af1fd) *(Verdict: 0/95 malicious)*
  - [https://ebsontrackprospect-test.nwrc.ac.uk/](https://www.virustotal.com/gui/url/5acdb1be23a80ef847f4dfb334e7dee1828c629fa62c1365467938088d9bb759) *(Verdict: 0/98 malicious)*
  - [https://ebsontrackhub-test.nwrc.ac.uk/](https://www.virustotal.com/gui/url/f64d2e88f5c11d39a9cba22364e1db0d7a034d6e1c4eb0050b5f4621790cce02) *(Verdict: 0/97 malicious)*
  - [https://bsc.nwrc.ac.uk/](https://www.virustotal.com/gui/url/ac4923db154e363001ce7b7b0938a564d321b22f0c246e6f6daba2700b83baa1) *(Verdict: 0/97 malicious)*
  - [https://ebsontrackprospect.nwrc.ac.uk/](https://www.virustotal.com/gui/url/916e3ea9aa14c07ceeed655571819b1e633297739f8f6a9ec126a6faee591a02) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630.apk (149e0a40639c...)](https://www.virustotal.com/gui/file/149e0a40639c8d1fd98fd0a4d84a4bf257851f6582f12fa290dee15cd9e20630) *(Verdict: 0/77 malicious)*
  - [ded2af0cfc86 (ded2af0cfc86...)](https://www.virustotal.com/gui/file/ded2af0cfc86056f730d61ae0842e7f76f997a3f2df41f89407d8149e39d721a) *(Verdict: 0/73 malicious)*
- **IP / Domain Resolutions**:
  - [83.136.254.94](https://www.virustotal.com/gui/ip-address/83.136.254.94) *(Date: 2026-04-09)*
  - [94.237.48.39](https://www.virustotal.com/gui/ip-address/94.237.48.39) *(Date: 2024-03-30)*
- **Subdomains**:
  - [nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc.ac.uk)
  - [secure.nwrc.ac.uk](https://www.virustotal.com/gui/domain/secure.nwrc.ac.uk)
  - [foodovation.nwrc.ac.uk](https://www.virustotal.com/gui/domain/foodovation.nwrc.ac.uk)
  - [staging.nwrc.ac.uk](https://www.virustotal.com/gui/domain/staging.nwrc.ac.uk)
  - [nwrc-vwhd.nwrc.ac.uk](https://www.virustotal.com/gui/domain/nwrc-vwhd.nwrc.ac.uk)
  - [ebsontrackhub.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub.nwrc.ac.uk)
  - [enrol.nwrc.ac.uk](https://www.virustotal.com/gui/domain/enrol.nwrc.ac.uk)
  - [media.nwrc.ac.uk](https://www.virustotal.com/gui/domain/media.nwrc.ac.uk)
  - [ebsontrackteach-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackteach-test.nwrc.ac.uk)
  - [ebsontrackhub-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackhub-test.nwrc.ac.uk)
  - [ebsonewebservices-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices-test.nwrc.ac.uk)
  - [student.nwrc.ac.uk](https://www.virustotal.com/gui/domain/student.nwrc.ac.uk)
  - [ebsontrackprospect-test.nwrc.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackprospect-test.nwrc.ac.uk)
  - [connect.nwrc.ac.uk](https://www.virustotal.com/gui/domain/connect.nwrc.ac.uk)
  - [sip.nwrc.ac.uk](https://www.virustotal.com/gui/domain/sip.nwrc.ac.uk)
---
## Target (DOMAIN): [salts.ac.uk](https://www.virustotal.com/gui/domain/salts.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---