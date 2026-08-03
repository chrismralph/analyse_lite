# GTI Analysis Report
Generated on: 2026-07-31 13:08:08


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

This report delivers a threat intelligence assessment derived from VirusTotal and Google Threat Intelligence (GTI) telemetry collected on July 31, 2026. The evaluation targets an academic digital footprint encompassing primary domains, subdomains, and associated web infrastructure related to Harper Adams University and affiliated entities.

The global risk posture across the evaluated infrastructure is currently classified as **LOW to MODERATE**. Out of eleven primary domains investigated—including [harper-adams.ac.uk](https://www.virustotal.com/gui/domain/harper-adams.ac.uk), [harper.ac.uk](https://www.virustotal.com/gui/domain/harper.ac.uk), [harperkeelevets.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevets.ac.uk), [harperkeelevetschool.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevetschool.ac.uk), [hau.ac.uk](https://www.virustotal.com/gui/domain/hau.ac.uk), [hkvets.ac.uk](https://www.virustotal.com/gui/domain/hkvets.ac.uk), [openfields.ac.uk](https://www.virustotal.com/gui/domain/openfields.ac.uk), [reednet.ac.uk](https://www.virustotal.com/gui/domain/reednet.ac.uk), [schoolofsustainablefoodandfarming.ac.uk](https://www.virustotal.com/gui/domain/schoolofsustainablefoodandfarming.ac.uk), and [ssff.ac.uk](https://www.virustotal.com/gui/domain/ssff.ac.uk)—none exhibit domain-level malicious verdicts (0/91 security vendors).

However, actionable threat indicators were identified within sub-paths hosted under [harperadams.ac.uk](https://www.virustotal.com/gui/domain/harperadams.ac.uk). Specifically, specific event paper endpoints ([https://harperadams.ac.uk/events/ifsa/papers/2/2.5/](https://www.virustotal.com/gui/url/06c50c5fb3b2824acd34761ac10c11a132a855f1d3c8d3b64adbc28dd49257e7) and [http://harperadams.ac.uk/events/ifsa/papers/2/2.5](https://www.virustotal.com/gui/url/a38b45df8874e280ae52f156c72d7248d5c596ca6dced982bc21f04ecb292cb5)) were flagged as malicious by 4 security vendors. While primary domain records remain clean, localized web application compromise, legacy URL abuse, or compromised hosted files on legacy paths represent the main technical risks requiring mitigation.

---

## II. Threat Actors and Campaigns

Based on current dataset telemetry, **no explicit Advanced Persistent Threat (APT) actors or named cybercrime campaigns** (e.g., threat groups tracked by MITRE ATT&CK or threat intelligence providers) have been directly tied to these indicators. 

The vendor detections associated with [https://harperadams.ac.uk/events/ifsa/papers/2/2.5/](https://www.virustotal.com/gui/url/06c50c5fb3b2824acd34761ac10c11a132a855f1d3c8d3b64adbc28dd49257e7) suggest opportunistic activity targeting legacy Content Management Systems (CMS) or web archives (International Farming Systems Association - IFSA event pages). Attack vectors involving academic hosting typically include:
- Unpatched vulnerability exploitation in legacy event management subdirectories.
- Malicious PDF/document hosting for SEO poisoning or drive-by download staging.
- Compromised web server directories hosting secondary payload redirects.

Further threat hunting is recommended to determine if these endpoints are leveraged in broader credential harvesting or malware delivery campaigns.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Audit and Content Removal**: Immediately investigate and audit the web server directory housing `events/ifsa/papers/2/2.5/` on [harperadams.ac.uk](https://www.virustotal.com/gui/domain/harperadams.ac.uk). Remove compromised assets or restrict public access if legacy content is no longer actively maintained.
2. **Subdomain Hardening & Governance**: Conduct a perimeter access review across exposed administrative and test subdomains, including [generalkempvip.harper-adams.ac.uk](https://www.virustotal.com/gui/url/a04516ab3fc6c64cdf1e5337a292cc82ec20e9c89e18e5adf8dbbe322684f8e6), [test-delegates.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/test-delegates.harper-adams.ac.uk), and [playground.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/playground.harper-adams.ac.uk).
3. **Endpoint and Network Detection**: Enforce perimeter network filtering for confirmed malicious URLs and monitor network traffic resolving to the historical IP addresses associated with these web properties.

### YARA Rule Syntax
The following YARA rule is drafted to detect potential suspicious PDF artifacts or document templates communicating with the monitored domain infrastructure:

```yara
rule Detect_HarperAdams_PDF_Artifacts {
    meta:
        description = "Detects PDF files associated with Harper Adams scholarship content and related web paths"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "https://www.virustotal.com/gui/file/0f5d179013483e31dc5882fd30df07988be8d907905bbdc4304a63c94422c51a"
    strings:
        $pdf_magic = { 25 50 44 46 2D }
        $str_scholarship = "anii-hau-scholarships" ascii wide case_insensitive
        $str_domain1 = "harper-adams.ac.uk" ascii wide case_insensitive
        $str_domain2 = "harperadams.ac.uk" ascii wide case_insensitive
    condition:
        $pdf_magic at 0 and ($str_scholarship or ($str_domain1 and $str_domain2))
}
```

### Network Blocklist Candidates
The following suspicious or malicious URLs and associated infrastructure elements are recommended for network monitoring or perimeter blocklists:

*   **Flagged Malicious URLs**:
    *   [https://harperadams.ac.uk/events/ifsa/papers/2/2.5/](https://www.virustotal.com/gui/url/06c50c5fb3b2824acd34761ac10c11a132a855f1d3c8d3b64adbc28dd49257e7) *(4/95 security vendors)*
    *   [http://harperadams.ac.uk/events/ifsa/papers/2/2.5](https://www.virustotal.com/gui/url/a38b45df8874e280ae52f156c72d7248d5c596ca6dced982bc21f04ecb292cb5) *(4/94 security vendors)*
*   **Infrastructure IP Resolutions (For Monitoring Context)**:
    *   [193.61.96.151](https://www.virustotal.com/gui/ip-address/193.61.96.151)
    *   [193.61.96.247](https://www.virustotal.com/gui/ip-address/193.61.96.247)
    *   [193.61.96.165](https://www.virustotal.com/gui/ip-address/193.61.96.165)
    *   [193.61.96.198](https://www.virustotal.com/gui/ip-address/193.61.96.198)

---

## IV. Key Threats Identified

The threats identified during analysis fall into localized web-path detections rather than broad infrastructure compromises.

### Moderate Severity Threats

#### Flagged Web Paths on [harperadams.ac.uk](https://www.virustotal.com/gui/domain/harperadams.ac.uk)
*   **Target Resource**: [https://harperadams.ac.uk/events/ifsa/papers/2/2.5/](https://www.virustotal.com/gui/url/06c50c5fb3b2824acd34761ac10c11a132a855f1d3c8d3b64adbc28dd49257e7)
    *   **Detection**: 4 out of 95 security vendors flagged this URL as malicious.
    *   **Analysis**: This path is associated with event paper submissions (IFSA domain sub-path). Malicious flags usually indicate web page defacement, malicious JavaScript injection, or hosting of unauthorized files within the legacy event directory.
*   **Target Resource**: [http://harperadams.ac.uk/events/ifsa/papers/2/2.5](https://www.virustotal.com/gui/url/a38b45df8874e280ae52f156c72d7248d5c596ca6dced982bc21f04ecb292cb5)
    *   **Detection**: 4 out of 94 security vendors flagged this HTTP variant.
    *   **Analysis**: Unencrypted access to the same legacy event directory exposes end users to cleartext transport risk alongside content-based vendor flags.

---

## V. Undetected/Benign Observations

A significant portion of the queried infrastructure returned clean telemetry results. These findings confirm that primary academic services are operational without overt domain-level blacklisting.

### Monitored Core Domains (0 Malicious Detections)
*   [harper-adams.ac.uk](https://www.virustotal.com/gui/domain/harper-adams.ac.uk) (0/91 vendors)
*   [harper.ac.uk](https://www.virustotal.com/gui/domain/harper.ac.uk) (0/91 vendors)
*   [harperadams.ac.uk](https://www.virustotal.com/gui/domain/harperadams.ac.uk) (0/91 vendors at domain level)
*   [harperkeelevets.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevets.ac.uk) (0/91 vendors)
*   [harperkeelevetschool.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevetschool.ac.uk) (0/91 vendors)
*   [hau.ac.uk](https://www.virustotal.com/gui/domain/hau.ac.uk) (0/91 vendors)
*   [hkvets.ac.uk](https://www.virustotal.com/gui/domain/hkvets.ac.uk) (0/91 vendors)
*   [openfields.ac.uk](https://www.virustotal.com/gui/domain/openfields.ac.uk) (0/91 vendors)
*   [reednet.ac.uk](https://www.virustotal.com/gui/domain/reednet.ac.uk) (0/91 vendors)
*   [schoolofsustainablefoodandfarming.ac.uk](https://www.virustotal.com/gui/domain/schoolofsustainablefoodandfarming.ac.uk) (0/91 vendors)
*   [ssff.ac.uk](https://www.virustotal.com/gui/domain/ssff.ac.uk) (0/91 vendors)

### Communicating Files & URLs
*   **Document Analysis**: The PDF document [1614261012_anii-hau-scholarships-2021.pdf (0f5d17901348...)](https://www.virustotal.com/gui/file/0f5d179013483e31dc5882fd30df07988be8d907905bbdc4304a63c94422c51a) associated with [harper-adams.ac.uk](https://www.virustotal.com/gui/domain/harper-adams.ac.uk) was evaluated. It maintains a clean score (0/77 security vendors flagged it) and is assessed as benign administrative documentation.
*   **Infrastructure Endpoints**: Key endpoints such as [https://harper-adams.ac.uk/](https://www.virustotal.com/gui/url/ff4bfbdca1af31044c91cea7188baae4e7024a526953d4d5672aa7c24c98544f), [https://jobs.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/cda659a24faa328e8da194f27c83ae2a2f99a04acbe6fc4eab4586c61a452e55), [https://results.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/6642b5d84af5d2f742f9bfba630942cddaa6afb4c92233b9afe8902bfa385c3a), and [https://network-access.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/7d21a7dcddec0660a788aeae612e5b30caa50fff6527506e9367444859e34bb3) present 0 malicious detections across security engines.
*   **Subdomain Architecture**: Subdomains such as [vle.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/vle.harper-adams.ac.uk), [mymail.harper.ac.uk](https://www.virustotal.com/gui/domain/mymail.harper.ac.uk), [autodiscover.hkvets.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hkvets.ac.uk), and [students.hkvets.ac.uk](https://www.virustotal.com/gui/domain/students.hkvets.ac.uk) represent standard institutional services (Virtual Learning Environment, Mail, Autodiscover, Assessment portals) and show no current indicators of compromise.

---

## Target (DOMAIN): [harper-adams.ac.uk](https://www.virustotal.com/gui/domain/harper-adams.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://harper-adams.ac.uk/](https://www.virustotal.com/gui/url/ff4bfbdca1af31044c91cea7188baae4e7024a526953d4d5672aa7c24c98544f) *(Verdict: 0/92 malicious)*
  - [https://www.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/dc2c610ab53ac0e735750d758cfef9693b5610e742ea08feae405799c2a6165f) *(Verdict: 0/92 malicious)*
  - [http://sendy.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/925b39b06168f37376de2d9a6ed498a5fb813d0bd9bb13abaa92d3e0937a2a4e) *(Verdict: 0/92 malicious)*
  - [https://cdn.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/a955f99338e468063f5d1a336889760413964399ae1a79aed6fd6b30ea75d7e2) *(Verdict: 0/92 malicious)*
  - [http://harper-adams.ac.uk/](https://www.virustotal.com/gui/url/34fe5ab019b9ab0ad29d0f3d0d686eb8a06c5ae780b768b9ede82c596261d50e) *(Verdict: 0/92 malicious)*
  - [https://generalkempvip.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/a04516ab3fc6c64cdf1e5337a292cc82ec20e9c89e18e5adf8dbbe322684f8e6) *(Verdict: 0/93 malicious)*
  - [https://harper-adams.ac.uk/oala/metadata](https://www.virustotal.com/gui/url/bf1476d0021e7f192827d7d339dee0d98fc017afdc10d3a95813e8dfac3e858f) *(Verdict: 0/93 malicious)*
  - [https://jobs.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/cda659a24faa328e8da194f27c83ae2a2f99a04acbe6fc4eab4586c61a452e55) *(Verdict: 0/94 malicious)*
  - [http://lchico-santamarta@harper-adams.ac.uk/](https://www.virustotal.com/gui/url/eca0264cd582478cc78bf30f12c7d969cb63c78be5ad1985598a46b5b9b679a6) *(Verdict: 0/98 malicious)*
  - [https://network-access.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/7d21a7dcddec0660a788aeae612e5b30caa50fff6527506e9367444859e34bb3) *(Verdict: 0/98 malicious)*
  - [http://www.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/c3f905e9775ec69ed401df199ba66a810a43dc066b7b1d9a12792ff0cb6751c3) *(Verdict: 0/98 malicious)*
  - [https://mobiletimetable.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/1b16aac68b3bd1763d65951e4216aef9d890c88c75607d2671467b9600ec39d6) *(Verdict: 0/98 malicious)*
  - [https://results.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/6642b5d84af5d2f742f9bfba630942cddaa6afb4c92233b9afe8902bfa385c3a) *(Verdict: 0/98 malicious)*
  - [https://store.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/4bcd0184c4ab5a03d24286290302d4efb4b06327e3b1b98ab5ae1d20f2c51685) *(Verdict: 0/97 malicious)*
  - [http://email.harper-adams.ac.uk/](https://www.virustotal.com/gui/url/9c03b9bf706fc4b6b0d751d40ebe0c46dbf05b3fdebce0d387864cd0f946f5ac) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [1614261012_anii-hau-scholarships-2021.pdf (0f5d17901348...)](https://www.virustotal.com/gui/file/0f5d179013483e31dc5882fd30df07988be8d907905bbdc4304a63c94422c51a) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [193.61.96.151](https://www.virustotal.com/gui/ip-address/193.61.96.151) *(Date: 2019-12-11)*
  - [193.61.96.247](https://www.virustotal.com/gui/ip-address/193.61.96.247) *(Date: 2014-03-11)*
- **Subdomains**:
  - [sendy.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/sendy.harper-adams.ac.uk)
  - [test-delegates.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/test-delegates.harper-adams.ac.uk)
  - [delegates.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/delegates.harper-adams.ac.uk)
  - [playground.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/playground.harper-adams.ac.uk)
  - [dsrs.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/dsrs.harper-adams.ac.uk)
  - [cafm.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/cafm.harper-adams.ac.uk)
  - [survey.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/survey.harper-adams.ac.uk)
  - [enterpriseenrollment.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.harper-adams.ac.uk)
  - [vle.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/vle.harper-adams.ac.uk)
  - [lyncdiscover.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.harper-adams.ac.uk)
  - [myhacard.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/myhacard.harper-adams.ac.uk)
  - [rdesks01.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/rdesks01.harper-adams.ac.uk)
  - [tsrs.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/tsrs.harper-adams.ac.uk)
  - [aup.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/aup.harper-adams.ac.uk)
  - [view.harper-adams.ac.uk](https://www.virustotal.com/gui/domain/view.harper-adams.ac.uk)
---
## Target (DOMAIN): [harper.ac.uk](https://www.virustotal.com/gui/domain/harper.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://harper.ac.uk/](https://www.virustotal.com/gui/url/ebbb9c4c55f82e77e1be735ae8acc6aa1db00c2cde502b2acdd85afdebe13fde) *(Verdict: 0/92 malicious)*
  - [http://harper.ac.uk/privacy-notice](https://www.virustotal.com/gui/url/2821ffa88b29c5d88d60acf79e7db6e3daaaffa0917e1691b37e80bc7a546f38) *(Verdict: 0/92 malicious)*
  - [http://www.harper.ac.uk/](https://www.virustotal.com/gui/url/94b32438940f134bc72ec620f3a8cbb05585c97a2bb8538918146cb4a6439b7c) *(Verdict: 0/92 malicious)*
  - [http://harper.ac.uk/](https://www.virustotal.com/gui/url/e617fd0a23d563cb3d1114c4516dc6afcd049ca8797ced07dddb0223a752f061) *(Verdict: 0/92 malicious)*
  - [http://harper.ac.uk/beekeepers](https://www.virustotal.com/gui/url/3beead58702bbec419ef1314bdc40ac7f78a8e78a6d13928a1e0eb28a1becb00) *(Verdict: 0/94 malicious)*
  - [http://harper.ac.uk/refguide](https://www.virustotal.com/gui/url/efdd55762cf9bde8fee72f58af9fe4a80c1adc2e76d7886da3bb33e2ef2e7c93) *(Verdict: 0/90 malicious)*
  - [341f3c0737a0fb3cd304e70518c2638b4f6ca11fcbd64735d33946740aac7004](https://www.virustotal.com/gui/url/341f3c0737a0fb3cd304e70518c2638b4f6ca11fcbd64735d33946740aac7004) *(Verdict: Undetected)*
  - [http://harper.ac.uk/richard-byrne](https://www.virustotal.com/gui/url/0af39c3ad4df526ee72606572a7eec1ccf27f4f13496c9eadee65b00125fbb75) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [193.61.96.165](https://www.virustotal.com/gui/ip-address/193.61.96.165) *(Date: 2025-05-02)*
  - [193.61.96.151](https://www.virustotal.com/gui/ip-address/193.61.96.151) *(Date: 2019-03-31)*
  - [193.61.96.247](https://www.virustotal.com/gui/ip-address/193.61.96.247) *(Date: 2015-04-23)*
- **Subdomains**:
  - [mymail.harper.ac.uk](https://www.virustotal.com/gui/domain/mymail.harper.ac.uk)
  - [www.harper.ac.uk](https://www.virustotal.com/gui/domain/www.harper.ac.uk)
  - [harper.ac.uk](https://www.virustotal.com/gui/domain/harper.ac.uk)
---
## Target (DOMAIN): [harperadams.ac.uk](https://www.virustotal.com/gui/domain/harperadams.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://harperadams.ac.uk/events/ifsa/papers/2/2.5/](https://www.virustotal.com/gui/url/06c50c5fb3b2824acd34761ac10c11a132a855f1d3c8d3b64adbc28dd49257e7) *(Verdict: 4/95 malicious)*
  - [http://harperadams.ac.uk/events/ifsa/papers/2/2.5](https://www.virustotal.com/gui/url/a38b45df8874e280ae52f156c72d7248d5c596ca6dced982bc21f04ecb292cb5) *(Verdict: 4/94 malicious)*
  - [http://harperadams.ac.uk/](https://www.virustotal.com/gui/url/7b1f246fb996f9688fb8141f7e86e84d686279371c4564d75aed6b59264613e9) *(Verdict: 0/92 malicious)*
---
## Target (DOMAIN): [harperkeelevets.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevets.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [193.61.96.198](https://www.virustotal.com/gui/ip-address/193.61.96.198) *(Date: 2021-01-12)*
---
## Target (DOMAIN): [harperkeelevetschool.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevetschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://harperkeelevetschool.ac.uk/](https://www.virustotal.com/gui/url/4d97963164e792aafac88f8d665592e871e30c59c34f987ce035b7f680fb8847) *(Verdict: 0/92 malicious)*
  - [https://www.harperkeelevetschool.ac.uk/](https://www.virustotal.com/gui/url/cb7d9429047e0087361484ae7a41691f2fcfe8dd00436c0ed152c0b65479a11b) *(Verdict: 0/92 malicious)*
  - [http://harperkeelevetschool.ac.uk/](https://www.virustotal.com/gui/url/15a6c5eebc84f90d39712cb72dbc0dc1a96ec42e23bf8d53ed5422051d74295c) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [193.61.96.198](https://www.virustotal.com/gui/ip-address/193.61.96.198) *(Date: 2019-09-16)*
- **Subdomains**:
  - [com.harperkeelevetschool.ac.uk](https://www.virustotal.com/gui/domain/com.harperkeelevetschool.ac.uk)
  - [www.harperkeelevetschool.ac.uk](https://www.virustotal.com/gui/domain/www.harperkeelevetschool.ac.uk)
  - [harperkeelevetschool.ac.uk](https://www.virustotal.com/gui/domain/harperkeelevetschool.ac.uk)
---
## Target (DOMAIN): [hau.ac.uk](https://www.virustotal.com/gui/domain/hau.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [shauntestribbonsbc.hau.ac.uk](https://www.virustotal.com/gui/domain/shauntestribbonsbc.hau.ac.uk)
---
## Target (DOMAIN): [hkvets.ac.uk](https://www.virustotal.com/gui/domain/hkvets.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://hkvets.ac.uk/](https://www.virustotal.com/gui/url/4892e6f5e22a3eab82a455cf0e38630922e29760c16aa6902408664f4c316443) *(Verdict: 0/96 malicious)*
  - [http://autodiscover.hkvets.ac.uk/](https://www.virustotal.com/gui/url/781864c402ddfb0e845745ced444314817b56cdf3e5a030540067d10b1239262) *(Verdict: 0/96 malicious)*
- **Subdomains**:
  - [autodiscover.hkvets.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.hkvets.ac.uk)
  - [students.hkvets.ac.uk](https://www.virustotal.com/gui/domain/students.hkvets.ac.uk)
  - [assessments.hkvets.ac.uk](https://www.virustotal.com/gui/domain/assessments.hkvets.ac.uk)
---
## Target (DOMAIN): [openfields.ac.uk](https://www.virustotal.com/gui/domain/openfields.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [reednet.ac.uk](https://www.virustotal.com/gui/domain/reednet.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [schoolofsustainablefoodandfarming.ac.uk](https://www.virustotal.com/gui/domain/schoolofsustainablefoodandfarming.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ssff.ac.uk](https://www.virustotal.com/gui/domain/ssff.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---