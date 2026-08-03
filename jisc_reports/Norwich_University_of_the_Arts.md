# GTI Analysis Report
Generated on: 2026-07-31 13:25:30


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted leveraging VirusTotal and Google Threat Intelligence (GTI) aggregated telemetry as of July 31, 2026. The scope of this assessment targeted six core domain assets associated with Norwich University of the Arts:
* [norwichuni.ac.uk](https://www.virustotal.com/gui/domain/norwichuni.ac.uk)
* [norwichuniarts.ac.uk](https://www.virustotal.com/gui/domain/norwichuniarts.ac.uk)
* [nsad.ac.uk](https://www.virustotal.com/gui/domain/nsad.ac.uk)
* [nua.ac.uk](https://www.virustotal.com/gui/domain/nua.ac.uk)
* [nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca.ac.uk)
* [nucarts.ac.uk](https://www.virustotal.com/gui/domain/nucarts.ac.uk)

Across all analyzed domain assets, 0 out of over 90 security vendors detected malicious activity (Verdict: **UNDETECTED** / Severity: **NONE**). The surrounding digital infrastructure—comprising over 25 associated web endpoints, subdomains, and public IP resolution histories—reflects legitimate academic, administrative, and branding operations. 

While no active operational compromises, phishing campaigns, or malicious file payloads were observed in the current dataset, higher education digital footprints are inherently attractive targets for initial access brokers (IABs), credential harvesting campaigns, and unauthorized web app exposure (e.g., development and staging environments). Threat exposure remains low, but continuous attack surface management (ASM) and DNS hygiene are recommended.

---

## II. Threat Actors and Campaigns

Based strictly on the aggregated telemetry provided in this threat intelligence assessment:

* **Identified Threat Actors**: **None.** No Advanced Persistent Threat (APT) groups, financial cybercrime syndicates, or opportunistic threat actors were attributed to any of the primary domains ([norwichuni.ac.uk](https://www.virustotal.com/gui/domain/norwichuni.ac.uk), [norwichuniarts.ac.uk](https://www.virustotal.com/gui/domain/norwichuniarts.ac.uk), [nsad.ac.uk](https://www.virustotal.com/gui/domain/nsad.ac.uk), [nua.ac.uk](https://www.virustotal.com/gui/domain/nua.ac.uk), [nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca.ac.uk), or [nucarts.ac.uk](https://www.virustotal.com/gui/domain/nucarts.ac.uk)) or their underlying infrastructure.
* **Active Campaigns**: **None.** There is no evidence of active malicious traffic, typosquatting diversion campaigns, C2 infrastructure hosting, or phishing campaigns leveraging these domain structures.

---

## III. Actionable Summary

### Priority Remediation & Attack Surface Hardening Steps
1. **Staging & Development Environment Isolation**: Audit access controls and ensure strict network segmentation/authentication on exposure points such as [dev.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/dev.norwichuni.ac.uk), [staging.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/staging.norwichuni.ac.uk), [staging2.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/staging2.norwichuni.ac.uk), and [dev.nua.ac.uk](https://www.virustotal.com/gui/domain/dev.nua.ac.uk) to prevent inadvertent data leakage or web application vulnerabilities.
2. **Virtual Desktop & Remote Access Hardening**: Implement strict multi-factor authentication (MFA) and zero-trust conditional access policies on remote access infrastructure such as [vdi.nua.ac.uk](https://www.virustotal.com/gui/domain/vdi.nua.ac.uk) and [nua-rds01.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-rds01.nua.ac.uk).
3. **DNS & Legacy Domain Management**: Maintain active control and security enforcement over legacy brand domains ([nsad.ac.uk](https://www.virustotal.com/gui/domain/nsad.ac.uk), [nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca.ac.uk), [nucarts.ac.uk](https://www.virustotal.com/gui/domain/nucarts.ac.uk)) to prevent domain hijacking or unauthorized DNS modification. Ensure standard MTA-STS ([mta-sts.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.norwichuni.ac.uk)) and DMARC policies are strictly enforced.

### Proactive Detection Rules (YARA)
Because no malicious binaries or scripts were detected during this evaluation, the following proactive YARA rule is drafted for threat hunting and SOC ingestion to detect suspicious web shells or unauthorized code execution attempts within web application endpoints:

```yara
rule Hunt_Academic_WebShell_Generic {
    meta:
        description = "Proactive threat hunting rule to identify potential PHP/ASP web shells on public-facing academic web endpoints"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "MEDIUM"

    strings:
        $php_tag = "<?php" ascii wide
        $func_eval = "eval(base64_decode(" ascii wide
        $func_system = "system($_" ascii wide
        $func_shell = "shell_exec($_" ascii wide
        $func_passthru = "passthru($_" ascii wide
        $cmd_exec = "proc_open(" ascii wide

    condition:
        $php_tag and (1 of ($func_*) or $cmd_exec)
}
```

### Network Blocklist Candidates
* **Malicious Network Blocklist**: **None.** Currently, no IP addresses or domains meet the criteria for firewall blocklists as zero malicious indicators were identified.
* **Monitored Infrastructure (Allowlist / Logging Candidates)**: The following infrastructure associated with the academic institution should be registered in logging tools as known institutional assets rather than blocked:
  * Public IPs: [77.68.20.236](https://www.virustotal.com/gui/ip-address/77.68.20.236), [192.124.249.159](https://www.virustotal.com/gui/ip-address/192.124.249.159), [192.124.249.67](https://www.virustotal.com/gui/ip-address/192.124.249.67), [109.228.58.61](https://www.virustotal.com/gui/ip-address/109.228.58.61), [88.208.245.177](https://www.virustotal.com/gui/ip-address/88.208.245.177), [212.219.141.11](https://www.virustotal.com/gui/ip-address/212.219.141.11), [212.219.141.1](https://www.virustotal.com/gui/ip-address/212.219.141.1), [212.219.141.9](https://www.virustotal.com/gui/ip-address/212.219.141.9)
  * Internal Private IP Resolutions (Historical DNS): [10.9.10.31](https://www.virustotal.com/gui/ip-address/10.9.10.31), [10.9.10.37](https://www.virustotal.com/gui/ip-address/10.9.10.37)

---

## IV. Key Threats Identified

The telemetry analysis returned **zero malicious files** across all severity tiers.

### High / Critical Severity
* **No threats detected.**

### Medium Severity
* **No threats detected.**

### Low Severity
* **No threats detected.**

---

## V. Undetected/Benign Observations

All assets evaluated represent legitimate, uncompromised infrastructure supporting Norwich University of the Arts' operational ecosystem.

### Primary Domain & Web Infrastructure Breakdown
1. **[norwichuni.ac.uk](https://www.virustotal.com/gui/domain/norwichuni.ac.uk)** (Verdict: 0/91 Malicious)
   * **Associated URLs**: All contacted web resources, including main landing pages ([https://norwichuni.ac.uk/](https://www.virustotal.com/gui/url/1780ae0481c856611299177d8e4c070b9ffd8429ba4a77fb15e116ff021b602a), [http://norwichuni.ac.uk/](https://www.virustotal.com/gui/url/24ad2e332843b59ea5c81d2f8461fbe7e28a358e2a1d2d44ee9435bc051de630), [https://www.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/dbf436d527cd51965b23bbd3a9a16eba9d8b8cdc0e9089ef90b8f66cb138ab69)), portal endpoints ([https://your.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/32d2e2b493d3172321194b6cef0847f66b6fbd66c81552394778dbc403b515c1), [http://evision.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/21bdb8ce6688ebe1fefc7ba4684e2146b3e7cb00f616471f12f6f0658ffdb4f2), [https://evision.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/1fd76e1664d86124b49f2a228347b602ad8dc5f9691165675b2c9b9ba77115cc), [http://my.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/50af6e637cc139a4e897630a92b9f023c0a14c539ce0d262b3d735996a3cf686), [https://profile.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/36581d386dbd9f8c6b2e8e3423fa9483925d8f272dc006453d3468cd225dbab4)), educational services ([https://library.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/b9538809d16cda7119ac7adc64099098864e7a765dd6758ec94a15f622c13fdc), [https://vle.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/3fb303675b79293ec957002744bbef41eb77b88553a1668cbc4904f72cd8f154), [https://help.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/1d5229156111f4768213559828eb6c00d8c60a43d79f48d4463222104841a7a0)), marketing links ([https://norwichuni.ac.uk/?utm_source=spotify&utm_medium=ad&utm_campaign=brand_2026&utm_id=118214](https://www.virustotal.com/gui/url/25944b0f51b4fdc43552e7e8f6c169221d0f15ba93e66c7891b433572d384a8a)), and informational content ([https://norwichuni.ac.uk/courses/open-days/undergraduate-open-days](https://www.virustotal.com/gui/url/dc402176e7c4d812e1953f10dfd97a28697e20dada7d33e4e7ee54ad4775bb21), [https://norwichuni.ac.uk/news/gold-for-norwich-in-the-teaching-excellence-framework/](https://www.virustotal.com/gui/url/c8e3fd0f2ac6a6de0f96c9ecad018772c82e94df51817490e3052121dc0270c7), [https://norwichuni.ac.uk/about-us/news/gold-for-norwich-in-the-teaching-excellence-framework/](https://www.virustotal.com/gui/url/3bf70ae7a075f74ad456226543cc21eeeef489a4180f18b1784b509d98d4421b)) were clean (0/91 to 0/98 vendor detections).
   * **IP Resolution History**: Resolves to public addresses [77.68.20.236](https://www.virustotal.com/gui/ip-address/77.68.20.236) (last seen 2024-10-15) and [192.124.249.159](https://www.virustotal.com/gui/ip-address/192.124.249.159) (last seen 2023-09-10).
   * **Subdomain Map**: Features operational subdomains including internal/HR tools ([peoplehublearning.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/peoplehublearning.norwichuni.ac.uk), [peoplehub.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/peoplehub.norwichuni.ac.uk), [jobs.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/jobs.norwichuni.ac.uk), [financeportal.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/financeportal.norwichuni.ac.uk)), development/staging platforms ([dev.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/dev.norwichuni.ac.uk), [staging.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/staging.norwichuni.ac.uk), [staging2.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/staging2.norwichuni.ac.uk), [storybook.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/storybook.norwichuni.ac.uk)), and infrastructure security/DNS services ([autodiscover.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.norwichuni.ac.uk), [mta-sts.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.norwichuni.ac.uk), [ns01.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/ns01.norwichuni.ac.uk), [marketing.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/marketing.norwichuni.ac.uk), [docs.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/docs.norwichuni.ac.uk), [forms.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/forms.norwichuni.ac.uk), [images.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/images.norwichuni.ac.uk)).

2. **[norwichuniarts.ac.uk](https://www.virustotal.com/gui/domain/norwichuniarts.ac.uk)** (Verdict: 0/91 Malicious)
   * Serves as an auxiliary domain asset. Fully benign with no security flags.

3. **[nsad.ac.uk](https://www.virustotal.com/gui/domain/nsad.ac.uk)** (Verdict: 0/91 Malicious)
   * Legacy domain (Norwich School of Art and Design). Preserved subdomains include [student.nsad.ac.uk](https://www.virustotal.com/gui/domain/student.nsad.ac.uk), [net.nsad.ac.uk](https://www.virustotal.com/gui/domain/net.nsad.ac.uk), and [www.nsad.ac.uk](https://www.virustotal.com/gui/domain/www.nsad.ac.uk).

4. **[nua.ac.uk](https://www.virustotal.com/gui/domain/nua.ac.uk)** (Verdict: 0/91 Malicious)
   * Primary legacy academic web portal.
   * **Associated URLs**: [https://nua.ac.uk/](https://www.virustotal.com/gui/url/14311a796bfe312e3e2ffb76d786050fa93b070daa46eeaabd9c17bcdfc9c324), [http://nua.ac.uk/](https://www.virustotal.com/gui/url/d3a174677ee9d3dfb0b8a7fbfc55ad284b72473bdc567cc5faf8ee51fbaef498), [http://www.nua.ac.uk/](https://www.virustotal.com/gui/url/5b1dad577b2ffd754cd832ca6be5f00c78cc7c88c6dfb3335cca4beaa1caa2be), [https://www.nua.ac.uk/](https://www.virustotal.com/gui/url/2c6106e1d11b2abae2d25f23dc43e43f26dd9db220145ba44677fc777171527c), and portal [https://my.nua.ac.uk/](https://www.virustotal.com/gui/url/b80d2c2d57155db4c693dde3d7168e450b899247094648ff67e0f20bd5428fb1) were clean across vendors.
   * **IP Resolution History**: Resolves historically to [192.124.249.67](https://www.virustotal.com/gui/ip-address/192.124.249.67), [77.68.20.236](https://www.virustotal.com/gui/ip-address/77.68.20.236), [109.228.58.61](https://www.virustotal.com/gui/ip-address/109.228.58.61), [212.219.141.11](https://www.virustotal.com/gui/ip-address/212.219.141.11), and internal subnets [10.9.10.31](https://www.virustotal.com/gui/ip-address/10.9.10.31) and [10.9.10.37](https://www.virustotal.com/gui/ip-address/10.9.10.37).
   * **Subdomain Map**: Infrastructure includes [nua-cp02.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-cp02.nua.ac.uk), [timetabletest.nua.ac.uk](https://www.virustotal.com/gui/domain/timetabletest.nua.ac.uk), remote infrastructure [vdi.nua.ac.uk](https://www.virustotal.com/gui/domain/vdi.nua.ac.uk) and [nua-rds01.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-rds01.nua.ac.uk), educational services ([shortcourses.nua.ac.uk](https://www.virustotal.com/gui/domain/shortcourses.nua.ac.uk), [collection.nua.ac.uk](https://www.virustotal.com/gui/domain/collection.nua.ac.uk), [discovery.nua.ac.uk](https://www.virustotal.com/gui/domain/discovery.nua.ac.uk), [mylib.nua.ac.uk](https://www.virustotal.com/gui/domain/mylib.nua.ac.uk)), administrative systems ([status.nua.ac.uk](https://www.virustotal.com/gui/domain/status.nua.ac.uk), [ems.nua.ac.uk](https://www.virustotal.com/gui/domain/ems.nua.ac.uk), [hybridmail.nua.ac.uk](https://www.virustotal.com/gui/domain/hybridmail.nua.ac.uk)), nameservers ([nua-ns01.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-ns01.nua.ac.uk), [nua-ns02.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-ns02.nua.ac.uk)), environment [dev.nua.ac.uk](https://www.virustotal.com/gui/domain/dev.nua.ac.uk), and root alias [nua.ac.uk](https://www.virustotal.com/gui/domain/nua.ac.uk).

5. **[nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca.ac.uk)** (Verdict: 0/91 Malicious)
   * Legacy domain (Norwich University College of the Arts).
   * **Associated URLs**: [http://nuca.ac.uk/](https://www.virustotal.com/gui/url/0228a8ef6c05001a848bdb61ee3ae526e8ab27b6d248a106ee6958bcc16dab1b) and [https://nuca.ac.uk/](https://www.virustotal.com/gui/url/3eac2b7eef1878332f243e15ef952732ad454cdfeda432c7d8bed7f4ee5e8e60) returned 0/92 vendor flags.
   * **IP Resolution History**: Resolves historically to [88.208.245.177](https://www.virustotal.com/gui/ip-address/88.208.245.177), [212.219.141.1](https://www.virustotal.com/gui/ip-address/212.219.141.1), and [212.219.141.9](https://www.virustotal.com/gui/ip-address/212.219.141.9).
   * **Subdomain Map**: Preserved services include [nuca-ns01.nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca-ns01.nuca.ac.uk), [nuca-ns02.nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca-ns02.nuca.ac.uk), identity provider [idp.nuca.ac.uk](https://www.virustotal.com/gui/domain/idp.nuca.ac.uk), portal [evision.nuca.ac.uk](https://www.virustotal.com/gui/domain/evision.nuca.ac.uk), mail host [mail.nuca.ac.uk](https://www.virustotal.com/gui/domain/mail.nuca.ac.uk), print service [papercut.nuca.ac.uk](https://www.virustotal.com/gui/domain/papercut.nuca.ac.uk), and web host [www.nuca.ac.uk](https://www.virustotal.com/gui/domain/www.nuca.ac.uk).

6. **[nucarts.ac.uk](https://www.virustotal.com/gui/domain/nucarts.ac.uk)** (Verdict: 0/91 Malicious)
   * Preserved auxiliary domain asset. Completely clean.

---

## Target (DOMAIN): [norwichuni.ac.uk](https://www.virustotal.com/gui/domain/norwichuni.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://norwichuni.ac.uk/](https://www.virustotal.com/gui/url/1780ae0481c856611299177d8e4c070b9ffd8429ba4a77fb15e116ff021b602a) *(Verdict: 0/92 malicious)*
  - [https://your.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/32d2e2b493d3172321194b6cef0847f66b6fbd66c81552394778dbc403b515c1) *(Verdict: 0/92 malicious)*
  - [http://evision.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/21bdb8ce6688ebe1fefc7ba4684e2146b3e7cb00f616471f12f6f0658ffdb4f2) *(Verdict: 0/91 malicious)*
  - [http://my.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/50af6e637cc139a4e897630a92b9f023c0a14c539ce0d262b3d735996a3cf686) *(Verdict: 0/92 malicious)*
  - [http://norwichuni.ac.uk/](https://www.virustotal.com/gui/url/24ad2e332843b59ea5c81d2f8461fbe7e28a358e2a1d2d44ee9435bc051de630) *(Verdict: 0/93 malicious)*
  - [https://norwichuni.ac.uk/courses/open-days/undergraduate-open-days](https://www.virustotal.com/gui/url/dc402176e7c4d812e1953f10dfd97a28697e20dada7d33e4e7ee54ad4775bb21) *(Verdict: 0/93 malicious)*
  - [https://evision.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/1fd76e1664d86124b49f2a228347b602ad8dc5f9691165675b2c9b9ba77115cc) *(Verdict: 0/93 malicious)*
  - [https://norwichuni.ac.uk/news/gold-for-norwich-in-the-teaching-excellence-framework/](https://www.virustotal.com/gui/url/c8e3fd0f2ac6a6de0f96c9ecad018772c82e94df51817490e3052121dc0270c7) *(Verdict: 0/91 malicious)*
  - [https://norwichuni.ac.uk/?utm_source=spotify&utm_medium=ad&utm_campaign=brand_2026&utm_id=118214](https://www.virustotal.com/gui/url/25944b0f51b4fdc43552e7e8f6c169221d0f15ba93e66c7891b433572d384a8a) *(Verdict: 0/91 malicious)*
  - [https://norwichuni.ac.uk/about-us/news/gold-for-norwich-in-the-teaching-excellence-framework/](https://www.virustotal.com/gui/url/3bf70ae7a075f74ad456226543cc21eeeef489a4180f18b1784b509d98d4421b) *(Verdict: 0/95 malicious)*
  - [https://www.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/dbf436d527cd51965b23bbd3a9a16eba9d8b8cdc0e9089ef90b8f66cb138ab69) *(Verdict: 0/95 malicious)*
  - [https://library.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/b9538809d16cda7119ac7adc64099098864e7a765dd6758ec94a15f622c13fdc) *(Verdict: 0/95 malicious)*
  - [https://vle.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/3fb303675b79293ec957002744bbef41eb77b88553a1668cbc4904f72cd8f154) *(Verdict: 0/94 malicious)*
  - [https://profile.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/36581d386dbd9f8c6b2e8e3423fa9483925d8f272dc006453d3468cd225dbab4) *(Verdict: 0/97 malicious)*
  - [https://help.norwichuni.ac.uk/](https://www.virustotal.com/gui/url/1d5229156111f4768213559828eb6c00d8c60a43d79f48d4463222104841a7a0) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.20.236](https://www.virustotal.com/gui/ip-address/77.68.20.236) *(Date: 2024-10-15)*
  - [192.124.249.159](https://www.virustotal.com/gui/ip-address/192.124.249.159) *(Date: 2023-09-10)*
- **Subdomains**:
  - [peoplehublearning.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/peoplehublearning.norwichuni.ac.uk)
  - [autodiscover.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.norwichuni.ac.uk)
  - [mta-sts.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.norwichuni.ac.uk)
  - [storybook.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/storybook.norwichuni.ac.uk)
  - [ns01.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/ns01.norwichuni.ac.uk)
  - [dev.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/dev.norwichuni.ac.uk)
  - [marketing.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/marketing.norwichuni.ac.uk)
  - [peoplehub.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/peoplehub.norwichuni.ac.uk)
  - [jobs.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/jobs.norwichuni.ac.uk)
  - [docs.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/docs.norwichuni.ac.uk)
  - [staging2.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/staging2.norwichuni.ac.uk)
  - [financeportal.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/financeportal.norwichuni.ac.uk)
  - [staging.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/staging.norwichuni.ac.uk)
  - [forms.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/forms.norwichuni.ac.uk)
  - [images.norwichuni.ac.uk](https://www.virustotal.com/gui/domain/images.norwichuni.ac.uk)
---
## Target (DOMAIN): [norwichuniarts.ac.uk](https://www.virustotal.com/gui/domain/norwichuniarts.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [nsad.ac.uk](https://www.virustotal.com/gui/domain/nsad.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [student.nsad.ac.uk](https://www.virustotal.com/gui/domain/student.nsad.ac.uk)
  - [net.nsad.ac.uk](https://www.virustotal.com/gui/domain/net.nsad.ac.uk)
  - [www.nsad.ac.uk](https://www.virustotal.com/gui/domain/www.nsad.ac.uk)
---
## Target (DOMAIN): [nua.ac.uk](https://www.virustotal.com/gui/domain/nua.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nua.ac.uk/](https://www.virustotal.com/gui/url/14311a796bfe312e3e2ffb76d786050fa93b070daa46eeaabd9c17bcdfc9c324) *(Verdict: 0/92 malicious)*
  - [http://nua.ac.uk/](https://www.virustotal.com/gui/url/d3a174677ee9d3dfb0b8a7fbfc55ad284b72473bdc567cc5faf8ee51fbaef498) *(Verdict: 0/92 malicious)*
  - [http://www.nua.ac.uk/](https://www.virustotal.com/gui/url/5b1dad577b2ffd754cd832ca6be5f00c78cc7c88c6dfb3335cca4beaa1caa2be) *(Verdict: 0/98 malicious)*
  - [https://www.nua.ac.uk/](https://www.virustotal.com/gui/url/2c6106e1d11b2abae2d25f23dc43e43f26dd9db220145ba44677fc777171527c) *(Verdict: 0/98 malicious)*
  - [https://my.nua.ac.uk/](https://www.virustotal.com/gui/url/b80d2c2d57155db4c693dde3d7168e450b899247094648ff67e0f20bd5428fb1) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.67](https://www.virustotal.com/gui/ip-address/192.124.249.67) *(Date: 2020-10-28)*
  - [77.68.20.236](https://www.virustotal.com/gui/ip-address/77.68.20.236) *(Date: 2019-11-07)*
  - [109.228.58.61](https://www.virustotal.com/gui/ip-address/109.228.58.61) *(Date: 2019-07-11)*
  - [10.9.10.31](https://www.virustotal.com/gui/ip-address/10.9.10.31) *(Date: 2014-03-10)*
  - [10.9.10.37](https://www.virustotal.com/gui/ip-address/10.9.10.37) *(Date: 2014-03-10)*
  - [212.219.141.11](https://www.virustotal.com/gui/ip-address/212.219.141.11) *(Date: 2014-03-10)*
- **Subdomains**:
  - [nua-cp02.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-cp02.nua.ac.uk)
  - [timetabletest.nua.ac.uk](https://www.virustotal.com/gui/domain/timetabletest.nua.ac.uk)
  - [vdi.nua.ac.uk](https://www.virustotal.com/gui/domain/vdi.nua.ac.uk)
  - [shortcourses.nua.ac.uk](https://www.virustotal.com/gui/domain/shortcourses.nua.ac.uk)
  - [dev.nua.ac.uk](https://www.virustotal.com/gui/domain/dev.nua.ac.uk)
  - [nua.ac.uk](https://www.virustotal.com/gui/domain/nua.ac.uk)
  - [collection.nua.ac.uk](https://www.virustotal.com/gui/domain/collection.nua.ac.uk)
  - [status.nua.ac.uk](https://www.virustotal.com/gui/domain/status.nua.ac.uk)
  - [ems.nua.ac.uk](https://www.virustotal.com/gui/domain/ems.nua.ac.uk)
  - [discovery.nua.ac.uk](https://www.virustotal.com/gui/domain/discovery.nua.ac.uk)
  - [mylib.nua.ac.uk](https://www.virustotal.com/gui/domain/mylib.nua.ac.uk)
  - [nua-rds01.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-rds01.nua.ac.uk)
  - [nua-ns02.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-ns02.nua.ac.uk)
  - [nua-ns01.nua.ac.uk](https://www.virustotal.com/gui/domain/nua-ns01.nua.ac.uk)
  - [hybridmail.nua.ac.uk](https://www.virustotal.com/gui/domain/hybridmail.nua.ac.uk)
---
## Target (DOMAIN): [nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://nuca.ac.uk/](https://www.virustotal.com/gui/url/0228a8ef6c05001a848bdb61ee3ae526e8ab27b6d248a106ee6958bcc16dab1b) *(Verdict: 0/92 malicious)*
  - [https://nuca.ac.uk/](https://www.virustotal.com/gui/url/3eac2b7eef1878332f243e15ef952732ad454cdfeda432c7d8bed7f4ee5e8e60) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [88.208.245.177](https://www.virustotal.com/gui/ip-address/88.208.245.177) *(Date: 2019-10-24)*
  - [212.219.141.1](https://www.virustotal.com/gui/ip-address/212.219.141.1) *(Date: 2016-04-14)*
  - [212.219.141.9](https://www.virustotal.com/gui/ip-address/212.219.141.9) *(Date: 2015-02-16)*
- **Subdomains**:
  - [nuca-ns01.nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca-ns01.nuca.ac.uk)
  - [nuca-ns02.nuca.ac.uk](https://www.virustotal.com/gui/domain/nuca-ns02.nuca.ac.uk)
  - [idp.nuca.ac.uk](https://www.virustotal.com/gui/domain/idp.nuca.ac.uk)
  - [evision.nuca.ac.uk](https://www.virustotal.com/gui/domain/evision.nuca.ac.uk)
  - [mail.nuca.ac.uk](https://www.virustotal.com/gui/domain/mail.nuca.ac.uk)
  - [papercut.nuca.ac.uk](https://www.virustotal.com/gui/domain/papercut.nuca.ac.uk)
  - [www.nuca.ac.uk](https://www.virustotal.com/gui/domain/www.nuca.ac.uk)
---
## Target (DOMAIN): [nucarts.ac.uk](https://www.virustotal.com/gui/domain/nucarts.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---