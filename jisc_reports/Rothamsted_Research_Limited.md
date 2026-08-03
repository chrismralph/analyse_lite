# GTI Analysis Report
Generated on: 2026-07-31 13:29:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Date**: July 31, 2026  
**Prepared by**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Source Telemetry**: VirusTotal / Google Threat Intelligence (GTI) Aggregated Data

---

## I. Executive Summary

A comprehensive threat intelligence review was conducted on targeted academic and research domain infrastructure associated with UK research institutions. The evaluated entities include [broomsbarn.ac.uk](https://www.virustotal.com/gui/domain/broomsbarn.ac.uk), [ceug.ac.uk](https://www.virustotal.com/gui/domain/ceug.ac.uk), and [rothamsted.ac.uk](https://www.virustotal.com/gui/domain/rothamsted.ac.uk).

Key findings from the aggregated telemetry reveal an overall **UNDETECTED** verdict across all 91 security vendor engines for every domain in scope. Zero active malicious payloads, host compromises, or command-and-control (C2) communications were observed across the target assets. The telemetry reflects standard administrative, operational, and research web service infrastructures, including mail gateways, API services, administrative web panels, and jump hosts (bastions). 

While no active exploitation or malicious behavior is present in this dataset, exposure of sensitive management endpoints (such as WebHost Manager interfaces, SSH bastions, and internal intranets) presents a potential attack surface for opportunistic threat actors targeting research institutions. Continuous surface-monitoring and robust access control policies are recommended to maintain this security posture.

---

## II. Threat Actors and Campaigns

Based on current multi-engine threat intelligence and behavioral analysis, **no Threat Actors or specialized threat campaigns** have been identified or attributed to the provided telemetry dataset. 

None of the primary domains ([broomsbarn.ac.uk](https://www.virustotal.com/gui/domain/broomsbarn.ac.uk), [ceug.ac.uk](https://www.virustotal.com/gui/domain/ceug.ac.uk), or [rothamsted.ac.uk](https://www.virustotal.com/gui/domain/rothamsted.ac.uk)), associated subdomains, or historical IP resolutions are linked to known Advanced Persistent Threat (APT) groups, cybercrime syndicates, or active spear-phishing infrastructures. 

*Intelligence Note*: Academic and scientific research organizations remain high-value targets for intellectual property theft and credential harvesting by state-sponsored actors. Although no actor activity was noted in this analysis, baseline operational security must be maintained across all public-facing services.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **Restrict Public Access to Management Endpoints**:
   - Limit access to administrative subdomains such as [root.ceug.ac.uk](https://www.virustotal.com/gui/domain/root.ceug.ac.uk), [whm.ceug.ac.uk](https://www.virustotal.com/gui/domain/whm.ceug.ac.uk), and [bastion.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/bastion.rothamsted.ac.uk) via IP allowlists, VPN enforcement, or Multi-Factor Authentication (MFA).
   - Ensure internal resources like [intra.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/intra.rothamsted.ac.uk) and [intranet.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/intranet.rothamsted.ac.uk) are not exposed to the public internet without pre-authentication gateways.

2. **Harden Mail Gateway Subdomains**:
   - Secure and continuously audit mail routing infrastructure including [spam.ceug.ac.uk](https://www.virustotal.com/gui/domain/spam.ceug.ac.uk), [mailrelay.ceug.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.ceug.ac.uk), [mails.ceug.ac.uk](https://www.virustotal.com/gui/domain/mails.ceug.ac.uk), [hermes.ceug.ac.uk](https://www.virustotal.com/gui/domain/hermes.ceug.ac.uk), and [smtp01.ceug.ac.uk](https://www.virustotal.com/gui/domain/smtp01.ceug.ac.uk). Ensure strict implementation of SPF, DKIM, and DMARC policies to prevent domain spoofing.

3. **Proactive Threat Hunting Rule**:
   - Deploy YARA logic to detect potential domain impersonation or phishing kits leveraging academic branding.

### Proactive YARA Hunting Rule

```yara
rule ThreatHunting_Academic_Domain_Impersonation
{
    meta:
        description = "Detects phishing templates or malicious scripts attempting to spoof UK academic institutions"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI Analysis Threat Baselines"

    strings:
        $domain_rothamsted = "rothamsted.ac.uk" ascii wide nocase
        $domain_ceug = "ceug.ac.uk" ascii wide nocase
        $domain_broomsbarn = "broomsbarn.ac.uk" ascii wide nocase

        $phish_keyword_1 = "login" ascii wide nocase
        $phish_keyword_2 = "password" ascii wide nocase
        $phish_keyword_3 = "webmail" ascii wide nocase
        $phish_keyword_4 = "cpanel" ascii wide nocase

    condition:
        any of ($domain*) and 2 of ($phish_keyword*)
}
```

### Network Indicators & Infrastructure Summary

#### Malicious Blocklist Candidates
* **Domains / IPs**: *None.* (0 malicious indicators discovered in the provided telemetry).

#### Validated Infrastructure & Monitoring Allowlist Candidates
The following legitimate infrastructure components were observed and should be maintained on monitoring/allowlist baselines:

* **Primary Domains**:
  * [broomsbarn.ac.uk](https://www.virustotal.com/gui/domain/broomsbarn.ac.uk)
  * [ceug.ac.uk](https://www.virustotal.com/gui/domain/ceug.ac.uk)
  * [rothamsted.ac.uk](https://www.virustotal.com/gui/domain/rothamsted.ac.uk)

* **Legitimate Infrastructure IP Addresses**:
  * [149.155.16.30](https://www.virustotal.com/gui/ip-address/149.155.16.30)
  * [185.151.30.154](https://www.virustotal.com/gui/ip-address/185.151.30.154)
  * [185.151.28.154](https://www.virustotal.com/gui/ip-address/185.151.28.154)
  * [149.155.12.90](https://www.virustotal.com/gui/ip-address/149.155.12.90)
  * [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228)
  * [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2)
  * [149.155.12.80](https://www.virustotal.com/gui/ip-address/149.155.12.80)

---

## IV. Key Threats Identified

Threat categorization by severity level across all evaluated targets:

### Critical Severity Threats
* **Count**: 0
* **Analysis**: No critical severity threat vectors, active C2 channels, ransomware, or exploits were identified.

### High Severity Threats
* **Count**: 0
* **Analysis**: No high-risk executable malware files, backdoor scripts, or web shells were detected.

### Medium Severity Threats
* **Count**: 0
* **Analysis**: No suspicious droppers, unauthorized proxies, or questionable dynamic DNS services were found.

### Low Severity / Informational Exposure
* **Count**: External surface exposure on legitimate subdomains.
* **Analysis**: Publicly exposed administrative and infrastructure endpoints (e.g., [whm.ceug.ac.uk](https://www.virustotal.com/gui/domain/whm.ceug.ac.uk), [bastion.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/bastion.rothamsted.ac.uk), [test.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/test.rothamsted.ac.uk)) represent potential targets for reconnaissance or brute-force attempts.

---

## V. Undetected/Benign Observations

Detailed breakdown of all benign, undetected objects analyzed in this evaluation dataset:

### 1. Target Domain: [broomsbarn.ac.uk](https://www.virustotal.com/gui/domain/broomsbarn.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED) | Severity: NONE
* **Infrastructure Details**:
  * Shared research institute entity historically hosting agricultural science data.
  * **Associated Contacted URL**: [http://broomsbarn.ac.uk/](https://www.virustotal.com/gui/url/6756257350e2750e7fea85d14fbc9160a6ac29acf3082862508b308d82041ba6) (0/71 malicious engine verdict).
  * **Historical Resolution**: Resolved to IP [149.155.16.30](https://www.virustotal.com/gui/ip-address/149.155.16.30) (recorded on 2019-09-01).

### 2. Target Domain: [ceug.ac.uk](https://www.virustotal.com/gui/domain/ceug.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED) | Severity: NONE
* **Infrastructure Details**:
  * Domain for the Controlled Environment Users Group.
  * **IP Resolutions**: Resolves to [185.151.30.154](https://www.virustotal.com/gui/ip-address/185.151.30.154) (2020-01-27) and [185.151.28.154](https://www.virustotal.com/gui/ip-address/185.151.28.154) (2019-11-27).
  * **Enumerated Subdomains**:
    * Mail Services: [m.ceug.ac.uk](https://www.virustotal.com/gui/domain/m.ceug.ac.uk), [spam.ceug.ac.uk](https://www.virustotal.com/gui/domain/spam.ceug.ac.uk), [mailrelay.ceug.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.ceug.ac.uk), [mails.ceug.ac.uk](https://www.virustotal.com/gui/domain/mails.ceug.ac.uk), [hermes.ceug.ac.uk](https://www.virustotal.com/gui/domain/hermes.ceug.ac.uk), [smtp01.ceug.ac.uk](https://www.virustotal.com/gui/domain/smtp01.ceug.ac.uk).
    * Administrative Panels: [root.ceug.ac.uk](https://www.virustotal.com/gui/domain/root.ceug.ac.uk), [whm.ceug.ac.uk](https://www.virustotal.com/gui/domain/whm.ceug.ac.uk).
    * Web Services: [www.ceug.ac.uk](https://www.virustotal.com/gui/domain/www.ceug.ac.uk), [www1.ceug.ac.uk](https://www.virustotal.com/gui/domain/www1.ceug.ac.uk).

### 3. Target Domain: [rothamsted.ac.uk](https://www.virustotal.com/gui/domain/rothamsted.ac.uk)
* **Verdict**: 0/91 Security Vendors Flagged (UNDETECTED) | Severity: NONE
* **Infrastructure Details**:
  * Primary domain for Rothamsted Research, an agricultural research institute in the UK.
  * **Associated Contacted URLs** (All flagged 0/91 to 0/98 malicious):
    * [https://rothamsted.ac.uk/](https://www.virustotal.com/gui/url/ce24605ff12e9ca4ed7242be77270daca646aec659e35793b0e24ec04d1a2c6a)
    * [http://www.era.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/9b6646d06578f36cb64fff42878293dc2066ddf2c7b22477d880d7c595a2a861)
    * [http://era.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/59917ff438645333bad3e266179871155896677dfb4bcf30b283430c6fad6c2c)
    * [http://rothamsted.ac.uk/](https://www.virustotal.com/gui/url/8244bea8963b115b1845a6dcfc92cbf4f4be69b729f94a108a3006761f235a08)
    * [http://repository.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/2ecc7fc65470085b1b00620f294c787ba8fa15925242bdfe12c2bbaa50d65f96)
    * [https://www.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/69ee7c6b7458490e4227b00db774085763b51f56fa82e657d81bfabf4e17bc7a)
    * [https://www.era.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/054b9e1309a9555c3af018160463f3b464d57596dea10ccdd5e100c01ac205bd)
    * [https://repository.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/cc91e0aeea3d5b72c041c4958230bedfec25cb581a8efa20a640481a9fe20815)
    * [http://rothamsted.ac.uk/insect-survey](https://www.virustotal.com/gui/url/16d1b46fad0dd7cb21eadae8c086ff37d6daaa77b5cbba496397f9c283ff94e4)
    * [https://nwfp.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/6587c5bebe318c67263c42341a4b30cac95dec5bd99f059c9260de216330febe)
    * [https://hipsnp.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/a96c174c803099f16a70343d5d540b6986f54bd5382a2afc0b4cfdd48435a305)
    * [http://mailto:marc.redmile-gordon@rothamsted.ac.uk/](https://www.virustotal.com/gui/url/78f75f8170f5025808f60ad6e056b5084f00e4a8e1a3fc313f85d6bf2bb96eeb)
  * **Historical IP Resolutions**:
    * [149.155.12.90](https://www.virustotal.com/gui/ip-address/149.155.12.90) *(2023-11-13)*
    * [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) *(2019-12-10)*
    * [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(2018-12-22)*
    * [149.155.12.80](https://www.virustotal.com/gui/ip-address/149.155.12.80) *(2015-08-14)*
    * [149.155.16.30](https://www.virustotal.com/gui/ip-address/149.155.16.30) *(2014-11-16)*
  * **Enumerated Subdomains**:
    * Support & Management: [itsupport.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/itsupport.rothamsted.ac.uk), [bastion.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/bastion.rothamsted.ac.uk), [maintenance.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/maintenance.rothamsted.ac.uk), [test.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/test.rothamsted.ac.uk).
    * Internal Networks: [intra.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/intra.rothamsted.ac.uk), [intranet.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/intranet.rothamsted.ac.uk).
    * Data Analytics & Application Repositories: [apprepo.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/apprepo.rothamsted.ac.uk), [hipsnp.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/hipsnp.rothamsted.ac.uk), [shiny.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/shiny.rothamsted.ac.uk), [nw-farmplatform.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/nw-farmplatform.rothamsted.ac.uk), [data.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/data.rothamsted.ac.uk), [odkforms.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/odkforms.rothamsted.ac.uk).
    * Web APIs: [api-aphid-bulletin.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/api-aphid-bulletin.rothamsted.ac.uk), [api-nwfp.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/api-nwfp.rothamsted.ac.uk), [api-lte.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/api-lte.rothamsted.ac.uk).

---

## Target (DOMAIN): [broomsbarn.ac.uk](https://www.virustotal.com/gui/domain/broomsbarn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://broomsbarn.ac.uk/](https://www.virustotal.com/gui/url/6756257350e2750e7fea85d14fbc9160a6ac29acf3082862508b308d82041ba6) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [149.155.16.30](https://www.virustotal.com/gui/ip-address/149.155.16.30) *(Date: 2019-09-01)*
---
## Target (DOMAIN): [ceug.ac.uk](https://www.virustotal.com/gui/domain/ceug.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.151.30.154](https://www.virustotal.com/gui/ip-address/185.151.30.154) *(Date: 2020-01-27)*
  - [185.151.28.154](https://www.virustotal.com/gui/ip-address/185.151.28.154) *(Date: 2019-11-27)*
- **Subdomains**:
  - [m.ceug.ac.uk](https://www.virustotal.com/gui/domain/m.ceug.ac.uk)
  - [spam.ceug.ac.uk](https://www.virustotal.com/gui/domain/spam.ceug.ac.uk)
  - [mailrelay.ceug.ac.uk](https://www.virustotal.com/gui/domain/mailrelay.ceug.ac.uk)
  - [mails.ceug.ac.uk](https://www.virustotal.com/gui/domain/mails.ceug.ac.uk)
  - [hermes.ceug.ac.uk](https://www.virustotal.com/gui/domain/hermes.ceug.ac.uk)
  - [root.ceug.ac.uk](https://www.virustotal.com/gui/domain/root.ceug.ac.uk)
  - [smtp01.ceug.ac.uk](https://www.virustotal.com/gui/domain/smtp01.ceug.ac.uk)
  - [whm.ceug.ac.uk](https://www.virustotal.com/gui/domain/whm.ceug.ac.uk)
  - [www1.ceug.ac.uk](https://www.virustotal.com/gui/domain/www1.ceug.ac.uk)
  - [www.ceug.ac.uk](https://www.virustotal.com/gui/domain/www.ceug.ac.uk)
---
## Target (DOMAIN): [rothamsted.ac.uk](https://www.virustotal.com/gui/domain/rothamsted.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rothamsted.ac.uk/](https://www.virustotal.com/gui/url/ce24605ff12e9ca4ed7242be77270daca646aec659e35793b0e24ec04d1a2c6a) *(Verdict: 0/92 malicious)*
  - [http://www.era.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/9b6646d06578f36cb64fff42878293dc2066ddf2c7b22477d880d7c595a2a861) *(Verdict: 0/92 malicious)*
  - [http://era.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/59917ff438645333bad3e266179871155896677dfb4bcf30b283430c6fad6c2c) *(Verdict: 0/92 malicious)*
  - [http://rothamsted.ac.uk/](https://www.virustotal.com/gui/url/8244bea8963b115b1845a6dcfc92cbf4f4be69b729f94a108a3006761f235a08) *(Verdict: 0/92 malicious)*
  - [http://repository.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/2ecc7fc65470085b1b00620f294c787ba8fa15925242bdfe12c2bbaa50d65f96) *(Verdict: 0/92 malicious)*
  - [https://www.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/69ee7c6b7458490e4227b00db774085763b51f56fa82e657d81bfabf4e17bc7a) *(Verdict: 0/92 malicious)*
  - [https://www.era.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/054b9e1309a9555c3af018160463f3b464d57596dea10ccdd5e100c01ac205bd) *(Verdict: 0/91 malicious)*
  - [https://repository.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/cc91e0aeea3d5b72c041c4958230bedfec25cb581a8efa20a640481a9fe20815) *(Verdict: 0/92 malicious)*
  - [http://rothamsted.ac.uk/insect-survey](https://www.virustotal.com/gui/url/16d1b46fad0dd7cb21eadae8c086ff37d6daaa77b5cbba496397f9c283ff94e4) *(Verdict: 0/97 malicious)*
  - [https://nwfp.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/6587c5bebe318c67263c42341a4b30cac95dec5bd99f059c9260de216330febe) *(Verdict: 0/98 malicious)*
  - [https://hipsnp.rothamsted.ac.uk/](https://www.virustotal.com/gui/url/a96c174c803099f16a70343d5d540b6986f54bd5382a2afc0b4cfdd48435a305) *(Verdict: 0/97 malicious)*
  - [http://mailto:marc.redmile-gordon@rothamsted.ac.uk/](https://www.virustotal.com/gui/url/78f75f8170f5025808f60ad6e056b5084f00e4a8e1a3fc313f85d6bf2bb96eeb) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [149.155.12.90](https://www.virustotal.com/gui/ip-address/149.155.12.90) *(Date: 2023-11-13)*
  - [52.212.115.228](https://www.virustotal.com/gui/ip-address/52.212.115.228) *(Date: 2019-12-10)*
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2018-12-22)*
  - [149.155.12.80](https://www.virustotal.com/gui/ip-address/149.155.12.80) *(Date: 2015-08-14)*
  - [149.155.16.30](https://www.virustotal.com/gui/ip-address/149.155.16.30) *(Date: 2014-11-16)*
- **Subdomains**:
  - [itsupport.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/itsupport.rothamsted.ac.uk)
  - [apprepo.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/apprepo.rothamsted.ac.uk)
  - [hipsnp.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/hipsnp.rothamsted.ac.uk)
  - [api-aphid-bulletin.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/api-aphid-bulletin.rothamsted.ac.uk)
  - [api-nwfp.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/api-nwfp.rothamsted.ac.uk)
  - [bastion.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/bastion.rothamsted.ac.uk)
  - [api-lte.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/api-lte.rothamsted.ac.uk)
  - [shiny.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/shiny.rothamsted.ac.uk)
  - [nw-farmplatform.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/nw-farmplatform.rothamsted.ac.uk)
  - [data.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/data.rothamsted.ac.uk)
  - [odkforms.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/odkforms.rothamsted.ac.uk)
  - [maintenance.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/maintenance.rothamsted.ac.uk)
  - [intra.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/intra.rothamsted.ac.uk)
  - [intranet.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/intranet.rothamsted.ac.uk)
  - [test.rothamsted.ac.uk](https://www.virustotal.com/gui/domain/test.rothamsted.ac.uk)
---