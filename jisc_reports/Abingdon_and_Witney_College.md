# GTI Analysis Report
Generated on: 2026-07-31 12:06:07


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `abingdon-witney.ac.uk`

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence (CTI) Analyst  
**Target Domain**: [abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk)  

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the target domain **[abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk)** (Abingdon and Witney College, a UK further education establishment). Aggregated security vendor telemetry indicates a **clean security posture** with an overall detection verdict of **0/91 (UNDETECTED)** and an overall threat severity rating of **NONE**.

Key findings from the structural and historical infrastructure analysis include:
1. **Zero Active Malicious Indicators**: None of the associated URLs, IP resolutions, or subdomains present active malicious indicators or positive security engine detections.
2. **Infrastructure Evolution**: Historical IP resolution records indicate a migration path from traditional academic network hosting—such as UK academic network provider JANET via [212.219.11.204](https://www.virustotal.com/gui/ip-address/212.219.11.204)—to commercial and public cloud hosting providers, including Google Cloud Platform ([35.214.18.226](https://www.virustotal.com/gui/ip-address/35.214.18.226)), Vultr ([45.77.58.223](https://www.virustotal.com/gui/ip-address/45.77.58.223)), and DigitalOcean ([104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129) and [142.93.36.44](https://www.virustotal.com/gui/ip-address/142.93.36.44)).
3. **Exposed Administrative and Internal Portals**: While no malicious activity was observed, external reconnaissance identified multiple publicly resolvable subdomains pointing to internal student management engines ([proportal.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/proportal.abingdon-witney.ac.uk), [promonitor.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/promonitor.abingdon-witney.ac.uk)), enterprise web services ([ebsonewebservices.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices.abingdon-witney.ac.uk)), and VoIP/SIP gateways ([ab-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ab-voip.abingdon-witney.ac.uk), [sip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/sip.abingdon-witney.ac.uk)). These represent routine attack surface expansion vectors requiring security monitoring.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific **Threat Actors** were correlated with or identified within the telemetry dataset associated with [abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk). 

### Campaign Analysis
There are no active or historical malicious **Campaigns** attributed to this infrastructure based on available threat intelligence feeds.

### Threat Modeling Context (Higher Education Sector)
Although no direct threat actor engagement is present in the data, educational institutions like Abingdon and Witney College are frequently targeted by opportunistic threat actors (e.g., initial access brokers, ransomware affiliates, and credential harvesters). Attack vectors typically target exposed services like Microsoft service discovery ([lyncdiscover.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.abingdon-witney.ac.uk)), enrollment interfaces ([enterpriseenrollment.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.abingdon-witney.ac.uk)), and legacy file endpoints ([ftp.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ftp.abingdon-witney.ac.uk)). Ongoing vigilance is recommended despite the current clean baseline.

---

## III. Actionable Summary

### Prioritized Remediation & Hardening Steps
1. **Attack Surface Management (ASM)**: Restrict access to internal-facing administrative applications such as [proportal.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/proportal.abingdon-witney.ac.uk), [promonitor.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/promonitor.abingdon-witney.ac.uk), and [ebsontrackplus-live.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackplus-live.abingdon-witney.ac.uk) via IP allowlisting or mandatory Web Application Firewall (WAF) integration with Multi-Factor Authentication (MFA).
2. **Unified Threat Management (UTM) Securing**: Audit access to administrative interfaces listening on non-standard ports, specifically [https://utm.abingdon-witney.ac.uk:1443/](https://www.virustotal.com/gui/url/30818306d991d261c1219a2269bb46d278144016ce330903b06f833655c64de7), ensuring management ports are not exposed directly to the public internet.
3. **Legacy Protocol Decommissioning**: Audit and evaluate the necessity of legacy services such as [ftp.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ftp.abingdon-witney.ac.uk) and Skype for Business / Lync autodiscovery ([lyncdiscover.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.abingdon-witney.ac.uk)) to minimize unencrypted or obsolete entry points.

### YARA Rule Syntax
Because no malicious binaries were present in the target telemetry, the following detection rule is provided as a proactive hunting rule designed to detect webshell deployment or unauthorized script execution within web service endpoints commonly targeted in academic web environments:

```yara
rule Proactive_Academic_WebShell_Detection {
    meta:
        author = "Senior Cyber Threat Intelligence Analyst"
        description = "Detects generic PHP/ASP webshell constructs targeting publicly accessible educational web portals."
        date = "2026-07-31"
        severity = "High"
    strings:
        $s1 = "eval(base64_decode(" ascii wide
        $s2 = "system($_POST[" ascii wide
        $s3 = "passthru($_GET[" ascii wide
        $s4 = "shell_exec($_REQUEST" ascii wide
        $s5 = "cmd.exe /c" ascii wide nocase
    condition:
        2 of ($s*)
}
```

### Network Monitoring Telemetry (Infrastructure Observables)
The following infrastructure items show zero security vendor detections (0/91+). They are categorized here as baseline monitoring candidates rather than hard blocklist items, to establish continuous monitoring for telemetry drift:

* **Target Domain**:
  * [abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk)
* **Historical IP Resolutions**:
  * [142.93.36.44](https://www.virustotal.com/gui/ip-address/142.93.36.44) (DigitalOcean - 2025-05-08)
  * [45.77.58.223](https://www.virustotal.com/gui/ip-address/45.77.58.223) (Vultr - 2023-12-15)
  * [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129) (DigitalOcean - 2023-07-22)
  * [35.214.18.226](https://www.virustotal.com/gui/ip-address/35.214.18.226) (Google Cloud - 2020-06-26)
  * [185.123.98.202](https://www.virustotal.com/gui/ip-address/185.123.98.202) (2019-12-08)
  * [212.219.11.204](https://www.virustotal.com/gui/ip-address/212.219.11.204) (JANET Academic Network - 2019-10-23)

---

## IV. Key Threats Identified

### Critical Severity Threats
* **None Identified**: No malicious payloads, ransomware samples, or high-risk software binaries were linked to the analyzed domain data.

### High Severity Threats
* **None Identified**: Vendor telemetry returned 0 malicious detections across all checked files and endpoints.

### Medium / Low Severity Vulnerability Risks (Exposure Assessment)
While no active malicious code was observed, structural analysis highlights operational risks associated with exposed web applications:
* **Exposed Management Consoles**: The existence of [https://utm.abingdon-witney.ac.uk:1443/](https://www.virustotal.com/gui/url/30818306d991d261c1219a2269bb46d278144016ce330903b06f833655c64de7) indicates an administrative Unified Threat Management device accessible over port 1443. Exposed perimeter management interfaces increase brute-force and zero-day exploit exposure.
* **VoIP/SIP Infrastructure Availability**: Subdomains [ab-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ab-voip.abingdon-witney.ac.uk), [wt-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/wt-voip.abingdon-witney.ac.uk), and [sip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/sip.abingdon-witney.ac.uk) host telephony services. Telephony systems are common targets for telephony denial-of-service (TDoS) and SIP trunk fraud.

---

## V. Undetected/Benign Observations

All endpoints, subdomains, and historical IPs present within the GTI dataset were verified as **benign/undetected** by security vendors. Below is the detailed inventory of these assets:

### 1. Main Website & Academic URLs (All 0/90+ Malicious Engine Detections)
* **Root Web Pages**:
  * [https://abingdon-witney.ac.uk/](https://www.virustotal.com/gui/url/61e14539f4291ac7fde092b21da8053dce0a361a4c05551c3265ec936a770441) (0/93)
  * [http://abingdon-witney.ac.uk/](https://www.virustotal.com/gui/url/fa8a2bad8010df3b626dbce52c61eb786afdd75b52af3b61522bac97eaf55c90) (0/93)
  * [http://www.abingdon-witney.ac.uk/](https://www.virustotal.com/gui/url/3be14294dd2a91f3e9bb3915e0fd3cade822c443d7e3eef8d8927305206519c1) (0/93)
* **Course and Administrative Portals**:
  * [https://abingdon-witney.ac.uk/part-time-evening](https://www.virustotal.com/gui/url/0204b1855623e868d3010019978c341de725b0260e7b69ac0f19a4f6ea51b209) (0/92)
  * [https://abingdon-witney.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/b68a7c10d28a916892f8d3f57768163ef3bca2d60c2e6969e1e9634c032744a9) (0/92)
  * [https://abingdon-witney.ac.uk/undergraduate-professional](https://www.virustotal.com/gui/url/85b973367a45e7b08fae03288d923b8397adb4f49095dc776facca770cce78ba) (0/97)
  * [https://abingdon-witney.ac.uk/courses/t-level-computing-software-development-1987153](https://www.virustotal.com/gui/url/1a041c6f3b11d6d2106bd280abe1498f5d76e90b55825ed93f1bdaf53a38b15c) (0/97)
  * [https://abingdon-witney.ac.uk/about-us/work-for-us/](https://www.virustotal.com/gui/url/1d78e0b3510f448a9371bc63d6662f9be72042133a002a9bed2db4c2311cc6b0) (0/97)
  * [https://abingdon-witney.ac.uk/courses/t-level-computing-software-development-1987215](https://www.virustotal.com/gui/url/9bfdfdbeee06f9e861e7b1804f3840a18171d48b361e32f476fd93b246696eb6) (0/96)
  * [https://abingdon-witney.ac.uk/courses/areas/equine-studies](https://www.virustotal.com/gui/url/8b418c2ab70df016026d34803760809aab95480b94412a93f86852bab360460f) (0/96)
  * [https://abingdon-witney.ac.uk/about-us/management-team/jenny-craig](https://www.virustotal.com/gui/url/dc3262e4127dd3abf279e1824c25f340db56fc84ab390d8f637e7df1d471dcc4) (0/92)
  * [https://abingdon-witney.ac.uk/whats-new](https://www.virustotal.com/gui/url/4956bb04129cbdb15c264262b1d3bcf7e196350fae7c35adcfb7afdca8be54b7) (0/90)
  * [https://abingdon-witney.ac.uk/courses/hr-support-level-3-apprenticeship-1507660](https://www.virustotal.com/gui/url/f31db32e0e221aec3a0ee13fd0a14f075c844a5a08f2f1c87171d3cbbaca030e) (0/90)
  * [https://abingdon-witney.ac.uk/courses/areas/association-of-accounting-technicians-aat](https://www.virustotal.com/gui/url/8accc27e7d4150de5f16c4c335f4a962efc603c57d381583aec767a4170ea4d1) (0/90)

### 2. Discovered Subdomain Infrastructure
Enumeration reveals standard organizational operational divisions:
* **Educational & Student Portals**: [proportal.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/proportal.abingdon-witney.ac.uk), [promonitor.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/promonitor.abingdon-witney.ac.uk), [ebsonewebservices.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices.abingdon-witney.ac.uk), [ebsontrackplus-live.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackplus-live.abingdon-witney.ac.uk), [jss.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/jss.abingdon-witney.ac.uk).
* **Enterprise Identity & Voice Infrastructure**: [msoid.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/msoid.abingdon-witney.ac.uk), [enterpriseenrollment.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.abingdon-witney.ac.uk), [lyncdiscover.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.abingdon-witney.ac.uk), [ab-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ab-voip.abingdon-witney.ac.uk), [wt-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/wt-voip.abingdon-witney.ac.uk), [sip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/sip.abingdon-witney.ac.uk).
* **Servers & Internal Naming**: [ftp.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ftp.abingdon-witney.ac.uk), [moonstar.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/moonstar.abingdon-witney.ac.uk), [polaris.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/polaris.abingdon-witney.ac.uk).

**Conclusion**: The domain [abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk) shows no active threat activity. Security teams should focus on routine attack surface management and ensuring administrative interfaces remain appropriately shielded.

---

## Target (DOMAIN): [abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://abingdon-witney.ac.uk/part-time-evening](https://www.virustotal.com/gui/url/0204b1855623e868d3010019978c341de725b0260e7b69ac0f19a4f6ea51b209) *(Verdict: 0/92 malicious)*
  - [https://abingdon-witney.ac.uk/apprenticeships](https://www.virustotal.com/gui/url/b68a7c10d28a916892f8d3f57768163ef3bca2d60c2e6969e1e9634c032744a9) *(Verdict: 0/92 malicious)*
  - [http://abingdon-witney.ac.uk/](https://www.virustotal.com/gui/url/fa8a2bad8010df3b626dbce52c61eb786afdd75b52af3b61522bac97eaf55c90) *(Verdict: 0/93 malicious)*
  - [https://abingdon-witney.ac.uk/](https://www.virustotal.com/gui/url/61e14539f4291ac7fde092b21da8053dce0a361a4c05551c3265ec936a770441) *(Verdict: 0/93 malicious)*
  - [http://www.abingdon-witney.ac.uk/](https://www.virustotal.com/gui/url/3be14294dd2a91f3e9bb3915e0fd3cade822c443d7e3eef8d8927305206519c1) *(Verdict: 0/93 malicious)*
  - [https://abingdon-witney.ac.uk/undergraduate-professional](https://www.virustotal.com/gui/url/85b973367a45e7b08fae03288d923b8397adb4f49095dc776facca770cce78ba) *(Verdict: 0/97 malicious)*
  - [https://abingdon-witney.ac.uk/courses/t-level-computing-software-development-1987153](https://www.virustotal.com/gui/url/1a041c6f3b11d6d2106bd280abe1498f5d76e90b55825ed93f1bdaf53a38b15c) *(Verdict: 0/97 malicious)*
  - [https://abingdon-witney.ac.uk/about-us/work-for-us/](https://www.virustotal.com/gui/url/1d78e0b3510f448a9371bc63d6662f9be72042133a002a9bed2db4c2311cc6b0) *(Verdict: 0/97 malicious)*
  - [https://utm.abingdon-witney.ac.uk:1443/](https://www.virustotal.com/gui/url/30818306d991d261c1219a2269bb46d278144016ce330903b06f833655c64de7) *(Verdict: 0/96 malicious)*
  - [https://abingdon-witney.ac.uk/courses/t-level-computing-software-development-1987215](https://www.virustotal.com/gui/url/9bfdfdbeee06f9e861e7b1804f3840a18171d48b361e32f476fd93b246696eb6) *(Verdict: 0/96 malicious)*
  - [https://abingdon-witney.ac.uk/courses/areas/equine-studies](https://www.virustotal.com/gui/url/8b418c2ab70df016026d34803760809aab95480b94412a93f86852bab360460f) *(Verdict: 0/96 malicious)*
  - [https://abingdon-witney.ac.uk/about-us/management-team/jenny-craig](https://www.virustotal.com/gui/url/dc3262e4127dd3abf279e1824c25f340db56fc84ab390d8f637e7df1d471dcc4) *(Verdict: 0/92 malicious)*
  - [https://abingdon-witney.ac.uk/whats-new](https://www.virustotal.com/gui/url/4956bb04129cbdb15c264262b1d3bcf7e196350fae7c35adcfb7afdca8be54b7) *(Verdict: 0/90 malicious)*
  - [https://abingdon-witney.ac.uk/courses/hr-support-level-3-apprenticeship-1507660](https://www.virustotal.com/gui/url/f31db32e0e221aec3a0ee13fd0a14f075c844a5a08f2f1c87171d3cbbaca030e) *(Verdict: 0/90 malicious)*
  - [https://abingdon-witney.ac.uk/courses/areas/association-of-accounting-technicians-aat](https://www.virustotal.com/gui/url/8accc27e7d4150de5f16c4c335f4a962efc603c57d381583aec767a4170ea4d1) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [142.93.36.44](https://www.virustotal.com/gui/ip-address/142.93.36.44) *(Date: 2025-05-08)*
  - [45.77.58.223](https://www.virustotal.com/gui/ip-address/45.77.58.223) *(Date: 2023-12-15)*
  - [104.248.165.129](https://www.virustotal.com/gui/ip-address/104.248.165.129) *(Date: 2023-07-22)*
  - [35.214.18.226](https://www.virustotal.com/gui/ip-address/35.214.18.226) *(Date: 2020-06-26)*
  - [185.123.98.202](https://www.virustotal.com/gui/ip-address/185.123.98.202) *(Date: 2019-12-08)*
  - [212.219.11.204](https://www.virustotal.com/gui/ip-address/212.219.11.204) *(Date: 2019-10-23)*
- **Subdomains**:
  - [abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/abingdon-witney.ac.uk)
  - [jss.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/jss.abingdon-witney.ac.uk)
  - [ab-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ab-voip.abingdon-witney.ac.uk)
  - [wt-voip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/wt-voip.abingdon-witney.ac.uk)
  - [proportal.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/proportal.abingdon-witney.ac.uk)
  - [promonitor.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/promonitor.abingdon-witney.ac.uk)
  - [sip.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/sip.abingdon-witney.ac.uk)
  - [msoid.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/msoid.abingdon-witney.ac.uk)
  - [enterpriseenrollment.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.abingdon-witney.ac.uk)
  - [lyncdiscover.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/lyncdiscover.abingdon-witney.ac.uk)
  - [ftp.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ftp.abingdon-witney.ac.uk)
  - [ebsonewebservices.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ebsonewebservices.abingdon-witney.ac.uk)
  - [moonstar.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/moonstar.abingdon-witney.ac.uk)
  - [polaris.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/polaris.abingdon-witney.ac.uk)
  - [ebsontrackplus-live.abingdon-witney.ac.uk](https://www.virustotal.com/gui/domain/ebsontrackplus-live.abingdon-witney.ac.uk)
---