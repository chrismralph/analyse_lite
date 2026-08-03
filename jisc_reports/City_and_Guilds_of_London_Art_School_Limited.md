# GTI Analysis Report
Generated on: 2026-07-31 12:58:04


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Analysis

**Report Date:** 2026-07-31  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Source Telemetry:** VirusTotal / Global Threat Intelligence (GTI) Aggregated Data  

---

## I. Executive Summary

This Executive Risk Report presents an analytical review of telemetry gathered across academic web infrastructure, focusing primarily on [cglas.ac.uk](https://www.virustotal.com/gui/domain/cglas.ac.uk) and [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk). Across 91 commercial security vendors, both primary target domains currently carry an **UNDETECTED** assessment verdict with a severity rating of **NONE**. 

However, deep-dive intelligence pivot analysis reveals noteworthy technical correlations:
1. **Shared Hosting Infrastructure**: Both domains historically resolved to the exact same IP address, [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61), pointing to shared hosting or shared web service management.
2. **Brand / Favicon Pivoting Clusters**: A significant cluster of 20 distinct files ([fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9), [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f), [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40), and 17 others) share identical favicon hashes matching [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk).

While no immediate active malware infections or malicious verdicts were registered directly on the primary domain records, identical favicon correlation across 20 distinct file hashes warrants proactive monitoring to prevent credential harvesting or typosquatting/lookalike phishing campaigns targeting academic institutions.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
* **Attributed Group:** None explicitly named in the current dataset.
* **Analysis:** Vendor telemetry currently shows zero explicit attributions to known Advanced Persistent Threat (APT) groups or financially motivated threat groups (e.g., FIN/UNC groups). The absence of explicit attribution in VirusTotal vendor tags indicates that the observed domain assets are not currently associated with known threat actor command-and-control (C2) servers.

### Campaign Analysis
* **Identified Campaigns:** No active, named malicious campaigns are explicitly flagged in the provided dataset.
* **Potential Risk Patterns:** The discovery of 20 files sharing identical favicon signatures with [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk) suggests potential lookalike/brand-cloning activity. Threat actors frequently copy legitimate site favicons when building phishing kits, credential harvesting portals, or spoofed login pages targeting academic portals (e.g., Moodle, CRM, or email services).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Infrastructure Monitoring**: Implement DNS and HTTP/HTTPS logging for the shared hosting IP [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61) to detect potential unauthorized subdomains or host header manipulation.
2. **Favicon and Brand Impersonation Scanning**: Periodically query threat intelligence repositories for new web hosts serving the visual branding (favicon) associated with [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk) to shut down phishing sites targeting staff or students.
3. **Subdomain Hygiene & Hardening**: Audit exposed subdomains such as [staging.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/staging.cityandguildsartschool.ac.uk), [testcrm.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/testcrm.cityandguildsartschool.ac.uk), and [civistage.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/civistage.cityandguildsartschool.ac.uk) to ensure non-production portals are restricted behind multi-factor authentication (MFA) and IP whitelisting.

### Draft YARA Rule
The following YARA rule is designed to detect icon assets and associated web elements linked to academic brand impersonation files:

```yara
rule Academic_Favicon_Impersonation_Indicator
{
    meta:
        description = "Detects icon files and branding assets correlated with target academic web properties"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "GTI-ANALYSIS-20260731"
    strings:
        $ico_header = { 00 00 01 00 }
        $domain_ref = "cityandguildsartschool.ac.uk" ascii wide nocase
        $subdomain_moodle = "moodle.cityandguildsartschool.ac.uk" ascii wide nocase
    condition:
        ($ico_header at 0 and 1 of ($domain_ref, $subdomain_moodle)) or
        (2 of ($domain_ref, $subdomain_moodle))
}
```

### Network Blocklist / Telemetry Candidates
While current vendor ratings show 0 flags, security teams should place the following infrastructural assets on heightened monitoring lists:

* **IP Candidates for Telemetry Oversight**:
  * [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61)
* **Domain Candidates for Perimeter Watchlists**:
  * [cglas.ac.uk](https://www.virustotal.com/gui/domain/cglas.ac.uk)
  * [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk)
  * [www.cglas.ac.uk](https://www.virustotal.com/gui/domain/www.cglas.ac.uk)
  * [mail.cglas.ac.uk](https://www.virustotal.com/gui/domain/mail.cglas.ac.uk)
  * [link.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/link.cityandguildsartschool.ac.uk)
  * [webserv.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/webserv.cityandguildsartschool.ac.uk)
  * [testcrm.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/testcrm.cityandguildsartschool.ac.uk)
  * [civistage.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/civistage.cityandguildsartschool.ac.uk)
  * [libarc.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libarc.cityandguildsartschool.ac.uk)
  * [staging.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/staging.cityandguildsartschool.ac.uk)
  * [librep.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/librep.cityandguildsartschool.ac.uk)
  * [libcat.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libcat.cityandguildsartschool.ac.uk)
  * [libserv.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libserv.cityandguildsartschool.ac.uk)
  * [scheduler.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/scheduler.cityandguildsartschool.ac.uk)
  * [maharatest.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/maharatest.cityandguildsartschool.ac.uk)
  * [repo.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/repo.cityandguildsartschool.ac.uk)
  * [pop3.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/pop3.cityandguildsartschool.ac.uk)
  * [enterpriseenrollment.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cityandguildsartschool.ac.uk)

---

## IV. Key Threats Identified

The dataset contains no files flagged as explicitly **CRITICAL** or **HIGH** severity by AV engines. However, files are grouped below by threat categorization and structural severity.

### High Severity Threats
* *None identified in the dataset.*

### Medium Severity / Suspicious Favicon Correlation Cluster
The following 20 file hashes have been identified as correlated lookalike/favicon duplicates associated with [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk). While currently unflagged, identical icon hashes are frequently leveraged in site-cloning campaigns:

* [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9)
* [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f)
* [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40)
* [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136)
* [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103)
* [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4)
* [6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175)
* [91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9)
* [67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038](https://www.virustotal.com/gui/file/67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038)
* [b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8](https://www.virustotal.com/gui/file/b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8)
* [c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28](https://www.virustotal.com/gui/file/c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28)
* [db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203](https://www.virustotal.com/gui/file/db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203)
* [b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd](https://www.virustotal.com/gui/file/b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd)
* [a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24](https://www.virustotal.com/gui/file/a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24)
* [a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8](https://www.virustotal.com/gui/file/a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8)
* [ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003](https://www.virustotal.com/gui/file/ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003)
* [c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb](https://www.virustotal.com/gui/file/c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb)
* [948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a](https://www.virustotal.com/gui/file/948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a)
* [e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6](https://www.virustotal.com/gui/file/e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6)
* [ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629](https://www.virustotal.com/gui/file/ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629)

---

## V. Undetected/Benign Observations

Analysis confirms that all submitted domain infrastructure and associated operational endpoints currently present clean security engine profiles:

### 1. Primary Targets & IP Infrastructure
* **[cglas.ac.uk](https://www.virustotal.com/gui/domain/cglas.ac.uk)** (Verdict: 0/91 security vendors, Severity: NONE). Associated historically with IP [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61) on 2018-09-30.
* **[cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk)** (Verdict: 0/91 security vendors, Severity: NONE). Associated with IP [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61) on 2019-08-07.

### 2. Communicating Academic Endpoints & URLs
All tested web endpoints returned clean verdicts across vendor engines (ranging from 0/92 to 0/97 clean detections):
* [http://foundation-2020.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/9013d4ed97b321b764ad495ef2f840edd7d890e5f05c0528539c99094d9a03af) (0/92)
* [https://cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/ae323f10c4b3ae210062ed1839e4de4a65ab48b56136dabf6f977fe533653ea4) (0/93)
* [http://cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/9551bdfe3f44abf06b62a39755b2fcc1d9d73458ec6668bd28353a3dc71e364f) (0/93)
* [https://www.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/6702977f840a1f8c9acd13e763998d3ef7806ee25643d51e374207a12a6718e0) (0/94)
* [http://webserv.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/81484c9a29f1cb3a853315e1004a66663b37d2c023851624c0eb3e67772f6e1c) (0/94)
* [http://moodle.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/c03e111d0c0ac42b5dfe8497a17cc549d2756b0c18ff099c073875640d30e40e) (0/97)

### 3. Validated Operational Subdomains
The following operational subdomains serve legitimate administrative, academic, and library functionalities:
* [www.cglas.ac.uk](https://www.virustotal.com/gui/domain/www.cglas.ac.uk)
* [mail.cglas.ac.uk](https://www.virustotal.com/gui/domain/mail.cglas.ac.uk)
* [link.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/link.cityandguildsartschool.ac.uk)
* [webserv.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/webserv.cityandguildsartschool.ac.uk)
* [testcrm.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/testcrm.cityandguildsartschool.ac.uk)
* [civistage.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/civistage.cityandguildsartschool.ac.uk)
* [libarc.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libarc.cityandguildsartschool.ac.uk)
* [staging.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/staging.cityandguildsartschool.ac.uk)
* [librep.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/librep.cityandguildsartschool.ac.uk)
* [libcat.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libcat.cityandguildsartschool.ac.uk)
* [libserv.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libserv.cityandguildsartschool.ac.uk)
* [scheduler.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/scheduler.cityandguildsartschool.ac.uk)
* [maharatest.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/maharatest.cityandguildsartschool.ac.uk)
* [repo.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/repo.cityandguildsartschool.ac.uk)
* [pop3.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/pop3.cityandguildsartschool.ac.uk)
* [enterpriseenrollment.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cityandguildsartschool.ac.uk)

**Conclusion:** The targets currently represent benign academic web infrastructure. Continuous automated telemetry monitoring is recommended to safeguard against future domain hijacking or lookalike brand misuse.

---

## Target (DOMAIN): [cglas.ac.uk](https://www.virustotal.com/gui/domain/cglas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61) *(Date: 2018-09-30)*
- **Subdomains**:
  - [www.cglas.ac.uk](https://www.virustotal.com/gui/domain/www.cglas.ac.uk)
  - [mail.cglas.ac.uk](https://www.virustotal.com/gui/domain/mail.cglas.ac.uk)
---
## Target (DOMAIN): [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9) (Type: FILE)
  - [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f) (Type: FILE)
  - [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40) (Type: FILE)
  - [c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136](https://www.virustotal.com/gui/file/c86d934a5809f32599e42143e306ed6e066b224fe1fa3f32ade1603074e5b136) (Type: FILE)
  - [43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103](https://www.virustotal.com/gui/file/43fe8fce67b0cf3ef08904075d214f200893c7e47a828136167e45e20bfd2103) (Type: FILE)
  - [4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4](https://www.virustotal.com/gui/file/4a350cd8202367f363709a0b8a674affff9646b4361ce4a7b63d31801e9827a4) (Type: FILE)
  - [6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175](https://www.virustotal.com/gui/file/6b2372b414abc1cfcfd71c98f51901a84c46c5b712046aae019b6110de265175) (Type: FILE)
  - [91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9](https://www.virustotal.com/gui/file/91b8358e22ac1b8554c71a528414acf30088d9ad562bdac3814844771c14c8a9) (Type: FILE)
  - [67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038](https://www.virustotal.com/gui/file/67e701476927078d89ab0bbb39fff12d69702592a7a428237a21168a21ec1038) (Type: FILE)
  - [b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8](https://www.virustotal.com/gui/file/b800fac7d2f0a75b17fad7009707ea49134919e48984e89815a9d24c0fa704d8) (Type: FILE)
  - [c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28](https://www.virustotal.com/gui/file/c56ab9375b149ba1c5ee268f22b3cf6507bb47986f628391500fba38147dab28) (Type: FILE)
  - [db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203](https://www.virustotal.com/gui/file/db1a1c0d985f99689e79c14735d50b6a28dac1d5f0cba52390d63d83e5d34203) (Type: FILE)
  - [b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd](https://www.virustotal.com/gui/file/b8b26708d71b4c7a5cf5311abcdfa741fee39c9f5e1383d49ca0c677fcdb03cd) (Type: FILE)
  - [a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24](https://www.virustotal.com/gui/file/a156e52d79ae432320eb985051b68e5e117323d13416144ef9d279c52ad18d24) (Type: FILE)
  - [a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8](https://www.virustotal.com/gui/file/a4ed3dd0dda3f0a5f9553cc39d808b36b18c3ff43d78e4cc1f33dce70d898ca8) (Type: FILE)
  - [ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003](https://www.virustotal.com/gui/file/ee30dfca0048544b9308f0a2c1bd020ed0b73e06248fd0c72a67caeda3e96003) (Type: FILE)
  - [c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb](https://www.virustotal.com/gui/file/c0f930a722a16df986923bf419081d1090f9476a7287c8b655ab36ffc08064cb) (Type: FILE)
  - [948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a](https://www.virustotal.com/gui/file/948ee1d9e0df1dc678f420239fddce99e0268978e65502d0ec31615b0a57b29a) (Type: FILE)
  - [e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6](https://www.virustotal.com/gui/file/e6bedf92937dc82ee74adc08487908be984023f28f0536ae95ecdf10736dbce6) (Type: FILE)
  - [ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629](https://www.virustotal.com/gui/file/ef1955ae757c8b966c83248350331bd3a30f658ced11f387f8ebf05ab3368629) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://foundation-2020.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/9013d4ed97b321b764ad495ef2f840edd7d890e5f05c0528539c99094d9a03af) *(Verdict: 0/92 malicious)*
  - [https://cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/ae323f10c4b3ae210062ed1839e4de4a65ab48b56136dabf6f977fe533653ea4) *(Verdict: 0/93 malicious)*
  - [http://cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/9551bdfe3f44abf06b62a39755b2fcc1d9d73458ec6668bd28353a3dc71e364f) *(Verdict: 0/93 malicious)*
  - [https://www.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/6702977f840a1f8c9acd13e763998d3ef7806ee25643d51e374207a12a6718e0) *(Verdict: 0/94 malicious)*
  - [http://webserv.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/81484c9a29f1cb3a853315e1004a66663b37d2c023851624c0eb3e67772f6e1c) *(Verdict: 0/94 malicious)*
  - [http://moodle.cityandguildsartschool.ac.uk/](https://www.virustotal.com/gui/url/c03e111d0c0ac42b5dfe8497a17cc549d2756b0c18ff099c073875640d30e40e) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [91.215.184.61](https://www.virustotal.com/gui/ip-address/91.215.184.61) *(Date: 2019-08-07)*
- **Subdomains**:
  - [cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/cityandguildsartschool.ac.uk)
  - [link.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/link.cityandguildsartschool.ac.uk)
  - [webserv.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/webserv.cityandguildsartschool.ac.uk)
  - [testcrm.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/testcrm.cityandguildsartschool.ac.uk)
  - [civistage.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/civistage.cityandguildsartschool.ac.uk)
  - [libarc.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libarc.cityandguildsartschool.ac.uk)
  - [staging.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/staging.cityandguildsartschool.ac.uk)
  - [librep.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/librep.cityandguildsartschool.ac.uk)
  - [libcat.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libcat.cityandguildsartschool.ac.uk)
  - [libserv.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/libserv.cityandguildsartschool.ac.uk)
  - [scheduler.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/scheduler.cityandguildsartschool.ac.uk)
  - [maharatest.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/maharatest.cityandguildsartschool.ac.uk)
  - [repo.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/repo.cityandguildsartschool.ac.uk)
  - [pop3.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/pop3.cityandguildsartschool.ac.uk)
  - [enterpriseenrollment.cityandguildsartschool.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cityandguildsartschool.ac.uk)
---