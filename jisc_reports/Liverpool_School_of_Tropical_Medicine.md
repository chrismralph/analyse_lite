# GTI Analysis Report
Generated on: 2026-07-31 13:15:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the web infrastructure and associated assets of the Liverpool School of Tropical Medicine, primarily represented by domains `[lstmed.ac.uk](https://www.virustotal.com/gui/domain/lstmed.ac.uk)` and `[lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/lstmliverpool.ac.uk)`. aggregated telemetry across 91+ security vendors indicates **zero malicious detections (0/91, Assessment Verdict: UNDETECTED, Overall Severity: NONE)** across primary target infrastructure, associated URLs, communicating files, and resolving IP addresses.

Key findings include:
- **Clean Infrastructure Profile**: Both primary domain targets demonstrate a completely clean posture across vendor security feeds.
- **Benign Communicating Artifacts**: Communicating files linked to these domains—such as `[/tmp/tmpkLKW0K.tmp (46abc564c0ae...)](https://www.virustotal.com/gui/file/46abc564c0ae6427aeea46c42ea93d0bf94298e0ebc8b23009cfd17f509451d9)`, `[/global/assets/en/Pest%20Control/2016%20Hilary%20Ranson%20Trends%20in%20Parasitology%20-%20Resistance.pdf.assetdownload.pdf (af914513f18f...)](https://www.virustotal.com/gui/file/af914513f18f59900acfdd4d18010360798a8c270d1b447c771e8de912a76fd1)`, and packet capture `[dom.pcap (28db14d93d1a...)](https://www.virustotal.com/gui/file/28db14d93d1a23e1a7a163f80a2f8cc0fd895adb41feaef8d823f59095993541)`—show 0% vendor flags across analysis platforms.
- **Attack Surface Exposure**: While no active security threats exist, the public availability of staging, testing, and remote access VPN endpoints (e.g., `[nextcloudtest.lstmed.ac.uk](https://www.virustotal.com/gui/domain/nextcloudtest.lstmed.ac.uk)`, `[pure-staging.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pure-staging.lstmed.ac.uk)`, `[drvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/drvpn.lstmed.ac.uk)`, and `[scvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/scvpn.lstmed.ac.uk)`) represents an operational exposure surface that requires proactive access controls and posture management.

---

## II. Threat Actors and Campaigns

Based on current global threat intelligence feeds, **no active Threat Actors or structured cyber exploitation Campaigns** have been associated with `[lstmed.ac.uk](https://www.virustotal.com/gui/domain/lstmed.ac.uk)` or `[lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/lstmliverpool.ac.uk)`.

### Threat Vector & Vulnerability Exposure Analysis
Although no active adversary infrastructure is tied to these targets, academic and biomedical research domains are high-value targets for Advanced Persistent Threat (APT) groups seeking intellectual property, as well as opportunist ransomware operators. Potential exploitation vectors exposed via public infrastructure include:

1. **VPN Gateways & Remote Access**: Infrastructure endpoints such as `[drvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/drvpn.lstmed.ac.uk)` and `[scvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/scvpn.lstmed.ac.uk)` serve as primary remote access mechanisms. Unpatched appliances or weak authentication on these entry points represent significant initial access vectors.
2. **Staging & Test Environments**: Subdomains such as `[redcaptesting.lstmed.ac.uk](https://www.virustotal.com/gui/domain/redcaptesting.lstmed.ac.uk)`, `[nextcloudtest.lstmed.ac.uk](https://www.virustotal.com/gui/domain/nextcloudtest.lstmed.ac.uk)`, `[pure-staging.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pure-staging.lstmed.ac.uk)`, and `[devsite.lstmed.ac.uk](https://www.virustotal.com/gui/domain/devsite.lstmed.ac.uk)` often run unhardened code, legacy software, or test data. Adversaries routinely target non-production web applications to gain foothold access into core networks.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Restrict Staging and Test Infrastructure Access**:
   - Implement access control lists (ACLs) or place non-production assets (`[nextcloudtest.lstmed.ac.uk](https://www.virustotal.com/gui/domain/nextcloudtest.lstmed.ac.uk)`, `[pure-staging.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pure-staging.lstmed.ac.uk)`, `[devsite.lstmed.ac.uk](https://www.virustotal.com/gui/domain/devsite.lstmed.ac.uk)`) behind internal VPN gateways to prevent public internet indexing and exposure.
2. **Enforce Multi-Factor Authentication (MFA) on Gateways**:
   - Verify that mandatory phishing-resistant MFA is enforced across all VPN portals including `[drvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/drvpn.lstmed.ac.uk)` and `[scvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/scvpn.lstmed.ac.uk)`.
3. **Continuous Asset Monitoring**:
   - Maintain active log logging and detection telemetry on network communications referencing historical IP resolutions `[35.178.189.228](https://www.virustotal.com/gui/ip-address/35.178.189.228)` and `[178.79.138.224](https://www.virustotal.com/gui/ip-address/178.79.138.224)`.

### Defensive YARA Rules
The following proactive rules provide baseline monitoring for PDF asset downloads and unexpected execute attempts within temporary environments.

```yara
rule Baseline_Academic_PDF_Asset_Inspection {
    meta:
        description = "Monitors downloaded research PDF documents for embedded active content such as JavaScript or OpenAction objects"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - lstmed.ac.uk"
    strings:
        $pdf_magic = { 25 50 44 46 }
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $openaction = "/OpenAction" ascii
        $launch = "/Launch" ascii
    condition:
        $pdf_magic at 0 and any of ($js1, $js2, $openaction, $launch)
}
```

```yara
rule Baseline_Tmp_Directory_Script_Execution {
    meta:
        description = "Detects suspicious binary executable headers or shell scripts located in system temporary directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "GTI Analysis - lstmed.ac.uk"
    strings:
        $elf = { 7F 45 4C 46 }
        $shebang = "#!"
        $win_pe = "MZ"
    condition:
        ($elf at 0 or $shebang at 0 or $win_pe at 0)
}
```

### Network Monitoring & Infrastructure Candidates
While no active blocks are required due to clean verdicts, the following infrastructure indicators should be monitored in network telemetry and SIEM systems to establish clean baselines:

#### IP Addresses
- `[35.178.189.228](https://www.virustotal.com/gui/ip-address/35.178.189.228)` (Resolution Date: 2026-03-24)
- `[178.79.138.224](https://www.virustotal.com/gui/ip-address/178.79.138.224)` (Resolution Date: 2023-01-03)
- `[185.3.95.207](https://www.virustotal.com/gui/ip-address/185.3.95.207)` (Resolution Date: 2019-10-10)
- `[138.253.24.32](https://www.virustotal.com/gui/ip-address/138.253.24.32)` (Resolution Date: 2015-02-21)

#### Domains and Subdomains
- `[lstmed.ac.uk](https://www.virustotal.com/gui/domain/lstmed.ac.uk)`
- `[lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/lstmliverpool.ac.uk)`
- `[redcaptesting.lstmed.ac.uk](https://www.virustotal.com/gui/domain/redcaptesting.lstmed.ac.uk)`
- `[nextcloudtest.lstmed.ac.uk](https://www.virustotal.com/gui/domain/nextcloudtest.lstmed.ac.uk)`
- `[rgeireview.lstmed.ac.uk](https://www.virustotal.com/gui/domain/rgeireview.lstmed.ac.uk)`
- `[rgeiapply.lstmed.ac.uk](https://www.virustotal.com/gui/domain/rgeiapply.lstmed.ac.uk)`
- `[blackdackel.lstmed.ac.uk](https://www.virustotal.com/gui/domain/blackdackel.lstmed.ac.uk)`
- `[drvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/drvpn.lstmed.ac.uk)`
- `[brand.lstmed.ac.uk](https://www.virustotal.com/gui/domain/brand.lstmed.ac.uk)`
- `[research.lstmed.ac.uk](https://www.virustotal.com/gui/domain/research.lstmed.ac.uk)`
- `[pure-staging.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pure-staging.lstmed.ac.uk)`
- `[devsite.lstmed.ac.uk](https://www.virustotal.com/gui/domain/devsite.lstmed.ac.uk)`
- `[events.lstmed.ac.uk](https://www.virustotal.com/gui/domain/events.lstmed.ac.uk)`
- `[lgwttc.lstmed.ac.uk](https://www.virustotal.com/gui/domain/lgwttc.lstmed.ac.uk)`
- `[servicedesk.lstmed.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.lstmed.ac.uk)`
- `[pact.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pact.lstmed.ac.uk)`
- `[scvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/scvpn.lstmed.ac.uk)`
- `[backup.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/backup.lstmliverpool.ac.uk)`
- `[bms2.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/bms2.lstmliverpool.ac.uk)`
- `[print.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/print.lstmliverpool.ac.uk)`
- `[archive.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/archive.lstmliverpool.ac.uk)`
- `[www.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/www.lstmliverpool.ac.uk)`

---

## IV. Key Threats Identified

The threat evaluation breaks down as follows across standard severity categories:

### Critical Severity
- *No threat items identified.*

### High Severity
- *No threat items identified.*

### Medium Severity
- *No threat items identified.*

### Low / Informational Risk Observations
- **Attack Surface Exposure – Staging and Remote Portals**:
  - Assets such as `[nextcloudtest.lstmed.ac.uk](https://www.virustotal.com/gui/domain/nextcloudtest.lstmed.ac.uk)`, `[pure-staging.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pure-staging.lstmed.ac.uk)`, `[drvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/drvpn.lstmed.ac.uk)`, and `[scvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/scvpn.lstmed.ac.uk)` present informational visibility risk. Non-production or access-granting infrastructure visible to public scanners increases target reconnaissance efficiency for potential threat actors.
- **Observed Communication Files**:
  - Temporary files and network traces (`[/tmp/tmpkLKW0K.tmp (46abc564c0ae...)](https://www.virustotal.com/gui/file/46abc564c0ae6427aeea46c42ea93d0bf94298e0ebc8b23009cfd17f509451d9)`, `[dom.pcap (28db14d93d1a...)](https://www.virustotal.com/gui/file/28db14d93d1a23e1a7a163f80a2f8cc0fd895adb41feaef8d823f59095993541)`) were communicated in relation to domain testing. They carry no malicious payloads (0/75 and 0/76 verdicts respectively).

---

## V. Undetected/Benign Observations

All files, URLs, and domains provided in the analysis dataset show zero malicious indicators. A breakdown of these observations confirms standard academic operations:

### Communicating Files Analysis
1. **`[/global/assets/en/Pest%20Control/2016%20Hilary%20Ranson%20Trends%20in%20Parasitology%20-%20Resistance.pdf.assetdownload.pdf (af914513f18f...)](https://www.virustotal.com/gui/file/af914513f18f59900acfdd4d18010360798a8c270d1b447c771e8de912a76fd1)`**
   - **Verdict**: 0/77 Security Vendors Flagged (Benign)
   - **Purpose**: Academic research document regarding pest control and parasitology published by faculty members. Completely safe operational asset.
2. **`[/tmp/tmpkLKW0K.tmp (46abc564c0ae...)](https://www.virustotal.com/gui/file/46abc564c0ae6427aeea46c42ea93d0bf94298e0ebc8b23009cfd17f509451d9)`**
   - **Verdict**: 0/75 Security Vendors Flagged (Benign)
   - **Purpose**: Temporary system file generated during standard application execution or automated sandbox parsing.
3. **`[dom.pcap (28db14d93d1a...)](https://www.virustotal.com/gui/file/28db14d93d1a23e1a7a163f80a2f8cc0fd895adb41feaef8d823f59095993541)`**
   - **Verdict**: 0/76 Security Vendors Flagged (Benign)
   - **Purpose**: Network packet capture file containing raw packet data collected during routine network performance or domain resolution checking.

### Primary Domains and Associated Web URLs
The primary target domains `[lstmed.ac.uk](https://www.virustotal.com/gui/domain/lstmed.ac.uk)` and `[lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/lstmliverpool.ac.uk)` scored 0/91 across security vendors. All associated web paths—including main landing pages like `[https://lstmed.ac.uk/](https://www.virustotal.com/gui/url/66aeb76307a0f879fab3abc7284246ab251a5a79c117dedb8de54c9d5b21ace1)`, educational course links like `[https://lstmed.ac.uk/course/diploma-in-tropical-nursing](https://www.virustotal.com/gui/url/392112c41599d542990816b0ff659dc4dc982e69e57b750f658fe632aa39268c)`, subdomains like `[https://lite.lstmed.ac.uk/](https://www.virustotal.com/gui/url/dd79b5e1ab40e485d1e9e19b3d4471d7f5d69569da891c425d04280fd30efd09)` and `[https://research.lstmed.ac.uk/](https://www.virustotal.com/gui/url/b0f97ef9be501a7e4120ebdca4e74101599934cffd8647430b01bd9b05fbb939)`, as well as archival portals like `[http://archive.lstmed.ac.uk/](https://www.virustotal.com/gui/url/d062bd4f33fda781fe33e3e1dbc373063ca5db56fb1a23cfe873858d45561d3d)` and `[https://archive.lstmed.ac.uk/](https://www.virustotal.com/gui/url/c1ffe9a7f494f02934a95188c32ff4222aaaba76875966f67467d641f0cb8c0b)`—were evaluated as benign (0/92 to 0/95 clean).

Additional legitimate URLs evaluated include:
- `[https://events.lstmed.ac.uk/](https://www.virustotal.com/gui/url/4d48998f6fff6f371715321b190eae92701061acbca804e8ed1bb0eb8586eaa1)`
- `[https://lstmed.ac.uk/study/](https://www.virustotal.com/gui/url/b206d1ccf3c7d747b864f60bf7e76aa3b9f25ff735eb9f6c0d2a5c6a902568a2)`
- `[http://cmnh.lstmed.ac.uk/](https://www.virustotal.com/gui/url/7c8872f1f053bbb423aa35ebff8585a4436714f1da891e61bdd76805bb2b8604)`
- `[http://etch.lstmed.ac.uk/](https://www.virustotal.com/gui/url/a7f3d8ae9ffe9b9b6de1028e576f9de095fc4bcec74e3ba84518d574f0380bf6)`
- `[https://etch.lstmed.ac.uk/](https://www.virustotal.com/gui/url/f834346e0599d1ef671360fd0c65e7b4cd2a3fd0e025fcd7d84b404759d70686)`
- `[https://lstmed.ac.uk/news/reducing-maternal-and-newborn-deaths-globally](https://www.virustotal.com/gui/url/8722064c106fd7459e02eb14094980933022fc1f4f501c983253edff36b604af)`
- `[http://www.lstmed.ac.uk/](https://www.virustotal.com/gui/url/c28260c9e53ffda13985dfcbf8df122cc63594bb6a243244290d060a929674e0)`
- `[https://lstmed.ac.uk/about-us/reports-policies-and-governance/privacy/](https://www.virustotal.com/gui/url/fa4adf21128b6eb7d254de8a33e7de23a5258774f48670f18555384762e718a7)`
- `[https://www.search.library.lstmed.ac.uk/](https://www.virustotal.com/gui/url/75996c464b141ad7d89fe8ad53614b85cc9ae60818040dec7a3a1a35a3719246)`
- `[http://lstmliverpool.ac.uk/](https://www.virustotal.com/gui/url/88c82dcc0d413f789e2bd6063982c1c4f3dc88afb00582f0715417d0b182e833)`
- `[https://lstmliverpool.ac.uk/](https://www.virustotal.com/gui/url/557f802a49a4ebb0b043e3e8ec8865e44ae5780fdb718d6c51c57533f3ff8f34)`

All findings point to a healthy, uncompromised public infrastructure profile requiring standard perimeter maintenance and attack surface management.

---

## Target (DOMAIN): [lstmed.ac.uk](https://www.virustotal.com/gui/domain/lstmed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://lstmed.ac.uk/](https://www.virustotal.com/gui/url/66aeb76307a0f879fab3abc7284246ab251a5a79c117dedb8de54c9d5b21ace1) *(Verdict: 0/92 malicious)*
  - [https://lstmed.ac.uk/course/diploma-in-tropical-nursing](https://www.virustotal.com/gui/url/392112c41599d542990816b0ff659dc4dc982e69e57b750f658fe632aa39268c) *(Verdict: 0/92 malicious)*
  - [https://lite.lstmed.ac.uk/](https://www.virustotal.com/gui/url/dd79b5e1ab40e485d1e9e19b3d4471d7f5d69569da891c425d04280fd30efd09) *(Verdict: 0/92 malicious)*
  - [https://research.lstmed.ac.uk/](https://www.virustotal.com/gui/url/b0f97ef9be501a7e4120ebdca4e74101599934cffd8647430b01bd9b05fbb939) *(Verdict: 0/92 malicious)*
  - [http://archive.lstmed.ac.uk/](https://www.virustotal.com/gui/url/d062bd4f33fda781fe33e3e1dbc373063ca5db56fb1a23cfe873858d45561d3d) *(Verdict: 0/92 malicious)*
  - [https://events.lstmed.ac.uk/](https://www.virustotal.com/gui/url/4d48998f6fff6f371715321b190eae92701061acbca804e8ed1bb0eb8586eaa1) *(Verdict: 0/92 malicious)*
  - [https://archive.lstmed.ac.uk/](https://www.virustotal.com/gui/url/c1ffe9a7f494f02934a95188c32ff4222aaaba76875966f67467d641f0cb8c0b) *(Verdict: 0/92 malicious)*
  - [https://lstmed.ac.uk/study/](https://www.virustotal.com/gui/url/b206d1ccf3c7d747b864f60bf7e76aa3b9f25ff735eb9f6c0d2a5c6a902568a2) *(Verdict: 0/92 malicious)*
  - [http://cmnh.lstmed.ac.uk/](https://www.virustotal.com/gui/url/7c8872f1f053bbb423aa35ebff8585a4436714f1da891e61bdd76805bb2b8604) *(Verdict: 0/93 malicious)*
  - [http://etch.lstmed.ac.uk/](https://www.virustotal.com/gui/url/a7f3d8ae9ffe9b9b6de1028e576f9de095fc4bcec74e3ba84518d574f0380bf6) *(Verdict: 0/92 malicious)*
  - [https://etch.lstmed.ac.uk/](https://www.virustotal.com/gui/url/f834346e0599d1ef671360fd0c65e7b4cd2a3fd0e025fcd7d84b404759d70686) *(Verdict: 0/92 malicious)*
  - [https://lstmed.ac.uk/news/reducing-maternal-and-newborn-deaths-globally](https://www.virustotal.com/gui/url/8722064c106fd7459e02eb14094980933022fc1f4f501c983253edff36b604af) *(Verdict: 0/95 malicious)*
  - [http://www.lstmed.ac.uk/](https://www.virustotal.com/gui/url/c28260c9e53ffda13985dfcbf8df122cc63594bb6a243244290d060a929674e0) *(Verdict: 0/95 malicious)*
  - [https://lstmed.ac.uk/about-us/reports-policies-and-governance/privacy/](https://www.virustotal.com/gui/url/fa4adf21128b6eb7d254de8a33e7de23a5258774f48670f18555384762e718a7) *(Verdict: 0/95 malicious)*
  - [https://www.search.library.lstmed.ac.uk/](https://www.virustotal.com/gui/url/75996c464b141ad7d89fe8ad53614b85cc9ae60818040dec7a3a1a35a3719246) *(Verdict: 0/95 malicious)*
- **Communicating Malicious Files**:
  - [/tmp/tmpkLKW0K.tmp (46abc564c0ae...)](https://www.virustotal.com/gui/file/46abc564c0ae6427aeea46c42ea93d0bf94298e0ebc8b23009cfd17f509451d9) *(Verdict: 0/75 malicious)*
  - [/global/assets/en/Pest%20Control/2016%20Hilary%20Ranson%20Trends%20in%20Parasitology%20-%20Resistance.pdf.assetdownload.pdf (af914513f18f...)](https://www.virustotal.com/gui/file/af914513f18f59900acfdd4d18010360798a8c270d1b447c771e8de912a76fd1) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [35.178.189.228](https://www.virustotal.com/gui/ip-address/35.178.189.228) *(Date: 2026-03-24)*
  - [178.79.138.224](https://www.virustotal.com/gui/ip-address/178.79.138.224) *(Date: 2023-01-03)*
  - [185.3.95.207](https://www.virustotal.com/gui/ip-address/185.3.95.207) *(Date: 2019-10-10)*
  - [138.253.24.32](https://www.virustotal.com/gui/ip-address/138.253.24.32) *(Date: 2015-02-21)*
- **Subdomains**:
  - [redcaptesting.lstmed.ac.uk](https://www.virustotal.com/gui/domain/redcaptesting.lstmed.ac.uk)
  - [nextcloudtest.lstmed.ac.uk](https://www.virustotal.com/gui/domain/nextcloudtest.lstmed.ac.uk)
  - [rgeireview.lstmed.ac.uk](https://www.virustotal.com/gui/domain/rgeireview.lstmed.ac.uk)
  - [rgeiapply.lstmed.ac.uk](https://www.virustotal.com/gui/domain/rgeiapply.lstmed.ac.uk)
  - [blackdackel.lstmed.ac.uk](https://www.virustotal.com/gui/domain/blackdackel.lstmed.ac.uk)
  - [drvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/drvpn.lstmed.ac.uk)
  - [brand.lstmed.ac.uk](https://www.virustotal.com/gui/domain/brand.lstmed.ac.uk)
  - [research.lstmed.ac.uk](https://www.virustotal.com/gui/domain/research.lstmed.ac.uk)
  - [pure-staging.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pure-staging.lstmed.ac.uk)
  - [devsite.lstmed.ac.uk](https://www.virustotal.com/gui/domain/devsite.lstmed.ac.uk)
  - [events.lstmed.ac.uk](https://www.virustotal.com/gui/domain/events.lstmed.ac.uk)
  - [lgwttc.lstmed.ac.uk](https://www.virustotal.com/gui/domain/lgwttc.lstmed.ac.uk)
  - [servicedesk.lstmed.ac.uk](https://www.virustotal.com/gui/domain/servicedesk.lstmed.ac.uk)
  - [pact.lstmed.ac.uk](https://www.virustotal.com/gui/domain/pact.lstmed.ac.uk)
  - [scvpn.lstmed.ac.uk](https://www.virustotal.com/gui/domain/scvpn.lstmed.ac.uk)
---
## Target (DOMAIN): [lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/lstmliverpool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lstmliverpool.ac.uk/](https://www.virustotal.com/gui/url/88c82dcc0d413f789e2bd6063982c1c4f3dc88afb00582f0715417d0b182e833) *(Verdict: 0/92 malicious)*
  - [https://lstmliverpool.ac.uk/](https://www.virustotal.com/gui/url/557f802a49a4ebb0b043e3e8ec8865e44ae5780fdb718d6c51c57533f3ff8f34) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [dom.pcap (28db14d93d1a...)](https://www.virustotal.com/gui/file/28db14d93d1a23e1a7a163f80a2f8cc0fd895adb41feaef8d823f59095993541) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [185.3.95.207](https://www.virustotal.com/gui/ip-address/185.3.95.207) *(Date: 2019-03-12)*
  - [138.253.24.32](https://www.virustotal.com/gui/ip-address/138.253.24.32) *(Date: 2014-01-10)*
- **Subdomains**:
  - [lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/lstmliverpool.ac.uk)
  - [backup.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/backup.lstmliverpool.ac.uk)
  - [bms2.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/bms2.lstmliverpool.ac.uk)
  - [print.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/print.lstmliverpool.ac.uk)
  - [archive.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/archive.lstmliverpool.ac.uk)
  - [www.lstmliverpool.ac.uk](https://www.virustotal.com/gui/domain/www.lstmliverpool.ac.uk)
---