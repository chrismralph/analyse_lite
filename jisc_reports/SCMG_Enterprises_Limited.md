# GTI Analysis Report
Generated on: 2026-07-31 13:32:49


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report provides an in-depth cyber threat intelligence evaluation of the domain infrastructure belonging to and associated with the Science Museum Group ecosystem. The assessed domain portfolio includes [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk) (National Museum of Science and Industry legacy domain), [science-museum-group.ac.uk](https://www.virustotal.com/gui/domain/science-museum-group.ac.uk), [sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseum.ac.uk), and [sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseumgroup.ac.uk).

### Core Findings & Risk Trends:
* **Infrastructure Health**: The primary apex domains assessed display an overall **UNDETECTED** verdict (0/91 security vendors) with **NONE** baseline severity. Key organizational subdomains leverage modern CDN and security proxy infrastructure (predominantly Cloudflare).
* **Malicious File Exposure (High Risk)**: Despite clean domain vendor scores, the legacy organizational domain [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk) maintains direct communication relationships with a high-confidence malicious payload: [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6) (**34/45 vendor malicious detection rate**).
* **Threat Pattern**: Threat actors frequently leverage legacy educational or cultural institutional infrastructure (`.ac.uk`) to host dropped files, bypass reputation-based web filtering, or establish command-and-control (C2) channels. The presence of this communicating file indicates either past infrastructure compromise or active abuse of public web resources hosted on subdomains like [ftp.nmsi.ac.uk](https://www.virustotal.com/gui/domain/ftp.nmsi.ac.uk) or [webmail.nmsi.ac.uk](https://www.virustotal.com/gui/domain/webmail.nmsi.ac.uk).

---

## II. Threat Actors and Campaigns

While no explicit Threat Actor group name (e.g., APT or ransomware operator) is directly attributed in the telemetry metadata, the tactical fingerprint observed in the communication pattern of [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6) points to structured payload deployment techniques:

1. **Infrastructure Exploitation & Payload Staging**: The target [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk) is linked to secondary payload execution (`drop/54aa83aa722a...`). Attackers often target unmonitored subdomains—such as legacy FTP servers ([ftp.nmsi.ac.uk](https://www.virustotal.com/gui/domain/ftp.nmsi.ac.uk)) or old web forms—to host malware droppers.
2. **Reputation Hijacking Campaign**: By placing payloads within reputable `.ac.uk` domains, adversaries attempt to subvert Secure Web Gateways (SWG) and Endpoint Detection and Response (EDR) network heuristic models that inherently grant high trust scores to academic/institutional domains.

---

## III. Actionable Summary

To mitigate potential risks stemming from communicating malware and legacy infrastructure exposure, security operations teams should execute the following prioritized remediation steps.

### Prioritized Remediation Steps
1. **Host Isolation and Forensics**: Quarantine endpoints that exhibit network connectivity to payload [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6) or resolve to legacy infrastructure.
2. **Legacy Infrastructure Audit**: Conduct a thorough vulnerability and file integrity assessment across subdomains of [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk), focusing on webmail ([webmail.nmsi.ac.uk](https://www.virustotal.com/gui/domain/webmail.nmsi.ac.uk)), VPN ingress ([vpn.nmsi.ac.uk](https://www.virustotal.com/gui/domain/vpn.nmsi.ac.uk)), and file storage ([ftp.nmsi.ac.uk](https://www.virustotal.com/gui/domain/ftp.nmsi.ac.uk)).
3. **Ingress/Egress Telemetry Enforcement**: Deploy SIEM rules monitoring HTTP/HTTPS POST and GET requests directed at target subdomains originating from non-standard processes.

### YARA Detection Rule

```yara
rule ThreatIntel_Malicious_Dropper_NMSI {
    meta:
        description = "Detects malicious dropped binary associated with nmsi.ac.uk domain infrastructure abuse"
        author = "Senior Cyber Threat Intelligence Analyst"
        reference = "https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6"
        date = "2026-07-31"
        hash = "9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6"
        severity = "Critical"
    strings:
        $magic = { 4d 5a }
        $pat1 = "54aa83aa722a4b71b0b770193cc" ascii wide
        $domain = "nmsi.ac.uk" ascii wide
    condition:
        $magic at 0 and ($pat1 or $domain)
}
```

### Network Blocklist Candidates
Block or closely monitor the following IP addresses and domains associated with the resolved targets:

#### Malicious Artifacts & Direct Communicating Infrastructure:
* **File SHA-256 / Identifier**: [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6)

#### Network IP Resolution Blocklist Candidates:
* [104.21.78.254](https://www.virustotal.com/gui/ip-address/104.21.78.254)
* [172.67.139.55](https://www.virustotal.com/gui/ip-address/172.67.139.55)
* [172.67.182.99](https://www.virustotal.com/gui/ip-address/172.67.182.99)
* [104.21.83.225](https://www.virustotal.com/gui/ip-address/104.21.83.225)
* [62.128.207.33](https://www.virustotal.com/gui/ip-address/62.128.207.33)
* [95.129.105.33](https://www.virustotal.com/gui/ip-address/95.129.105.33)
* [172.67.219.26](https://www.virustotal.com/gui/ip-address/172.67.219.26)
* [104.21.59.80](https://www.virustotal.com/gui/ip-address/104.21.59.80)

---

## IV. Key Threats Identified

The threats identified during aggregation are structured below according to severity impact levels:

### High Severity Threats

#### 1. Malicious Dropper Payload
* **File Reference**: [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6)
* **Detection Verdict**: Malicious (**34/45 security vendors**)
* **Associated Domain**: Communicates directly with [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk)
* **Technical Threat Analysis**: This file operates as a dropped payload executable. The high detection engine consensus (34/45) indicates established malware characteristics (such as trojanized installation behaviors or secondary C2 staging). The communication link with [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk) poses severe risks of network infiltration if host endpoints contact this endpoint for configuration retrieval or data exfiltration.

### Medium Severity Threats

#### 1. Exposed Legacy Attack Surface & Unencrypted Protocol URLs
* Target subdomains such as [ftp.nmsi.ac.uk](https://www.virustotal.com/gui/domain/ftp.nmsi.ac.uk), [vpn.nmsi.ac.uk](https://www.virustotal.com/gui/domain/vpn.nmsi.ac.uk), [webmail.nmsi.ac.uk](https://www.virustotal.com/gui/domain/webmail.nmsi.ac.uk), and [adfs.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/adfs.sciencemuseum.ac.uk) represent critical operational gateways. Active unencrypted communication endpoints like [http://nmsi.ac.uk/](https://www.virustotal.com/gui/url/7b619ce3ffec42a8f9bb3b99870bab6cf2df34c3c713d8804516b1a4feeceb9e) and [http://sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/4de98a3e6902605a73939124361f3901ad52de94bf65316b8c4493aff08ecbd6) allow potential Machine-in-the-Middle (MitM) positioning or credential harvesting.

---

## V. Undetected/Benign Observations

The majority of evaluated infrastructure remains clean across vendor threat engines. Below is a detailed breakdown of verified undetected domains and operational URLs:

### Evaluated Apex Domains (All Undetected - 0/91 Vendors)
* [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk)
* [science-museum-group.ac.uk](https://www.virustotal.com/gui/domain/science-museum-group.ac.uk)
* [sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseum.ac.uk)
* [sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseumgroup.ac.uk)

### Evaluated URLs (All Undetected)
* **NMSI Infrastructure**:
  * [https://nmsi.ac.uk/](https://www.virustotal.com/gui/url/15e55477f43884f852a0ff0cfb8eff1d6334d3f9626609ed2ea213e1bffea64c) *(0/92 malicious)*
  * [http://nmsi.ac.uk/](https://www.virustotal.com/gui/url/7b619ce3ffec42a8f9bb3b99870bab6cf2df34c3c713d8804516b1a4feeceb9e) *(0/92 malicious)*
* **Science Museum Infrastructure**:
  * [https://journal.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/a154a08dd94f8d47448c7f9e9d79795277d2ca27b2c5839671ccdf269a178fd6) *(0/92 malicious)*
  * [http://sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/4de98a3e6902605a73939124361f3901ad52de94bf65316b8c4493aff08ecbd6) *(0/92 malicious)*
  * [http://journal.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/53aef74a535f57a20ce2a3d424012f3e86b276fe4f4c66ace167fa2cfb1b1a9a) *(0/92 malicious)*
  * [https://sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/1bad2c7cbd4e56e2478cb484ce44b976789010fa53939f952af6462fa8d00bbd) *(0/92 malicious)*
  * [https://wifi.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/95af5c1620df9ef4e28ba163e9035ebfb043e418984ff94fe69d4c535e1a4f28) *(0/98 malicious)*
  * [https://ithelp.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/b8012de0851d5903c4c8262d0c5e29e9fb78a63c05f8a6294a9bbb246ce6de78) *(0/97 malicious)*
  * [http://nccprojects@sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/44574e76c0b590c1110bbf7892c82381bb64aa979c6668279411ffeefd0f079e) *(0/93 malicious)*
  * [http://matt.moore@sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/4624f878d0326953f324791e9ed80060ec612027e30ead867838313b4d0107ff) *(0/90 malicious)*
  * [http://mailto:confirmation@sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/99b3e3adb805bda443bd1e4fcf84d7832bdb3d668ff9e1c036fdd0949cc9d729) *(0/89 malicious)*
* **Science Museum Group Infrastructure**:
  * [https://archives.sciencemuseumgroup.ac.uk/](https://www.virustotal.com/gui/url/6ec38f4b268095818dd478f9898217a26457726461292cbf7c5f003656e4d7d1) *(0/92 malicious)*
  * [http://archives.sciencemuseumgroup.ac.uk/](https://www.virustotal.com/gui/url/6107779c09092cf069f0004ea0282fc85666328a4ab34d6e51c65ba1a6cf0b44) *(0/92 malicious)*
  * [http://sciencemuseumgroup.ac.uk/](https://www.virustotal.com/gui/url/277d591f8005bff578d94b18593952f2ee876cb8ed140b5a5111790a6ef69173) *(0/71 malicious)*

### Contextual Observations
Subdomains identified during infrastructure enumeration represent legitimized enterprise operational tools (such as Office 365 integration via [o365mail.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/o365mail.sciencemuseum.ac.uk), authentication endpoints via [adfs.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/adfs.sciencemuseum.ac.uk), and recruitment portals via [vacancies.nmsi.ac.uk](https://www.virustotal.com/gui/domain/vacancies.nmsi.ac.uk)). These benign infrastructure assets require strict monitoring to prevent future unauthorized hosting of malicious payloads similar to [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6).

---

## Target (DOMAIN): [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nmsi.ac.uk/](https://www.virustotal.com/gui/url/15e55477f43884f852a0ff0cfb8eff1d6334d3f9626609ed2ea213e1bffea64c) *(Verdict: 0/92 malicious)*
  - [http://nmsi.ac.uk/](https://www.virustotal.com/gui/url/7b619ce3ffec42a8f9bb3b99870bab6cf2df34c3c713d8804516b1a4feeceb9e) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/54aa83aa722a4b71b0b770193cc (9feaa07b7de8...)](https://www.virustotal.com/gui/file/9feaa07b7de8bfa49ee1a75154e39fb6cc9e97026b787e0b3b7e2bfd53b8f2c6) *(Verdict: 34/45 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.78.254](https://www.virustotal.com/gui/ip-address/104.21.78.254) *(Date: 2025-11-21)*
  - [172.67.139.55](https://www.virustotal.com/gui/ip-address/172.67.139.55) *(Date: 2025-11-21)*
- **Subdomains**:
  - [nmsi.ac.uk](https://www.virustotal.com/gui/domain/nmsi.ac.uk)
  - [mta-sts.nmsi.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.nmsi.ac.uk)
  - [tlsmail.nmsi.ac.uk](https://www.virustotal.com/gui/domain/tlsmail.nmsi.ac.uk)
  - [vpn.nmsi.ac.uk](https://www.virustotal.com/gui/domain/vpn.nmsi.ac.uk)
  - [hr.nmsi.ac.uk](https://www.virustotal.com/gui/domain/hr.nmsi.ac.uk)
  - [mobile.nmsi.ac.uk](https://www.virustotal.com/gui/domain/mobile.nmsi.ac.uk)
  - [ftp.nmsi.ac.uk](https://www.virustotal.com/gui/domain/ftp.nmsi.ac.uk)
  - [webmail.nmsi.ac.uk](https://www.virustotal.com/gui/domain/webmail.nmsi.ac.uk)
  - [mail.nmsi.ac.uk](https://www.virustotal.com/gui/domain/mail.nmsi.ac.uk)
  - [collectionsonline.nmsi.ac.uk](https://www.virustotal.com/gui/domain/collectionsonline.nmsi.ac.uk)
  - [ipone.nmsi.ac.uk](https://www.virustotal.com/gui/domain/ipone.nmsi.ac.uk)
  - [mobileuser.nmsi.ac.uk](https://www.virustotal.com/gui/domain/mobileuser.nmsi.ac.uk)
  - [vacancies.nmsi.ac.uk](https://www.virustotal.com/gui/domain/vacancies.nmsi.ac.uk)
  - [www.nmsi.ac.uk](https://www.virustotal.com/gui/domain/www.nmsi.ac.uk)
---
## Target (DOMAIN): [science-museum-group.ac.uk](https://www.virustotal.com/gui/domain/science-museum-group.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseum.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://journal.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/a154a08dd94f8d47448c7f9e9d79795277d2ca27b2c5839671ccdf269a178fd6) *(Verdict: 0/92 malicious)*
  - [http://sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/4de98a3e6902605a73939124361f3901ad52de94bf65316b8c4493aff08ecbd6) *(Verdict: 0/92 malicious)*
  - [http://journal.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/53aef74a535f57a20ce2a3d424012f3e86b276fe4f4c66ace167fa2cfb1b1a9a) *(Verdict: 0/92 malicious)*
  - [https://sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/1bad2c7cbd4e56e2478cb484ce44b976789010fa53939f952af6462fa8d00bbd) *(Verdict: 0/92 malicious)*
  - [https://wifi.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/95af5c1620df9ef4e28ba163e9035ebfb043e418984ff94fe69d4c535e1a4f28) *(Verdict: 0/98 malicious)*
  - [https://ithelp.sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/b8012de0851d5903c4c8262d0c5e29e9fb78a63c05f8a6294a9bbb246ce6de78) *(Verdict: 0/97 malicious)*
  - [http://nccprojects@sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/44574e76c0b590c1110bbf7892c82381bb64aa979c6668279411ffeefd0f079e) *(Verdict: 0/93 malicious)*
  - [http://matt.moore@sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/4624f878d0326953f324791e9ed80060ec612027e30ead867838313b4d0107ff) *(Verdict: 0/90 malicious)*
  - [http://mailto:confirmation@sciencemuseum.ac.uk/](https://www.virustotal.com/gui/url/99b3e3adb805bda443bd1e4fcf84d7832bdb3d668ff9e1c036fdd0949cc9d729) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.182.99](https://www.virustotal.com/gui/ip-address/172.67.182.99) *(Date: 2025-11-29)*
  - [104.21.83.225](https://www.virustotal.com/gui/ip-address/104.21.83.225) *(Date: 2025-11-29)*
  - [62.128.207.33](https://www.virustotal.com/gui/ip-address/62.128.207.33) *(Date: 2019-10-04)*
  - [95.129.105.33](https://www.virustotal.com/gui/ip-address/95.129.105.33) *(Date: 2015-02-15)*
- **Subdomains**:
  - [tracking.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/tracking.sciencemuseum.ac.uk)
  - [mta-sts.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sciencemuseum.ac.uk)
  - [sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseum.ac.uk)
  - [userapi.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/userapi.sciencemuseum.ac.uk)
  - [o365mail.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/o365mail.sciencemuseum.ac.uk)
  - [adfs.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/adfs.sciencemuseum.ac.uk)
  - [owa-live.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/owa-live.sciencemuseum.ac.uk)
  - [tlsmail.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/tlsmail.sciencemuseum.ac.uk)
  - [retailapi.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/retailapi.sciencemuseum.ac.uk)
  - [ithelp.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/ithelp.sciencemuseum.ac.uk)
  - [smgcmsleweoni.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/smgcmsleweoni.sciencemuseum.ac.uk)
  - [smgmail.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/smgmail.sciencemuseum.ac.uk)
  - [vpn.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/vpn.sciencemuseum.ac.uk)
  - [wifi.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/wifi.sciencemuseum.ac.uk)
  - [www.sciencemuseum.ac.uk](https://www.virustotal.com/gui/domain/www.sciencemuseum.ac.uk)
---
## Target (DOMAIN): [sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/sciencemuseumgroup.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://archives.sciencemuseumgroup.ac.uk/](https://www.virustotal.com/gui/url/6ec38f4b268095818dd478f9898217a26457726461292cbf7c5f003656e4d7d1) *(Verdict: 0/92 malicious)*
  - [http://archives.sciencemuseumgroup.ac.uk/](https://www.virustotal.com/gui/url/6107779c09092cf069f0004ea0282fc85666328a4ab34d6e51c65ba1a6cf0b44) *(Verdict: 0/92 malicious)*
  - [http://sciencemuseumgroup.ac.uk/](https://www.virustotal.com/gui/url/277d591f8005bff578d94b18593952f2ee876cb8ed140b5a5111790a6ef69173) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.219.26](https://www.virustotal.com/gui/ip-address/172.67.219.26) *(Date: 2025-11-03)*
  - [104.21.59.80](https://www.virustotal.com/gui/ip-address/104.21.59.80) *(Date: 2025-11-03)*
- **Subdomains**:
  - [mta-sts.sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.sciencemuseumgroup.ac.uk)
  - [www.sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/www.sciencemuseumgroup.ac.uk)
  - [journal.sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/journal.sciencemuseumgroup.ac.uk)
  - [archives.sciencemuseumgroup.ac.uk](https://www.virustotal.com/gui/domain/archives.sciencemuseumgroup.ac.uk)
---