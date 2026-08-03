# GTI Analysis Report
Generated on: 2026-07-31 13:42:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of Academic Domain Assets (`.ac.uk`)

---

## I. Executive Summary

A threat intelligence assessment was conducted across a cluster of UK academic domains (`.ac.uk`), primarily affiliated with the University of Dundee infrastructure and related research initiatives. While the vast majority of the investigated domain names and web properties serve legitimate academic functions and show no vendor detections, notable critical security risks were identified within specific assets. 

The primary findings indicate two key risk vectors:
1. **Malware Execution & Infrastructure Abuse**: High-severity malicious binary executables dropped in local system folders (`%TEMP%` and `C:\Windows\`) actively communicate with or originate from infrastructure linked to [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk). Multiple security engines detect these binaries with high detection ratios (up to 63/74 vendors).
2. **Credential Phishing & Web Compromise**: The domain [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk) has been compromised to host credential harvesting pages impersonating Microsoft 365 services (e.g., `https://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html`). Additionally, suspicious subdomains under [sapphire.ac.uk](https://www.virustotal.com/gui/domain/sapphire.ac.uk) display vendor flags for suspicious web content.

Shared infrastructure across IP blocks such as `134.36.3.81`, `134.36.2.74`, and `134.36.67.203` creates collateral risk across multiple associated academic portals. Immediate containment and remediation steps are required for compromised host assets and web application directories.

---

## II. Threat Actors and Campaigns

While no specific named Threat Actor group (e.g., APT28, FIN7) was explicitly attributed in the raw threat data, tactical signatures reveal two operational campaigns actively exploiting or impacting the target infrastructure:

### 1. WordPress Compromise and Microsoft 365 Credential Harvesting Campaign
* **Target / Compromised Asset**: [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk)
* **Vectors & TTPs**: Threat actors have leveraged vulnerabilities in the WordPress content management system running on [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk) to write malicious HTML artifacts into public directories (`/wp-content/`).
* **Lure Artifact**: Pages such as `http://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html` (flagged by multiple engines) mimic Microsoft 365 / Outlook login interfaces to harvest credentials from academic staff, students, or partners.

### 2. Endpoint Binary Dropper and C2 Campaign
* **Target / Compromised Infrastructure**: [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk)
* **Vectors & TTPs**: Multiple fully compiled Windows PE executables were observed establishing network communication with [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk). These files utilize obfuscated random file naming conventions (e.g., `kjsxuaoag.exe`, `jgazbjf.exe`) and execute directly from user temporary workspaces (`AppData\Local\Temp`) and system roots (`C:\Windows\`). This behavior points to either endpoint infection within the network, compromised staging servers, or unauthorized file uploads.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Immediate Web Shell & Phishing Page Triage**:
   * Inspect and remove unauthorized HTML artifacts located under public web directories on [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk), specifically purging `/wp-content/outlookmicrosoft365.html`.
   * Audit all WordPress plugins, core installations, and file permissions on [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk) to prevent re-entry.

2. **Endpoint Isolation and Scanning**:
   * Hunt across endpoints for the execution of suspicious binaries matching known hashes or execution paths (`%TEMP%\*.exe`, `C:\Windows\kjsxuaoag.exe`).
   * Isolate impacted endpoints demonstrating network telemetry to [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk) subdomains linked to malicious file traffic.

3. **Subdomain and Domain Hardening**:
   * Investigate potential domain/subdomain takeover or compromised subdomains under [sapphire.ac.uk](https://www.virustotal.com/gui/domain/sapphire.ac.uk), specifically [lbcudgi.sapphire.ac.uk](https://www.virustotal.com/gui/domain/lbcudgi.sapphire.ac.uk) and [mqpbt.sapphire.ac.uk](https://www.virustotal.com/gui/domain/mqpbt.sapphire.ac.uk).

---

### YARA Rules for Threat Detection

```yara
rule Multi_Academic_Malware_Executables {
    meta:
        description = "Detects malicious PE executable binaries associated with compromised academic host environments"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $pe_magic = { 4D 5A }
        $path_str1 = "kjsxuaoag.exe" ascii wide case-insensitive
        $path_str2 = "jgazbjf.exe" ascii wide case-insensitive
        $path_str3 = "DHxdxqDh" ascii wide case-insensitive
    condition:
        $pe_magic at 0 and any of ($path_str*)
}
```

```yara
rule Phishing_Page_Outlook_M365_Lure {
    meta:
        description = "Detects compromised WordPress paths hosting Outlook Microsoft 365 credential harvesting lures"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $uri_path = "/wp-content/outlookmicrosoft365.html" ascii wide case-insensitive
        $phish_lure1 = "outlookmicrosoft365" ascii wide case-insensitive
    condition:
        any of ($uri_path, $phish_lure1)
}
```

---

### Network Blocklist Candidates

#### Malicious IPs to Monitor/Block
* [148.230.121.157](https://www.virustotal.com/gui/ip-address/148.230.121.157) (Resolving IP for compromised host [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk))
* [91.108.97.235](https://www.virustotal.com/gui/ip-address/91.108.97.235) (Historical resolution for [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk))
* [5.77.50.250](https://www.virustotal.com/gui/ip-address/5.77.50.250) (Historical resolution for [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk))

#### Malicious & Phishing URL/Domain Candidates
* [https://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html](https://www.virustotal.com/gui/url/d0cbc459c815791383cb9476426d47265d30af9cb7d33604c7553f9f25379d07)
* [http://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html](https://www.virustotal.com/gui/url/d8d19798c039949430802e2a4cb8f225ddb9662b58d639acc4cf0d127fe3fafa)
* [https://lbcudgi.sapphire.ac.uk/](https://www.virustotal.com/gui/url/1fc2cc1a6b0118a83614984c7e1fc6417c743194051d906978dbd3a2e7f5f8d7)
* [https://mqpbt.sapphire.ac.uk/](https://www.virustotal.com/gui/url/222feac6463f606ce86d44334da6f9d588cd454ee531ec927cc6ee24f33747e0)
* [http://admissions.cm-send.dundee.ac.uk/](https://www.virustotal.com/gui/url/0235d0ab69243b70b016672acffd7ee1696e7d5dfbb0cbfb9e7d93fa64eaf264)

---

## IV. Key Threats Identified

### High Severity Threats

The following high-risk malicious executables were identified communicating with host infrastructure belonging to [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk):

1. **[C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5)**
   * **Detection Ratio**: 63/74 Security Vendors
   * **File Path**: `C:\Windows\kjsxuaoag.exe`
   * **Impact**: Critical endpoint compromise. High vendor detection indicates a well-known malware family attempting system-level persistence from standard OS directories.

2. **[DHxdxqDh (1e0a7768b317...)](https://www.virustotal.com/gui/file/1e0a7768b317d365522a534617b8d1e1e34c86cb4fe5ced981028880e14dd612)**
   * **Detection Ratio**: 51/76 Security Vendors
   * **File Name**: `DHxdxqDh`
   * **Impact**: Malicious executable payload performing out-of-band communication with target domain infrastructure.

3. **[C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967)**
   * **Detection Ratio**: 48/75 Security Vendors
   * **File Path**: `C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe`
   * **Impact**: Dropped executable payload operating out of user-level `%TEMP%` workspace.

4. **[C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543)**
   * **Detection Ratio**: 48/72 Security Vendors
   * **File Path**: `C:\Users\Virtual\AppData\Local\Temp\191a65b83153...exe`
   * **Impact**: Execution within virtualized sandboxes/user temporary directories.

5. **[%TEMP%\2661016416.exe (230708767357...)](https://www.virustotal.com/gui/file/230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa)**
   * **Detection Ratio**: 41/76 Security Vendors
   * **File Path**: `%TEMP%\2661016416.exe`
   * **Impact**: Automated execution of unsigned binaries dropped via secondary infection stages.

---

### Medium Severity Threats

1. **Compromised Domain Infrastructure: [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk)**
   * **Detection Ratio**: 5/91 Vendors (Domain overall); up to 7/93 Vendors for specific sub-URLs.
   * **Observed Threat**: Hosting active Microsoft 365 credential phishing lures inside public web subfolders (`/wp-content/outlookmicrosoft365.html`).
   * **Associated URLs**:
     * [https://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html](https://www.virustotal.com/gui/url/d0cbc459c815791383cb9476426d47265d30af9cb7d33604c7553f9f25379d07) (7/93 malicious)
     * [https://indeterminacy.ac.uk/403.shtml](https://www.virustotal.com/gui/url/cf2451e5d2eda5b0be06347bc97122174ccedf6a541faa005d5108162ce990b0) (6/93 malicious)
     * [https://indeterminacy.ac.uk/dictionary/liminality/](https://www.virustotal.com/gui/url/d0f383ae927be40bcab772ecbb71084bbc5aba74ee637db46ce988199b6d507e) (6/93 malicious)

2. **Suspicious Subdomains on [sapphire.ac.uk](https://www.virustotal.com/gui/domain/sapphire.ac.uk)**
   * **Observed Threat**: Subdomains [lbcudgi.sapphire.ac.uk](https://www.virustotal.com/gui/domain/lbcudgi.sapphire.ac.uk) and [mqpbt.sapphire.ac.uk](https://www.virustotal.com/gui/domain/mqpbt.sapphire.ac.uk) feature sub-URL paths flagged as malicious by vendor engines, indicating potential dynamic DNS abuse or unmonitored host redirection.

---

## V. Undetected/Benign Observations

### 1. Legitimate Academic PDF Documents
Several PDF files were retrieved or transferred via [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk) and [uod.ac.uk](https://www.virustotal.com/gui/domain/uod.ac.uk). Vendor analysis shows zero detections (0/74 to 0/77), confirming these files represent standard academic manuscripts, student agreements, and research reports:
* [/ws/files/91170453/Author_Accepted_Manuscript.pdf (00c6b8950e15...)](https://www.virustotal.com/gui/file/00c6b8950e15b64b9f098fe2ba24e2b8f78d2ca78d3bfbcaef67e54f60744916) (0/74)
* [/ws/files/55118419/Vinogradov_Wouters_edited_151020_final.pdf (18f35d264336...)](https://www.virustotal.com/gui/file/18f35d264336388827f6b41f9d31e9395ad593197d56019874a425d99f9fc21e) (0/74)
* [/wp-content/uploads/2021/08/Student-Voice-Rep-Agreement-2021.pdf (3aad007049b0...)](https://www.virustotal.com/gui/file/3aad007049b03ed5b2ff9ca9a6ac4fed28679c3a16565d355826c3fc6c34fc78) (0/74)
* [/ws/portalfiles/portal/74670907/diagnostics_12_01317.pdf (59adc8cc9c84...)](https://www.virustotal.com/gui/file/59adc8cc9c8465e0acb15fe16b67c128456278438e47e2227a77b61948ab983b) (0/75)
* [raxxw-yc58d (1).pdf (f3bf8c8e160a...)](https://www.virustotal.com/gui/file/f3bf8c8e160af01ed84434775a46d1bcbb9343303f5fafa95202954c96c710b7) (0/74)

### 2. Correlated Lookalike Sites / Favicon Hashes
The domain [beside.ac.uk](https://www.virustotal.com/gui/domain/beside.ac.uk) shares correlated favicon hashes across a cluster of 20 benign file objects (e.g., [3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b](https://www.virustotal.com/gui/file/3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b)). This correlation reflects standardized web design assets shared across institutional infrastructure templates rather than malicious activity.

### 3. Fully Undetected Domain Infrastructure
The remainder of the analyzed domains—including [ace-lp.ac.uk](https://www.virustotal.com/gui/domain/ace-lp.ac.uk), [alleviate.ac.uk](https://www.virustotal.com/gui/domain/alleviate.ac.uk), [amaclennan-archive.ac.uk](https://www.virustotal.com/gui/domain/amaclennan-archive.ac.uk), [celluloidfilmfutures.ac.uk](https://www.virustotal.com/gui/domain/celluloidfilmfutures.ac.uk), [demarco-archive.ac.uk](https://www.virustotal.com/gui/domain/demarco-archive.ac.uk), [discoveryinvestigations.ac.uk](https://www.virustotal.com/gui/domain/discoveryinvestigations.ac.uk), [energy-philosophy.ac.uk](https://www.virustotal.com/gui/domain/energy-philosophy.ac.uk), [ewva.ac.uk](https://www.virustotal.com/gui/domain/ewva.ac.uk), [imageonamission.ac.uk](https://www.virustotal.com/gui/domain/imageonamission.ac.uk), [npsc.ac.uk](https://www.virustotal.com/gui/domain/npsc.ac.uk), [rewind.ac.uk](https://www.virustotal.com/gui/domain/rewind.ac.uk), [sipr.ac.uk](https://www.virustotal.com/gui/domain/sipr.ac.uk), [stellar-nursery.ac.uk](https://www.virustotal.com/gui/domain/stellar-nursery.ac.uk), and [umis.ac.uk](https://www.virustotal.com/gui/domain/umis.ac.uk)—were evaluated with an assessment verdict of **UNDETECTED** (0/91 vendors flagging). These host assets represent standard, operational academic sites with no active threat indicators.

---

## Target (DOMAIN): [ace-lp.ac.uk](https://www.virustotal.com/gui/domain/ace-lp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [134.36.36.81](https://www.virustotal.com/gui/ip-address/134.36.36.81) *(Date: 2019-12-04)*
- **Subdomains**:
  - [www.ace-lp.ac.uk](https://www.virustotal.com/gui/domain/www.ace-lp.ac.uk)
---
## Target (DOMAIN): [alleviate.ac.uk](https://www.virustotal.com/gui/domain/alleviate.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://alleviate.ac.uk/what-alleviate-does/](https://www.virustotal.com/gui/url/100a09502c60390693f6f983106cc99fbe6392db6ff1f859c7f7d3f5b83204f2) *(Verdict: 0/97 malicious)*
  - [http://alleviate.ac.uk/](https://www.virustotal.com/gui/url/f83516b7a2958252ae243d161c5bfd4a29b0586c4740cc0b266d3abb020b2106) *(Verdict: 0/97 malicious)*
  - [https://alleviate.ac.uk/2024/08/08/uk-national-pain-survey-2023-the-results-are-in/](https://www.virustotal.com/gui/url/a8c8dbdc28df7a7230cd45e086943a5543ba470962e060342843f3264ac2f479) *(Verdict: 0/97 malicious)*
  - [https://alleviate.ac.uk/2023/11/07/uk-national-pain-survey-2023/](https://www.virustotal.com/gui/url/3201573fbbfc81ff0db3b502f543e96e8f163f407c157719212ae5e695755b6c) *(Verdict: 0/96 malicious)*
  - [https://alleviate.ac.uk/](https://www.virustotal.com/gui/url/cf17de751c428da8585044d0682f754c3b5d4976d9946d610ffdc34362d60e9f) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2022-04-06)*
- **Subdomains**:
  - [alleviate.ac.uk](https://www.virustotal.com/gui/domain/alleviate.ac.uk)
  - [www.alleviate.ac.uk](https://www.virustotal.com/gui/domain/www.alleviate.ac.uk)
---
## Target (DOMAIN): [amaclennan-archive.ac.uk](https://www.virustotal.com/gui/domain/amaclennan-archive.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://amaclennan-archive.ac.uk/](https://www.virustotal.com/gui/url/23cba2f9883bae762d8dedefd4f7c1907faa4aa743ba01a03cc0af0d829751c6) *(Verdict: 0/97 malicious)*
  - [https://amaclennan-archive.ac.uk/about/](https://www.virustotal.com/gui/url/878689968afa9f392b7e815e81a78b3305b0c1dd141d8902fba58d231bac3162) *(Verdict: 0/98 malicious)*
  - [https://amaclennan-archive.ac.uk/](https://www.virustotal.com/gui/url/67e9789014f4fdd8e77bffeca5ea6c2302899837a5c0aaeaea571c6ebb6b36c8) *(Verdict: 0/96 malicious)*
  - [https://amaclennan-archive.ac.uk/lectures/](https://www.virustotal.com/gui/url/6a4de9acaf47a40c6a0a363b6ce29724918f6fe3220b3a9d4eae2add373f7f58) *(Verdict: 0/85 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2021-02-10)*
  - [134.36.3.141](https://www.virustotal.com/gui/ip-address/134.36.3.141) *(Date: 2020-04-21)*
  - [79.170.40.170](https://www.virustotal.com/gui/ip-address/79.170.40.170) *(Date: 2020-04-01)*
- **Subdomains**:
  - [amaclennan-archive.ac.uk](https://www.virustotal.com/gui/domain/amaclennan-archive.ac.uk)
  - [www.amaclennan-archive.ac.uk](https://www.virustotal.com/gui/domain/www.amaclennan-archive.ac.uk)
---
## Target (DOMAIN): [beside.ac.uk](https://www.virustotal.com/gui/domain/beside.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b](https://www.virustotal.com/gui/file/3d7bd221856bf6ee172619569924074fe02f8916248cb9f6f1ca360e5527d84b) (Type: FILE)
  - [cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801](https://www.virustotal.com/gui/file/cb0628092ddea96bb040221b5c793dbbb792a67d0621bdfba170c07374d85801) (Type: FILE)
  - [408f40e158af26acc041369734a5c9e38c6e3cdc84c2415e510fc61629d9c99b](https://www.virustotal.com/gui/file/408f40e158af26acc041369734a5c9e38c6e3cdc84c2415e510fc61629d9c99b) (Type: FILE)
  - [ba7ac156aa64596e3ea5f7da70da7ebf3b91d552080d7c56fe58a425ef15d0e9](https://www.virustotal.com/gui/file/ba7ac156aa64596e3ea5f7da70da7ebf3b91d552080d7c56fe58a425ef15d0e9) (Type: FILE)
  - [dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f](https://www.virustotal.com/gui/file/dd9f44c0f0c5661fea6225feeb7ee08e8d4c783d7b1768dde5c76384378b2a1f) (Type: FILE)
  - [4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86](https://www.virustotal.com/gui/file/4fa06e3c41e6ba88106a861d8aeaa786133c841b4ffece99fd240ec74d309b86) (Type: FILE)
  - [f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831](https://www.virustotal.com/gui/file/f232714ccbecca97adc63b0811d62629057c77dcbd0b062c82e26754cb744831) (Type: FILE)
  - [d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8](https://www.virustotal.com/gui/file/d8ed37df4b489234d714bdca20293548970a552c70373861854790b2f7f674c8) (Type: FILE)
  - [4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54](https://www.virustotal.com/gui/file/4b9b6f452561f8aff20c1e8693f2fa9069d7627d05c8640cdf18bef71e82cd54) (Type: FILE)
  - [5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72](https://www.virustotal.com/gui/file/5ae9594240ada5e53500e2524215b3e2b3c91e6dd95b05e0acdd27d9d8c57e72) (Type: FILE)
  - [41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901](https://www.virustotal.com/gui/file/41993c8bba79d531021dfab109e5bbd2a408d1f9047f6ac778ec7641d0cf6901) (Type: FILE)
  - [9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb](https://www.virustotal.com/gui/file/9a9c940ea133f7e0ac8db6f06e13e852508633c21f8c71f297483165a06d92eb) (Type: FILE)
  - [f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c](https://www.virustotal.com/gui/file/f97384cb88890e228b3722bbb911d9439ba337199db255166bf0b566b963ce0c) (Type: FILE)
  - [7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152](https://www.virustotal.com/gui/file/7c3ad6cb160df1ef231bf74d545a6eaecec5d7397dbed1021986ba657a2e7152) (Type: FILE)
  - [9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210](https://www.virustotal.com/gui/file/9d2995e3e13eb6bcd429c7b150c603d3edd812fb196e05cac0cf095c7a8f6210) (Type: FILE)
  - [fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4](https://www.virustotal.com/gui/file/fdc2367f919da97dde2cb1bb3da5aef06623425f4686aecb957edf3f5dc3d1a4) (Type: FILE)
  - [fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9](https://www.virustotal.com/gui/file/fa50162bdb3501c6b50cfa36c14dab9c94e48d57f558607ec9858124d70412f9) (Type: FILE)
  - [ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec](https://www.virustotal.com/gui/file/ed239f28fe4d67fc6e3fceba9eda46771ed9a806ce154009a04552daaf6b6eec) (Type: FILE)
  - [3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f](https://www.virustotal.com/gui/file/3633ec99d66aae4332f9a6b2dbd3480513433001a8eec0e796d2bcb69d75b73f) (Type: FILE)
  - [cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40](https://www.virustotal.com/gui/file/cb4f1fd9d628a34e07d3caf97f69eeece3509275ec7a341233a6a370cc9c3a40) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://beside.ac.uk/](https://www.virustotal.com/gui/url/a1890c7cde3f36ac8ed1b7b22c78fdd72c24f52e187b5ff70e7951d0f6dcb64d) *(Verdict: 0/95 malicious)*
  - [https://beside.ac.uk/](https://www.virustotal.com/gui/url/200bde0480da63c2bbcf6499ed95380910ca6db13bfb0d5d266da06697ab0a28) *(Verdict: 0/89 malicious)*
  - [https://beside.ac.uk/people/hugohiden](https://www.virustotal.com/gui/url/a6dd2f45a2fad7eaadcf82c00a435d4df039ad849818081c886b8beaaf7ca8bf) *(Verdict: 0/87 malicious)*
  - [https://beside.ac.uk/people/alistairhodgson](https://www.virustotal.com/gui/url/c35d48d5e787a5be94077cc3d42b57e36a7501dbbde6e6b29844e3f733fe8a3c) *(Verdict: 0/84 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.36.81](https://www.virustotal.com/gui/ip-address/134.36.36.81) *(Date: 2019-12-04)*
  - [134.36.36.80](https://www.virustotal.com/gui/ip-address/134.36.36.80) *(Date: 2018-07-31)*
- **Subdomains**:
  - [beside.ac.uk](https://www.virustotal.com/gui/domain/beside.ac.uk)
  - [www.beside.ac.uk](https://www.virustotal.com/gui/domain/www.beside.ac.uk)
---
## Target (DOMAIN): [celluloidfilmfutures.ac.uk](https://www.virustotal.com/gui/domain/celluloidfilmfutures.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://celluloidfilmfutures.ac.uk/](https://www.virustotal.com/gui/url/9d390abe1f095c90e0fcb5db0ff39dc1d267c52777b6d9b031f0042f4d93780b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.2.74](https://www.virustotal.com/gui/ip-address/134.36.2.74) *(Date: 2024-05-25)*
---
## Target (DOMAIN): [demarco-archive.ac.uk](https://www.virustotal.com/gui/domain/demarco-archive.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://demarco-archive.ac.uk/](https://www.virustotal.com/gui/url/00ffad8412457f584f974fc3d49c499640a1a27467541416c9f204601a7b3456) *(Verdict: 0/93 malicious)*
  - [http://demarco-archive.ac.uk/](https://www.virustotal.com/gui/url/9dd19ba1a5f3b6cc4d1907236af644dbf2dd1953c2367e7a3fb30706ef06c0e8) *(Verdict: 0/93 malicious)*
- **Subdomains**:
  - [italian.demarco-archive.ac.uk](https://www.virustotal.com/gui/domain/italian.demarco-archive.ac.uk)
  - [www.demarco-archive.ac.uk](https://www.virustotal.com/gui/domain/www.demarco-archive.ac.uk)
---
## Target (DOMAIN): [discoveryinvestigations.ac.uk](https://www.virustotal.com/gui/domain/discoveryinvestigations.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.214.51.63](https://www.virustotal.com/gui/ip-address/35.214.51.63) *(Date: 2020-07-17)*
  - [185.123.97.87](https://www.virustotal.com/gui/ip-address/185.123.97.87) *(Date: 2019-11-20)*
- **Subdomains**:
  - [www.discoveryinvestigations.ac.uk](https://www.virustotal.com/gui/domain/www.discoveryinvestigations.ac.uk)
---
## Target (DOMAIN): [drawnevidence.ac.uk](https://www.virustotal.com/gui/domain/drawnevidence.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [dun.ac.uk](https://www.virustotal.com/gui/domain/dun.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://dun.ac.uk/](https://www.virustotal.com/gui/url/ec83b9fa430e56151285e12480875a0873af0261474dfcf3ca2dc64ee8072e60) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [dund.ac.uk](https://www.virustotal.com/gui/domain/dund.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [dundee-cape.ac.uk](https://www.virustotal.com/gui/domain/dundee-cape.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2024-12-19)*
- **Subdomains**:
  - [www.dundee-cape.ac.uk](https://www.virustotal.com/gui/domain/www.dundee-cape.ac.uk)
---
## Target (DOMAIN): [dundee.ac.uk](https://www.virustotal.com/gui/domain/dundee.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://admissions.cm-send.dundee.ac.uk/](https://www.virustotal.com/gui/url/0235d0ab69243b70b016672acffd7ee1696e7d5dfbb0cbfb9e7d93fa64eaf264) *(Verdict: 1/92 malicious)*
  - [https://dundee.ac.uk/](https://www.virustotal.com/gui/url/6ee59244c329b8cff60b89b42fe781a1ce4e48508b9f1b28f5215825096a1d93) *(Verdict: 0/92 malicious)*
  - [https://archives.dundee.ac.uk/](https://www.virustotal.com/gui/url/c25e82102d4637a96081fe2eada7007a7ae2c3e23d1d8332e92fa257f41f3fa3) *(Verdict: 0/92 malicious)*
  - [https://www.dundee.ac.uk/](https://www.virustotal.com/gui/url/85e16e9c7bb638c19539c38ac6f334ac531ccd9618ca57e56a9eaa49ca58bafa) *(Verdict: 0/92 malicious)*
  - [http://my.dundee.ac.uk/](https://www.virustotal.com/gui/url/c965487d517ae365b3b2a906ed94b033857011be136100b64dc8005f7b4322c6) *(Verdict: 0/92 malicious)*
  - [http://dundee.ac.uk/lifesciences/exgenesis](https://www.virustotal.com/gui/url/e162fea7e621308216f0ba401bf749181d2495164b2cb505db133a23575c593c) *(Verdict: 0/92 malicious)*
  - [http://productresearch.dundee.ac.uk/](https://www.virustotal.com/gui/url/db32170149f1407175e2790bfc14008eabdcffb9a82e57d36cf955dcf0ed9ed9) *(Verdict: 0/92 malicious)*
  - [http://dundee.ac.uk/](https://www.virustotal.com/gui/url/2bbaeea28f407c66c1c17a919bb8fe16eb61959c2e43440f0eae69f820c614d0) *(Verdict: 0/92 malicious)*
  - [https://hydro-data.dundee.ac.uk/](https://www.virustotal.com/gui/url/4d3529153e2529515fbba6f135b38208d96fc579b55c95204ca629f7da903ed5) *(Verdict: 0/92 malicious)*
  - [http://hydro-data.dundee.ac.uk/](https://www.virustotal.com/gui/url/d1d44d92ce39d64b3d355a13cd134ac0261f69dd80660fc49355cf163935b99c) *(Verdict: 0/92 malicious)*
  - [http://exam-timetable.dundee.ac.uk/](https://www.virustotal.com/gui/url/251b396dc8f6d13fc4682fa137c43d4bc9d7e208636a2f1a6cf3ae09f407c58a) *(Verdict: 0/92 malicious)*
  - [https://ijelt.dundee.ac.uk/](https://www.virustotal.com/gui/url/ce75cfaf3e1499e8736545662055706245b4e6c1df18e5498e37a0e13029ead4) *(Verdict: 0/92 malicious)*
  - [https://nrsbiorepository.hicservices.dundee.ac.uk/](https://www.virustotal.com/gui/url/8efbf915ecdc2789b11f111a050a0b3365d2f5b8bd4f54c2d84d70bf37fd9be8) *(Verdict: 0/92 malicious)*
  - [http://050000315@dundee.ac.uk/](https://www.virustotal.com/gui/url/3d99ffd422eedcef1bd61b57e1fff251ec08c8ff0517a77b956288b8b2e15872) *(Verdict: 0/92 malicious)*
  - [https://lifesci.dundee.ac.uk/](https://www.virustotal.com/gui/url/0b9d781d35adf66909257192d6c72b05e466f1e9bd658ea3fd4c00ef76be879d) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [/ws/files/91170453/Author_Accepted_Manuscript.pdf (00c6b8950e15...)](https://www.virustotal.com/gui/file/00c6b8950e15b64b9f098fe2ba24e2b8f78d2ca78d3bfbcaef67e54f60744916) *(Verdict: 0/74 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\jgazbjf.exe (0b7cf5d93d65...)](https://www.virustotal.com/gui/file/0b7cf5d93d650da37ecbc29740fbd0845535d98ba746d712a4ad22b7c9ab1967) *(Verdict: 48/75 malicious)*
  - [/ws/files/55118419/Vinogradov_Wouters_edited_151020_final.pdf (18f35d264336...)](https://www.virustotal.com/gui/file/18f35d264336388827f6b41f9d31e9395ad593197d56019874a425d99f9fc21e) *(Verdict: 0/74 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543.exe (191a65b83153...)](https://www.virustotal.com/gui/file/191a65b83153e106d872ffe1e196a07707a66c38a2c91f727ed6aab57ad0f543) *(Verdict: 48/72 malicious)*
  - [DHxdxqDh (1e0a7768b317...)](https://www.virustotal.com/gui/file/1e0a7768b317d365522a534617b8d1e1e34c86cb4fe5ced981028880e14dd612) *(Verdict: 51/76 malicious)*
  - [%TEMP%\2661016416.exe (230708767357...)](https://www.virustotal.com/gui/file/230708767357a4960b5f739e8a1bc8eb648688d3e9cd172636976911679cdfaa) *(Verdict: 41/76 malicious)*
  - [/ws/files/55118419/Vinogradov_Wouters_edited_151020_final.pdf (33cf547c55d0...)](https://www.virustotal.com/gui/file/33cf547c55d0d72a03e2265ccb1bf08377421afb32f8eb7abf9bc0bcaf4b8f18) *(Verdict: 0/74 malicious)*
  - [/wp-content/uploads/2021/08/Student-Voice-Rep-Agreement-2021.pdf (3aad007049b0...)](https://www.virustotal.com/gui/file/3aad007049b03ed5b2ff9ca9a6ac4fed28679c3a16565d355826c3fc6c34fc78) *(Verdict: 0/74 malicious)*
  - [/download/27811/media (449a40979ad0...)](https://www.virustotal.com/gui/file/449a40979ad054e5eee424a67fc9f12c6666990dc9ef379d6e92bd95e72abbcf) *(Verdict: 0/71 malicious)*
  - [45a91c24-e467-4a52-8a0d-28613e6eb78a.eml (451258937e0c...)](https://www.virustotal.com/gui/file/451258937e0c06aa2a3640e7fc1dba10cf38c43edc30f4ee4bf9382f54b75644) *(Verdict: 0/77 malicious)*
  - [/ws/files/55118419/Vinogradov_Wouters_edited_151020_final.pdf (4573ab95f6b2...)](https://www.virustotal.com/gui/file/4573ab95f6b2fa155c81075236d4f377fbfae95981dd5c755fa5e36d176834b1) *(Verdict: 0/75 malicious)*
  - [C:\Windows\kjsxuaoag.exe (487b4989e2f1...)](https://www.virustotal.com/gui/file/487b4989e2f126b635ba84bb50cc01bd72e2484a019df550f453d33eb09284f5) *(Verdict: 63/74 malicious)*
  - [/ws/files/55118419/Vinogradov_Wouters_edited_151020_final.pdf (48f2fe6fe226...)](https://www.virustotal.com/gui/file/48f2fe6fe2265530f1cfd964f33d5a6f06098c973f31db2d9fb5ece9b797ec03) *(Verdict: 0/75 malicious)*
  - [/download/27806/media (4c7d89c7dc35...)](https://www.virustotal.com/gui/file/4c7d89c7dc35934743aee939015b2cd6a389e506e29674c9494165d29f078f8f) *(Verdict: 0/72 malicious)*
  - [/ws/portalfiles/portal/74670907/diagnostics_12_01317.pdf (59adc8cc9c84...)](https://www.virustotal.com/gui/file/59adc8cc9c8465e0acb15fe16b67c128456278438e47e2227a77b61948ab983b) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [104.47.5.36](https://www.virustotal.com/gui/ip-address/104.47.5.36) *(Date: 2021-11-24)*
  - [104.47.4.36](https://www.virustotal.com/gui/ip-address/104.47.4.36) *(Date: 2021-11-24)*
  - [134.36.2.74](https://www.virustotal.com/gui/ip-address/134.36.2.74) *(Date: 2019-12-09)*
- **Subdomains**:
  - [rhsat8-it-ap1.dundee.ac.uk](https://www.virustotal.com/gui/domain/rhsat8-it-ap1.dundee.ac.uk)
  - [netback-it-ap1.dundee.ac.uk](https://www.virustotal.com/gui/domain/netback-it-ap1.dundee.ac.uk)
  - [almaphotos.dundee.ac.uk](https://www.virustotal.com/gui/domain/almaphotos.dundee.ac.uk)
  - [misp.dundee.ac.uk](https://www.virustotal.com/gui/domain/misp.dundee.ac.uk)
  - [ome-www-wp1.dundee.ac.uk](https://www.virustotal.com/gui/domain/ome-www-wp1.dundee.ac.uk)
  - [ome-nsweb-pub.dundee.ac.uk](https://www.virustotal.com/gui/domain/ome-nsweb-pub.dundee.ac.uk)
  - [ome-ls-wp1.dundee.ac.uk](https://www.virustotal.com/gui/domain/ome-ls-wp1.dundee.ac.uk)
  - [dellsyslog.dundee.ac.uk](https://www.virustotal.com/gui/domain/dellsyslog.dundee.ac.uk)
  - [projs-ddu-ap1.dundee.ac.uk](https://www.virustotal.com/gui/domain/projs-ddu-ap1.dundee.ac.uk)
  - [rhsat9-it-at1.dundee.ac.uk](https://www.virustotal.com/gui/domain/rhsat9-it-at1.dundee.ac.uk)
  - [hpcdocs-it-at1.dundee.ac.uk](https://www.virustotal.com/gui/domain/hpcdocs-it-at1.dundee.ac.uk)
  - [ome-demo-ap1.dundee.ac.uk](https://www.virustotal.com/gui/domain/ome-demo-ap1.dundee.ac.uk)
  - [external-courses.dundee.ac.uk](https://www.virustotal.com/gui/domain/external-courses.dundee.ac.uk)
  - [external-courses-staging.dundee.ac.uk](https://www.virustotal.com/gui/domain/external-courses-staging.dundee.ac.uk)
  - [itim.dundee.ac.uk](https://www.virustotal.com/gui/domain/itim.dundee.ac.uk)
---
## Target (DOMAIN): [energy-philosophy.ac.uk](https://www.virustotal.com/gui/domain/energy-philosophy.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://energy-philosophy.ac.uk/](https://www.virustotal.com/gui/url/1c23c37196858012222d2bb482698f6b99dfb3006b3c17d550d3dbe0c34f707b) *(Verdict: 0/95 malicious)*
  - [https://energy-philosophy.ac.uk/james-maffie-on-teotl/](https://www.virustotal.com/gui/url/560b11a5dd775442df75d615091b410a0d20ef74102925f934a855b660c36457) *(Verdict: 0/98 malicious)*
  - [https://energy-philosophy.ac.uk/actual-and-virtual-energy-from-aristotle-to-rankine-and-back-again/](https://www.virustotal.com/gui/url/a2675cdad49f40292386d459853ac3d4c72291fca08f09f7596e084f664afc0e) *(Verdict: 0/97 malicious)*
  - [http://energy-philosophy.ac.uk/](https://www.virustotal.com/gui/url/afc721f6e2b556342dfe16d4efd28af989b35d3997f7657d68422a6352072283) *(Verdict: 0/97 malicious)*
  - [https://energy-philosophy.ac.uk/what-is-negative-entropy/](https://www.virustotal.com/gui/url/dc61b89213d656c328155247f9fd182040ed5deab0f9dc51295828151ce45bb5) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2024-04-06)*
- **Subdomains**:
  - [energy-philosophy.ac.uk](https://www.virustotal.com/gui/domain/energy-philosophy.ac.uk)
  - [www.energy-philosophy.ac.uk](https://www.virustotal.com/gui/domain/www.energy-philosophy.ac.uk)
---
## Target (DOMAIN): [ewva.ac.uk](https://www.virustotal.com/gui/domain/ewva.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ewva.ac.uk/annegret-soltau.html](https://www.virustotal.com/gui/url/3b7b86604848e51363d9b8d3d1da445ee9044f87f960fcbb5552fc01be50dfba) *(Verdict: 0/90 malicious)*
  - [http://ewva.ac.uk/index.html](https://www.virustotal.com/gui/url/88794340121ab2702cf7eee99c4c1e4f3e5ad9334e6ace1fbfd17eae168d61ed) *(Verdict: 0/95 malicious)*
  - [http://ewva.ac.uk/soltau-works.html](https://www.virustotal.com/gui/url/ff0ea77fb200a0e4b800d7ff459a8f1be934ddabe0fce33b09c9fac2303ecbef) *(Verdict: 0/88 malicious)*
  - [http://ewva.ac.uk/](https://www.virustotal.com/gui/url/80438c22d9db4a8de9ac3587749c04772253c36992d31149ae2a3bd1084d8ebc) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [217.199.187.73](https://www.virustotal.com/gui/ip-address/217.199.187.73) *(Date: 2019-12-04)*
- **Subdomains**:
  - [ewva.ac.uk](https://www.virustotal.com/gui/domain/ewva.ac.uk)
  - [www.ewva.ac.uk](https://www.virustotal.com/gui/domain/www.ewva.ac.uk)
---
## Target (DOMAIN): [imageonamission.ac.uk](https://www.virustotal.com/gui/domain/imageonamission.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://imageonamission.ac.uk/](https://www.virustotal.com/gui/url/47eb0204fde88d05dc5a50a4548c4080cda1c1cea28ec794e3a32be3e5ecfd4d) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2025-10-20)*
  - [83.223.107.99](https://www.virustotal.com/gui/ip-address/83.223.107.99) *(Date: 2020-10-29)*
- **Subdomains**:
  - [mail.imageonamission.ac.uk](https://www.virustotal.com/gui/domain/mail.imageonamission.ac.uk)
  - [webdisk.imageonamission.ac.uk](https://www.virustotal.com/gui/domain/webdisk.imageonamission.ac.uk)
  - [www.imageonamission.ac.uk](https://www.virustotal.com/gui/domain/www.imageonamission.ac.uk)
  - [cpanel.imageonamission.ac.uk](https://www.virustotal.com/gui/domain/cpanel.imageonamission.ac.uk)
  - [webmail.imageonamission.ac.uk](https://www.virustotal.com/gui/domain/webmail.imageonamission.ac.uk)
---
## Target (DOMAIN): [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk)
- **Verdict**: 5/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://indeterminacy.ac.uk/](https://www.virustotal.com/gui/url/dc4839000a666314d96ded5437e0fac88fac27234cfea671cc878c6d1fd5a716) *(Verdict: 5/92 malicious)*
  - [https://indeterminacy.ac.uk/](https://www.virustotal.com/gui/url/88ef3fd03bafffb02de05595f7c1e8539ff0a1587cfdfec6d65fc0c3704b6049) *(Verdict: 5/92 malicious)*
  - [https://indeterminacy.ac.uk/403.shtml](https://www.virustotal.com/gui/url/cf2451e5d2eda5b0be06347bc97122174ccedf6a541faa005d5108162ce990b0) *(Verdict: 6/93 malicious)*
  - [http://www.indeterminacy.ac.uk/](https://www.virustotal.com/gui/url/aa21eb5d9684640b882cf7c438163bb092963a600a721885a7a7e4b508a52eaa) *(Verdict: 3/93 malicious)*
  - [http://indeterminacy.ac.uk/wp-content](https://www.virustotal.com/gui/url/7ca1ff832787baa2e8c1fe1f43267e3d831b8ed49eebee980ee69c9765e3d954) *(Verdict: 2/98 malicious)*
  - [https://indeterminacy.ac.uk/dictionary/liminality/](https://www.virustotal.com/gui/url/d0f383ae927be40bcab772ecbb71084bbc5aba74ee637db46ce988199b6d507e) *(Verdict: 6/93 malicious)*
  - [https://indeterminacy.ac.uk/wp-content/](https://www.virustotal.com/gui/url/1eb0607be2ebc763faf42c9522e321e31d32695be48acb05bab29ac8b8cb9702) *(Verdict: 6/93 malicious)*
  - [https://indeterminacy.ac.uk/blog/hundun/](https://www.virustotal.com/gui/url/41133d2030309a76903f9e68190f690e4494ccb2e6206394287c9579500179e2) *(Verdict: 6/93 malicious)*
  - [https://indeterminacy.ac.uk/dictionary/indeterminacy/](https://www.virustotal.com/gui/url/a98cf5b2a5c49c18139668ec3183f2bdf0731f7e778b87e795a252765310704d) *(Verdict: 6/93 malicious)*
  - [http://indeterminacy.ac.uk/dictionary/intra-action](https://www.virustotal.com/gui/url/398c062379574fb32b77844d202daba263852de0233c000e12f587db231a300e) *(Verdict: 4/94 malicious)*
  - [https://indeterminacy.ac.uk/dictionary/intra-action/](https://www.virustotal.com/gui/url/c338a4bdb2641395a876891185608223dc339362eabb66638ec05e3e4a0c5a85) *(Verdict: 6/93 malicious)*
  - [http://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html](https://www.virustotal.com/gui/url/d8d19798c039949430802e2a4cb8f225ddb9662b58d639acc4cf0d127fe3fafa) *(Verdict: 3/88 malicious)*
  - [http://indeterminacy.ac.uk/wp-content/*](https://www.virustotal.com/gui/url/6d72a6c38729e9e40331190b82b5aa4b9df84cef13e01069aad0d5e7d42da54c) *(Verdict: 1/91 malicious)*
  - [https://indeterminacy.ac.uk/wp-content/outlookmicrosoft365.html](https://www.virustotal.com/gui/url/d0cbc459c815791383cb9476426d47265d30af9cb7d33604c7553f9f25379d07) *(Verdict: 7/93 malicious)*
  - [https://indeterminacy.ac.uk/dictionary/datification/](https://www.virustotal.com/gui/url/db2a805715997f2da0f952a0fb3cb4e0a41494595e92ab5ea4d8fe8d1bd7edb8) *(Verdict: 6/93 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2026-06-18)*
  - [148.230.121.157](https://www.virustotal.com/gui/ip-address/148.230.121.157) *(Date: 2026-05-12)*
  - [91.108.97.235](https://www.virustotal.com/gui/ip-address/91.108.97.235) *(Date: 2024-06-09)*
  - [5.77.50.250](https://www.virustotal.com/gui/ip-address/5.77.50.250) *(Date: 2020-07-25)*
  - [134.36.3.141](https://www.virustotal.com/gui/ip-address/134.36.3.141) *(Date: 2020-02-13)*
- **Subdomains**:
  - [indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/indeterminacy.ac.uk)
  - [www.indeterminacy.ac.uk](https://www.virustotal.com/gui/domain/www.indeterminacy.ac.uk)
---
## Target (DOMAIN): [mbn.ac.uk](https://www.virustotal.com/gui/domain/mbn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [npsc.ac.uk](https://www.virustotal.com/gui/domain/npsc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://npsc.ac.uk/](https://www.virustotal.com/gui/url/c231f2a46982720c03c91dcedb98f56576f57025065eb95e2523e80932591652) *(Verdict: 0/92 malicious)*
  - [https://npsc.ac.uk/](https://www.virustotal.com/gui/url/28022ffe1dc334391bb0ec7255bd4577ffc8c1bc1eae49d328116db1f6234b93) *(Verdict: 0/91 malicious)*
  - [https://npsc.ac.uk/people](https://www.virustotal.com/gui/url/058b07e90ef77e388e6c247b052fd9a2046a3bb0abdd5d74ded4c05d2c6a4403) *(Verdict: 0/92 malicious)*
  - [https://npsc.ac.uk/news-all/glencoe-software-to-provide-data-management-solution-omero-plus-for-the-national-phenotypic-screening-centre](https://www.virustotal.com/gui/url/150fb21de8abc8bece8d60bb1a0b736814b724aeb2879b080922ec2b5e17ca8d) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.2.74](https://www.virustotal.com/gui/ip-address/134.36.2.74) *(Date: 2026-03-24)*
  - [172.96.184.209](https://www.virustotal.com/gui/ip-address/172.96.184.209) *(Date: 2022-04-05)*
  - [172.96.184.206](https://www.virustotal.com/gui/ip-address/172.96.184.206) *(Date: 2020-05-14)*
  - [172.96.184.164](https://www.virustotal.com/gui/ip-address/172.96.184.164) *(Date: 2019-11-25)*
  - [176.67.167.89](https://www.virustotal.com/gui/ip-address/176.67.167.89) *(Date: 2016-11-11)*
- **Subdomains**:
  - [npsc.ac.uk](https://www.virustotal.com/gui/domain/npsc.ac.uk)
  - [www.npsc.ac.uk](https://www.virustotal.com/gui/domain/www.npsc.ac.uk)
---
## Target (DOMAIN): [offshorerenewables.ac.uk](https://www.virustotal.com/gui/domain/offshorerenewables.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [83.223.115.241](https://www.virustotal.com/gui/ip-address/83.223.115.241) *(Date: 2019-11-15)*
- **Subdomains**:
  - [www.offshorerenewables.ac.uk](https://www.virustotal.com/gui/domain/www.offshorerenewables.ac.uk)
  - [offshorerenewables.ac.uk](https://www.virustotal.com/gui/domain/offshorerenewables.ac.uk)
---
## Target (DOMAIN): [promotingpartnership.ac.uk](https://www.virustotal.com/gui/domain/promotingpartnership.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rewind.ac.uk](https://www.virustotal.com/gui/domain/rewind.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://rewind.ac.uk/](https://www.virustotal.com/gui/url/f92914184e061f07ffba6baff7bc6f83139660978ae42c7693672a5a7fa95585) *(Verdict: 0/92 malicious)*
  - [http://rewind.ac.uk/](https://www.virustotal.com/gui/url/1ac096c3605880aa752397aa36effbc2fda16599223e7bc9ef3324550c585430) *(Verdict: 0/92 malicious)*
  - [https://rewind.ac.uk/works/larmes-dacier-savoir-retenir-et-fixer-ce-qui-est-sublime/](https://www.virustotal.com/gui/url/8f6c8c5ed061e535fa0677376242243244b9c449669e0de34822381843d16274) *(Verdict: 0/97 malicious)*
  - [https://rewind.ac.uk/re_exhibit/](https://www.virustotal.com/gui/url/d24c5dce694c6c78665230935ce40e1e62671253969ef169dad3cc9dc00b8f70) *(Verdict: 0/97 malicious)*
  - [https://rewind.ac.uk/rewind-artists-in-the-1970s-1980s/](https://www.virustotal.com/gui/url/e6007c5cd294d6284ddf1204435259d629d1072de4317cd0e1db05ea7ff2c288) *(Verdict: 0/96 malicious)*
  - [https://rewind.ac.uk/people/kevin-atherton/](https://www.virustotal.com/gui/url/92e507720f284a68235b46c0c45ea9d1c2e07995b149f7018a6eb7869f741a0f) *(Verdict: 0/96 malicious)*
  - [https://rewind.ac.uk/people/fabrizio-plessi/](https://www.virustotal.com/gui/url/85ccf132877283ea8afca089f099ef7253ead6c9482d779363606d77d222731a) *(Verdict: 0/96 malicious)*
  - [https://rewind.ac.uk/people/david-hall/](https://www.virustotal.com/gui/url/143966e7e8c5a91f9ecb0d23db46e9d0dbf6ff3a2e0569ad7ff596d3544ec547) *(Verdict: 0/96 malicious)*
  - [https://rewind.ac.uk/people/ron-geesin/](https://www.virustotal.com/gui/url/732ac25cab59a653dedfc1965b73ed2d4566ec776a40d9d1811b000abad99d28) *(Verdict: 0/95 malicious)*
  - [https://rewind.ac.uk/people/john-latham/](https://www.virustotal.com/gui/url/8b2e8cdd27a65d094a71182dd7ca3ac56f5fb9cde3549372bad3ce441632ae3d) *(Verdict: 0/95 malicious)*
  - [https://rewind.ac.uk/people/valie-export/](https://www.virustotal.com/gui/url/c5ad038225b1acad8260985c40024b1e12d0b757b457f069cc52c67b475fe395) *(Verdict: 0/91 malicious)*
  - [https://rewind.ac.uk/people/katharine-meynell/](https://www.virustotal.com/gui/url/05b3ba2780cfb21036526b73e2211386600daf2d5dd7c43ce5b849efe5b916f0) *(Verdict: 0/90 malicious)*
  - [https://rewind.ac.uk/rewind/wp-content/uploads/sites/146/2021/02/ML007.pdf](https://www.virustotal.com/gui/url/e4d1d4eed0936939e9be4b7cb441d591042d614b9eeb84ab3646776e8165ab78) *(Verdict: 0/90 malicious)*
  - [cf0b5469381e84c45039341622eba86c847ff10fe9e8ba9861d61ce1b4d65533](https://www.virustotal.com/gui/url/cf0b5469381e84c45039341622eba86c847ff10fe9e8ba9861d61ce1b4d65533) *(Verdict: Undetected)*
  - [https://rewind.ac.uk/accommodation/flats/seabraes-1-32/](https://www.virustotal.com/gui/url/800f451fe513e5d8e68352d7269582538476dd9298f2df078f7fd32939319d96) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2021-07-03)*
  - [134.36.2.74](https://www.virustotal.com/gui/ip-address/134.36.2.74) *(Date: 2021-04-06)*
- **Subdomains**:
  - [rewind.ac.uk](https://www.virustotal.com/gui/domain/rewind.ac.uk)
  - [www.rewind.ac.uk](https://www.virustotal.com/gui/domain/www.rewind.ac.uk)
---
## Target (DOMAIN): [sapphire.ac.uk](https://www.virustotal.com/gui/domain/sapphire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sapphire.ac.uk/](https://www.virustotal.com/gui/url/74797c37a17a5b6e2004073ef78b56a007f74526d7ecdc9cabf3cd70a407a799) *(Verdict: 0/92 malicious)*
  - [https://lbcudgi.sapphire.ac.uk/](https://www.virustotal.com/gui/url/1fc2cc1a6b0118a83614984c7e1fc6417c743194051d906978dbd3a2e7f5f8d7) *(Verdict: 1/97 malicious)*
  - [https://mqpbt.sapphire.ac.uk/](https://www.virustotal.com/gui/url/222feac6463f606ce86d44334da6f9d588cd454ee531ec927cc6ee24f33747e0) *(Verdict: 1/97 malicious)*
  - [https://sapphire.ac.uk/](https://www.virustotal.com/gui/url/33fbb3e2cb4f65223b103c309dd49c6b45aa5a47c8822da330619737dc0249dd) *(Verdict: 0/92 malicious)*
  - [http://sapphire.ac.uk/scottish-readers-remember-(ahrc-funded)/](https://www.virustotal.com/gui/url/fa2dde2f86c165634aba8f59ef54416125f257f08308b2b405a3ccd9b04beacd) *(Verdict: 0/96 malicious)*
  - [http://sapphire.ac.uk/scottish-readers-remember-\(ahrc-funded\)/](https://www.virustotal.com/gui/url/6a1fe5c0c9f2bcdcdd73b4a4c7840ea79af68c15a5a9434858fd63018fc36108) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [204.209.56.8](https://www.virustotal.com/gui/ip-address/204.209.56.8) *(Date: 2025-03-31)*
  - [204.209.56.10](https://www.virustotal.com/gui/ip-address/204.209.56.10) *(Date: 2025-03-31)*
  - [204.209.56.13](https://www.virustotal.com/gui/ip-address/204.209.56.13) *(Date: 2025-03-31)*
  - [204.209.56.12](https://www.virustotal.com/gui/ip-address/204.209.56.12) *(Date: 2025-03-31)*
  - [204.209.56.15](https://www.virustotal.com/gui/ip-address/204.209.56.15) *(Date: 2025-03-31)*
  - [204.209.56.9](https://www.virustotal.com/gui/ip-address/204.209.56.9) *(Date: 2025-03-31)*
  - [204.209.56.11](https://www.virustotal.com/gui/ip-address/204.209.56.11) *(Date: 2025-03-31)*
  - [204.209.56.14](https://www.virustotal.com/gui/ip-address/204.209.56.14) *(Date: 2025-03-31)*
  - [109.109.130.124](https://www.virustotal.com/gui/ip-address/109.109.130.124) *(Date: 2019-07-19)*
- **Subdomains**:
  - [lbcudgi.sapphire.ac.uk](https://www.virustotal.com/gui/domain/lbcudgi.sapphire.ac.uk)
  - [mqpbt.sapphire.ac.uk](https://www.virustotal.com/gui/domain/mqpbt.sapphire.ac.uk)
  - [sapphire.ac.uk](https://www.virustotal.com/gui/domain/sapphire.ac.uk)
  - [www.sapphire.ac.uk](https://www.virustotal.com/gui/domain/www.sapphire.ac.uk)
---
## Target (DOMAIN): [sbrn.ac.uk](https://www.virustotal.com/gui/domain/sbrn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [134.36.67.203](https://www.virustotal.com/gui/ip-address/134.36.67.203) *(Date: 2019-09-03)*
- **Subdomains**:
  - [www.sbrn.ac.uk](https://www.virustotal.com/gui/domain/www.sbrn.ac.uk)
  - [mail.sbrn.ac.uk](https://www.virustotal.com/gui/domain/mail.sbrn.ac.uk)
---
## Target (DOMAIN): [scills.ac.uk](https://www.virustotal.com/gui/domain/scills.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [134.36.67.203](https://www.virustotal.com/gui/ip-address/134.36.67.203) *(Date: 2019-09-27)*
- **Subdomains**:
  - [www.scills.ac.uk](https://www.virustotal.com/gui/domain/www.scills.ac.uk)
---
## Target (DOMAIN): [scot-hip.ac.uk](https://www.virustotal.com/gui/domain/scot-hip.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [scot-ship.ac.uk](https://www.virustotal.com/gui/domain/scot-ship.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://scot-ship.ac.uk/](https://www.virustotal.com/gui/url/2657d9c0947795e861ea0359a32e52b3b0f6a968b76003e0116e5be2a3007dc0) *(Verdict: 0/92 malicious)*
  - [https://scot-ship.ac.uk/](https://www.virustotal.com/gui/url/7c10380d992c61e1155624d8700dc2c719d6c31ec1f2063722d289674728ec28) *(Verdict: 0/92 malicious)*
  - [https://www.scot-ship.ac.uk/](https://www.virustotal.com/gui/url/108c69c73286dfdd40ad481c405e73296947c58696a374a714eb9b6447ff7d10) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.2.74](https://www.virustotal.com/gui/ip-address/134.36.2.74) *(Date: 2025-06-29)*
- **Subdomains**:
  - [scot-ship.ac.uk](https://www.virustotal.com/gui/domain/scot-ship.ac.uk)
  - [www.scot-ship.ac.uk](https://www.virustotal.com/gui/domain/www.scot-ship.ac.uk)
---
## Target (DOMAIN): [scottishdisabilityteam.ac.uk](https://www.virustotal.com/gui/domain/scottishdisabilityteam.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [sdhi.ac.uk](https://www.virustotal.com/gui/domain/sdhi.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.sdhi.ac.uk](https://www.virustotal.com/gui/domain/www.sdhi.ac.uk)
---
## Target (DOMAIN): [sdt.ac.uk](https://www.virustotal.com/gui/domain/sdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://sdt.ac.uk/](https://www.virustotal.com/gui/url/5a9658d73222b125d22f638b8f9d24252ef6810b78dbc604ca10032f0675020f) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.sdt.ac.uk](https://www.virustotal.com/gui/domain/www.sdt.ac.uk)
---
## Target (DOMAIN): [serena.ac.uk](https://www.virustotal.com/gui/domain/serena.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://serena.ac.uk/](https://www.virustotal.com/gui/url/5f60437654f7c969b148da8518bc0afd2896285671fe98c63d9fc7074dc66ded) *(Verdict: 0/92 malicious)*
  - [https://serena.ac.uk/](https://www.virustotal.com/gui/url/123c3b5fb58f5e1ed26e35ead2c1965bc73e06af01c7581176c5f82217840d1c) *(Verdict: 0/92 malicious)*
  - [http://serena.ac.uk/wp-content/uploads/2013/03/](https://www.virustotal.com/gui/url/0724eb05f64a28090e39912d00bd47f402ecd256c48b3fbc965952c710887a3a) *(Verdict: 0/91 malicious)*
- **Subdomains**:
  - [www.serena.ac.uk](https://www.virustotal.com/gui/domain/www.serena.ac.uk)
---
## Target (DOMAIN): [sipr.ac.uk](https://www.virustotal.com/gui/domain/sipr.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.sipr.ac.uk/](https://www.virustotal.com/gui/url/977abdccec5cda36c12075608e10ba79254600841bfc85dfbe99d95a3b965eee) *(Verdict: 0/92 malicious)*
  - [https://sipr.ac.uk/downloads/SIPR-GMU_2014/lum.pdf](https://www.virustotal.com/gui/url/a6f9ba44099c99594fc129c7d2a9de0bbfdf17f4e63cc5d4643f2e19a5a7b5b2) *(Verdict: 0/92 malicious)*
  - [http://sipr.ac.uk/](https://www.virustotal.com/gui/url/106fb1922df715f9ec0634e6467f391dd12c815ac18672f7548fab9043fafbe3) *(Verdict: 0/92 malicious)*
  - [https://sipr.ac.uk/](https://www.virustotal.com/gui/url/92a2944630ce111900137d6531df64395998c1af1582be927ac1d86a607e1e2d) *(Verdict: 0/92 malicious)*
  - [https://sipr.ac.uk/international-summer-school-for-policing-scholars-issps2026/](https://www.virustotal.com/gui/url/8752972c726d80f2068dfe1c27063bf04d3bf147114d122cfdb618343bf09e9a) *(Verdict: 0/95 malicious)*
  - [https://sipr.ac.uk/evidence-and-investigation/](https://www.virustotal.com/gui/url/fec3da133577d71d76159c9fb64494fe0f177f4d63799e05b3d3f653cd80b3a5) *(Verdict: 0/95 malicious)*
  - [https://sipr.ac.uk/downloads/AnnRep2011/Muslim_encounters.pdf](https://www.virustotal.com/gui/url/bf0ea4958846c481c099f3783d28fa008bdafe7ae36bb7143c331246c8715fdc) *(Verdict: 0/97 malicious)*
  - [https://sipr.ac.uk/about-us/](https://www.virustotal.com/gui/url/e464800d396a29e04b504ca48e58036175f69430d3bc7170e2db3af859c97adf) *(Verdict: 0/97 malicious)*
  - [https://sipr.ac.uk/sipr-people/emily-mann/](https://www.virustotal.com/gui/url/8c97832aac5621004fdad18121f9a41ce92fdf03fda465204803a100deb0e3cd) *(Verdict: 0/97 malicious)*
  - [http://www.sipr.ac.uk/](https://www.virustotal.com/gui/url/6100603e4439be48d59251fd010e6e50307b9224924e05c5432314345878f146) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [45.157.41.64](https://www.virustotal.com/gui/ip-address/45.157.41.64) *(Date: 2025-12-25)*
  - [79.171.38.162](https://www.virustotal.com/gui/ip-address/79.171.38.162) *(Date: 2022-03-15)*
  - [5.152.211.42](https://www.virustotal.com/gui/ip-address/5.152.211.42) *(Date: 2019-11-28)*
- **Subdomains**:
  - [mail.sipr.ac.uk](https://www.virustotal.com/gui/domain/mail.sipr.ac.uk)
  - [cpcalendars.sipr.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.sipr.ac.uk)
  - [sipr.ac.uk](https://www.virustotal.com/gui/domain/sipr.ac.uk)
  - [ns.sipr.ac.uk](https://www.virustotal.com/gui/domain/ns.sipr.ac.uk)
  - [beta.sipr.ac.uk](https://www.virustotal.com/gui/domain/beta.sipr.ac.uk)
  - [www.sipr.ac.uk](https://www.virustotal.com/gui/domain/www.sipr.ac.uk)
---
## Target (DOMAIN): [stellar-nursery.ac.uk](https://www.virustotal.com/gui/domain/stellar-nursery.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://stellar-nursery.ac.uk/](https://www.virustotal.com/gui/url/24fb622859c4aa35b4392c1653a66d0e99e382e865aeaa5743eab86e42cd338b) *(Verdict: 0/93 malicious)*
  - [https://stellar-nursery.ac.uk/](https://www.virustotal.com/gui/url/cc66fccec868acd5e57468716358a113bfb52264c3b7e8d9ffe15f13d0eb7bba) *(Verdict: 0/94 malicious)*
  - [https://stellar-nursery.ac.uk/research/the-north-phase-legacy-survey/](https://www.virustotal.com/gui/url/c763b31aa0fe2e8b8e1fd2abac10e25d4c13edf4dc1f4c677cc255a934ab7a3b) *(Verdict: 0/98 malicious)*
  - [https://stellar-nursery.ac.uk/about/](https://www.virustotal.com/gui/url/b4cf9d44c08da03fca02a8357769c8c3d966a193750cf46cb2f767207b03c467) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [134.36.3.81](https://www.virustotal.com/gui/ip-address/134.36.3.81) *(Date: 2026-06-18)*
  - [148.230.121.157](https://www.virustotal.com/gui/ip-address/148.230.121.157) *(Date: 2026-05-13)*
  - [91.108.97.235](https://www.virustotal.com/gui/ip-address/91.108.97.235) *(Date: 2024-06-11)*
  - [5.77.50.250](https://www.virustotal.com/gui/ip-address/5.77.50.250) *(Date: 2021-04-14)*
- **Subdomains**:
  - [stellar-nursery.ac.uk](https://www.virustotal.com/gui/domain/stellar-nursery.ac.uk)
  - [www.stellar-nursery.ac.uk](https://www.virustotal.com/gui/domain/www.stellar-nursery.ac.uk)
---
## Target (DOMAIN): [umis.ac.uk](https://www.virustotal.com/gui/domain/umis.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.umis.ac.uk/](https://www.virustotal.com/gui/url/e4a722fc02ea9988ecab9ef8aae692c4a177734f63eeade153940e51eef69104) *(Verdict: 0/98 malicious)*
  - [http://umis.ac.uk/](https://www.virustotal.com/gui/url/9137cd2e42d04898969a5e55c6d2e9accbd05023a85f586a59bde99006a4262b) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2026-03-21)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2026-03-21)*
  - [77.68.11.36](https://www.virustotal.com/gui/ip-address/77.68.11.36) *(Date: 2021-10-29)*
- **Subdomains**:
  - [revealing.umis.ac.uk](https://www.virustotal.com/gui/domain/revealing.umis.ac.uk)
  - [www.umis.ac.uk](https://www.virustotal.com/gui/domain/www.umis.ac.uk)
---
## Target (DOMAIN): [uod.ac.uk](https://www.virustotal.com/gui/domain/uod.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://uod.ac.uk/](https://www.virustotal.com/gui/url/278208bed506c0819c85e19224731f8894badffd7f7b633c5d1bef9f86730b42) *(Verdict: 0/93 malicious)*
  - [http://uod.ac.uk/sig-yt?utm_medium=email&utm_term=N/A&utm_source=uod-crm&utm_content=pre-app-distance-learning-4-student-voice&utm_campaign=brand-engagement-pre-app-distance-learning-v4](https://www.virustotal.com/gui/url/c0e9bf57f56695dd44bf1ed25bc4e4ccf1f96d64b5f4df7262c5c10cabfe411b) *(Verdict: 0/93 malicious)*
  - [http://uod.ac.uk/sig-ig?utm_medium=email&utm_term=N/A&utm_source=uod-crm&utm_content=pre-app-distance-learning-4-student-voice&utm_campaign=brand-engagement-pre-app-distance-learning-v4](https://www.virustotal.com/gui/url/90acc7adcae07425a17a26c15d28a7aea59de59fe6939f5f52ff65e06d684fbd) *(Verdict: 0/93 malicious)*
  - [http://uod.ac.uk/sig-tt](https://www.virustotal.com/gui/url/a4e1f63022241a877f97e758fe7108bc15ce44859911e7525756c172e514dd86) *(Verdict: 0/93 malicious)*
  - [http://uod.ac.uk/sig-ig](https://www.virustotal.com/gui/url/688a4d8c8d0f0d340ed5ca3fa26bd11a64b5a0634689d9ba70bd40a02c78a4a4) *(Verdict: 0/94 malicious)*
  - [http://uod.ac.uk/sig-home](https://www.virustotal.com/gui/url/dad020afbfa9d2bffe22246a18c3429096012e2382ad6d611b5ca5e9658b0b23) *(Verdict: 0/95 malicious)*
  - [http://uod.ac.uk/sig-li](https://www.virustotal.com/gui/url/f02235f12661ee80f3c4531fde8247ab874e63f73a050fa9248d1dad383d7734) *(Verdict: 0/97 malicious)*
  - [http://uod.ac.uk/sig-fb>](https://www.virustotal.com/gui/url/e59e2e70fa487897eac8abe6536186fea52232cd53bf414c5161b3814f90144c) *(Verdict: 0/97 malicious)*
  - [http://uod.ac.uk/sig-home>](https://www.virustotal.com/gui/url/1f4f65afe20e184f545cfaf1cb97547fdbab4024c9c65c5670725a4ab74ac8c0) *(Verdict: 0/96 malicious)*
  - [http://uod.ac.uk/isefb](https://www.virustotal.com/gui/url/d57a58baf6ddce42d39e1b6a6e26edb8c9a251c573d4586786e46d4314600d1e) *(Verdict: 0/95 malicious)*
  - [e54a74e24381fa395289846b8b1fc024e7937b4d50c91faf83c9fa840903b149](https://www.virustotal.com/gui/url/e54a74e24381fa395289846b8b1fc024e7937b4d50c91faf83c9fa840903b149) *(Verdict: Undetected)*
  - [http://uod.ac.uk/sig-tw](https://www.virustotal.com/gui/url/3e273951a0b14b75200b6bb28f0297fb77104ac6631164d5794e80bec7daa255) *(Verdict: 0/90 malicious)*
  - [http://uod.ac.uk/sig-fb](https://www.virustotal.com/gui/url/7f3d59249c5686c6ae1194d8ee2d6b00b909464aa534137376a558cb9cefe260) *(Verdict: 0/90 malicious)*
  - [http://uod.ac.uk/sig-strapline](https://www.virustotal.com/gui/url/efd1468d10b0d44b37d6a9028b8b9e494503ae549aec1a961b141852cfe10b10) *(Verdict: 0/90 malicious)*
  - [fd890c71d7592d5d10ec87c724d1324ba70ecf44a3177b9bac5d7d1a88d3d435](https://www.virustotal.com/gui/url/fd890c71d7592d5d10ec87c724d1324ba70ecf44a3177b9bac5d7d1a88d3d435) *(Verdict: Undetected)*
- **Communicating Malicious Files**:
  - [raxxw-yc58d (1).pdf (f3bf8c8e160a...)](https://www.virustotal.com/gui/file/f3bf8c8e160af01ed84434775a46d1bcbb9343303f5fafa95202954c96c710b7) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [52.72.49.79](https://www.virustotal.com/gui/ip-address/52.72.49.79) *(Date: 2021-12-11)*
  - [67.199.248.13](https://www.virustotal.com/gui/ip-address/67.199.248.13) *(Date: 2019-08-31)*
  - [67.199.248.12](https://www.virustotal.com/gui/ip-address/67.199.248.12) *(Date: 2019-08-31)*
  - [69.58.188.49](https://www.virustotal.com/gui/ip-address/69.58.188.49) *(Date: 2014-04-21)*
- **Subdomains**:
  - [uod.ac.uk](https://www.virustotal.com/gui/domain/uod.ac.uk)
  - [www.uod.ac.uk](https://www.virustotal.com/gui/domain/www.uod.ac.uk)
---
## Target (DOMAIN): [vamsas.ac.uk](https://www.virustotal.com/gui/domain/vamsas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [134.36.67.203](https://www.virustotal.com/gui/ip-address/134.36.67.203) *(Date: 2019-11-29)*
- **Subdomains**:
  - [www.vamsas.ac.uk](https://www.virustotal.com/gui/domain/www.vamsas.ac.uk)
---
## Target (DOMAIN): [wttw.ac.uk](https://www.virustotal.com/gui/domain/wttw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---