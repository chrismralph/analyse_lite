# GTI Analysis Report
Generated on: 2026-07-31 12:56:15


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

A comprehensive threat intelligence review was conducted on the target domain **[cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)**. Based on multi-engine telemetry collected on July 31, 2026, the primary domain is assessed as **UNDETECTED** with an overall threat severity score of **NONE** (0 out of 91 security vendors flagged the domain as malicious). 

The target infrastructure corresponds to an educational institution operating a standard WordPress Content Management System (CMS). Analysis of linked assets, host resolutions, and associated URLs indicates typical organizational activity (including donation web portals, course offerings, and academic PDF downloads). 

However, pivot analysis reveals 20 correlated web files/assets that share an identical **Favicon hash** with the target domain. While no active malicious campaigns or known threat actors are directly associated with this domain in the current dataset, shared web assets present potential risks related to brand impersonation, template cloning, or typosquatting. Continuous monitoring of these correlated assets and domain hosting resolutions is advised.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No known advanced persistent threat (APT) groups, cybercrime syndicates, or specific Threat Actors were explicitly linked to **[cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)** or its associated subdomains.

### Campaign Analysis
No active malicious campaigns were identified targeting or leveraging this domain infrastructure. The presence of correlated lookalike assets sharing the same favicon hash warrants tracking to preempt potential phishing or brand abuse campaigns leveraging cloned academic web templates.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Brand & Favicon Monitoring**: Implement regular automated scans for external web servers using the identical favicon hash to identify unauthorized site cloning or typosquatting domains.
2. **CMS Security Hardening**: Maintain standard WordPress security hygiene on **[cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)** (e.g., updating plugins, securing `/wp-content/uploads/` directory execution permissions).
3. **DNS & Hosting Telemetry**: Continuously audit historical and active IP resolution shifts to detect potential DNS hijacking or unauthorized infrastructure changes.

### YARA Detection Rule
The following YARA rule is designed to detect web asset artifacts associated with the domain and its asset structures in network traffic or cached storage:

```yara
rule WebAsset_CambridgeMuslimCollege_Domain
{
    meta:
        description = "Detects web traffic and local cache assets referencing cambridgemuslimcollege.ac.uk"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"

    strings:
        $domain = "cambridgemuslimcollege.ac.uk" ascii wide nocase
        $wp_path = "wp-content/uploads" ascii wide nocase
        $pdf_asset = "CMCPapers4-Daqiq-al-Kalam.pdf" ascii wide nocase

    condition:
        $domain and ($wp_path or $pdf_asset)
}
```

### Network Blocklist Candidates
*Note: Because all vendor verdicts returned 0 detections across the current dataset, active blocking is **not recommended** to avoid operational disruption. The following network IOCs are recommended for **monitoring/logging watchlists only**.*

* **Domains**:
  * **[cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)**
  * **[www.cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/www.cambridgemuslimcollege.ac.uk)**

* **IP Resolutions**:
  * **[165.232.46.86](https://www.virustotal.com/gui/ip-address/165.232.46.86)**
  * **[151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10)**
  * **[185.119.173.47](https://www.virustotal.com/gui/ip-address/185.119.173.47)**

---

## IV. Key Threats Identified

### Critical & High Severity Threats
* **None Identified**: No malicious executables, C2 beacons, ransomware payloads, or compromised scripts were detected.

### Medium & Low Severity Threats / Correlated Lookalike Assets
The intelligence dataset identifies 20 distinct file hashes that share the exact favicon hash with the target site. These files represent web icon assets, cached site pages, or potential lookalike templates:

* **Correlated Favicon Hash Files**:
  * **[eec1ff95c8e553c0e7d2f37c0c304046259db49dc5ff2e5936ccf80432546deb](https://www.virustotal.com/gui/file/eec1ff95c8e553c0e7d2f37c0c304046259db49dc5ff2e5936ccf80432546deb)**
  * **[849ca4374f6e3b61b23c0c9b120af37d09bef76d6754edd1781152d689293711](https://www.virustotal.com/gui/file/849ca4374f6e3b61b23c0c9b120af37d09bef76d6754edd1781152d689293711)**
  * **[55368e67e979fbc11ea31bd88973910e565e02b3e408505e34c0daa7530fd97c](https://www.virustotal.com/gui/file/55368e67e979fbc11ea31bd88973910e565e02b3e408505e34c0daa7530fd97c)**
  * **[3b1f318b67c22f280c1b3627903fb62d24fc94d02f3932aa7cf39790d3cc87a9](https://www.virustotal.com/gui/file/3b1f318b67c22f280c1b3627903fb62d24fc94d02f3932aa7cf39790d3cc87a9)**
  * **[cfbc18a48fc98e476b4cb0fecddb36615e524cf0bee81a4739b2c1bf18e89eb4](https://www.virustotal.com/gui/file/cfbc18a48fc98e476b4cb0fecddb36615e524cf0bee81a4739b2c1bf18e89eb4)**
  * **[e0012e886fc9d1e1197a5afadd5e0d4502affe9980f04570718d5f13b642d8cd](https://www.virustotal.com/gui/file/e0012e886fc9d1e1197a5afadd5e0d4502affe9980f04570718d5f13b642d8cd)**
  * **[7149ed02b0c27dbcea406225836ce0d926d64cf5020f9fb375eb2f2019750a10](https://www.virustotal.com/gui/file/7149ed02b0c27dbcea406225836ce0d926d64cf5020f9fb375eb2f2019750a10)**
  * **[18f7ae7c1ce1766afa35650795b608daf0e1a9a6cda1d016bca2496dd3c0ed6f](https://www.virustotal.com/gui/file/18f7ae7c1ce1766afa35650795b608daf0e1a9a6cda1d016bca2496dd3c0ed6f)**
  * **[12546a389cfb9773a21fbbcfb0c338fc6f7df08e1ac108f24df6aedb4aa19c68](https://www.virustotal.com/gui/file/12546a389cfb9773a21fbbcfb0c338fc6f7df08e1ac108f24df6aedb4aa19c68)**
  * **[c5eb0bf8cd1385092c2ec4bf3e9c11a5417dc451dd06e6fd638b94076a3688f1](https://www.virustotal.com/gui/file/c5eb0bf8cd1385092c2ec4bf3e9c11a5417dc451dd06e6fd638b94076a3688f1)**
  * **[62387ddca9303afde07b10670de92d8db835e425a9b03f6e6a09e534c95169fc](https://www.virustotal.com/gui/file/62387ddca9303afde07b10670de92d8db835e425a9b03f6e6a09e534c95169fc)**
  * **[d8d967097ec407ee58922e33d4767d9881edae9922d017cc5ce9f0c86fee4193](https://www.virustotal.com/gui/file/d8d967097ec407ee58922e33d4767d9881edae9922d017cc5ce9f0c86fee4193)**
  * **[759a01571c342e39996967b4274b7f2d2491649f43f2fcc0a1e726058c18740f](https://www.virustotal.com/gui/file/759a01571c342e39996967b4274b7f2d2491649f43f2fcc0a1e726058c18740f)**
  * **[31d62a47579d8448a5995023f7bebf8d1e6679381a496c52afa530287a473324](https://www.virustotal.com/gui/file/31d62a47579d8448a5995023f7bebf8d1e6679381a496c52afa530287a473324)**
  * **[083089dacc838bfa7ba0f2559307d2281a651602ac10897bb05ea3a807ef1bcf](https://www.virustotal.com/gui/file/083089dacc838bfa7ba0f2559307d2281a651602ac10897bb05ea3a807ef1bcf)**
  * **[e5cbc8866dbb5eb9bdfb184872d9b64774d7e1f7f8b656562db8b7b79ad3d635](https://www.virustotal.com/gui/file/e5cbc8866dbb5eb9bdfb184872d9b64774d7e1f7f8b656562db8b7b79ad3d635)**
  * **[36cbc3f14844865e5ab33ccd4a2c77f2d6dedd279bf3d17d3dd251e6162a8c7e](https://www.virustotal.com/gui/file/36cbc3f14844865e5ab33ccd4a2c77f2d6dedd279bf3d17d3dd251e6162a8c7e)**
  * **[146e92fe64e4fcf64e0c6f355b52c1778592bb66d9e74014ff65d8f9f32926f6](https://www.virustotal.com/gui/file/146e92fe64e4fcf64e0c6f355b52c1778592bb66d9e74014ff65d8f9f32926f6)**
  * **[d80c5e700b4fb647a062aa70df3c3ec77195d0eda2a30ba07dd64c0c9f2f0ebb](https://www.virustotal.com/gui/file/d80c5e700b4fb647a062aa70df3c3ec77195d0eda2a30ba07dd64c0c9f2f0ebb)**
  * **[61cea15d33cd4f4fba73544d9e38a0117184c9927fa4fa3624f100a38854b5fb](https://www.virustotal.com/gui/file/61cea15d33cd4f4fba73544d9e38a0117184c9927fa4fa3624f100a38854b5fb)**

---

## V. Undetected/Benign Observations

Analysis of associated URLs and IP infrastructure confirms standard, benign web publishing practices for **[cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)** and its subdomains.

### Subdomains & Infrastructure
* **[cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)**: Main domain root.
* **[www.cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/www.cambridgemuslimcollege.ac.uk)**: Primary web application host.

### Historical IP Resolutions
The domain has resolved to multiple hosting provider IPs over time:
* **[165.232.46.86](https://www.virustotal.com/gui/ip-address/165.232.46.86)** (Recorded: 2020-09-28)
* **[151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10)** (Recorded: 2020-05-04)
* **[185.119.173.47](https://www.virustotal.com/gui/ip-address/185.119.173.47)** (Recorded: 2019-10-12)

### Associated Benign URLs
All sampled endpoints returned clean verdicts across scanning engines:
* **[http://cambridgemuslimcollege.ac.uk/](https://www.virustotal.com/gui/url/082a198769729e7f993d439fb629e17ecfa64f9c0b3e9ee3f6dda00fe947fac2)** (0/92 malicious) — Plain HTTP Landing Page.
* **[https://cambridgemuslimcollege.ac.uk/](https://www.virustotal.com/gui/url/a365f1bb507dd5114dd42d6c95200f2ee9e60557dc4cf454ef6e16f0fa3f2306)** (0/92 malicious) — Main HTTPS Portal.
* **[https://cambridgemuslimcollege.ac.uk/wp-content/uploads/2020/04/CMCPapers4-Daqiq-al-Kalam.pdf](https://www.virustotal.com/gui/url/cc249a120bc5430be5ac3cb0c0d5e17263fae9aea66f942152b440cd5c56eb86)** (0/96 malicious) — Legitimate Academic Document.
* **[https://cambridgemuslimcollege.ac.uk/donate](https://www.virustotal.com/gui/url/1d0fa632e193a347ff59a8b2e79e38eaba17c8e2b0e8d961796bdb71248357e9)** (0/91 malicious) — Standard Donation Page.
* **[https://cambridgemuslimcollege.ac.uk/wp-content/uploads/2020/04/cmc-funding-arabic.pdf](https://www.virustotal.com/gui/url/f418efdb475ace0bf5676d80887f62f365a54277487cb824e30d089b563bcc3e)** (0/91 malicious) — Legitimate Academic Document (Arabic Language).
* **[http://cambridgemuslimcollege.ac.uk/email-ramadan/logo-cmc.png](https://www.virustotal.com/gui/url/96a1f3ffbce3c30aeab4685e1cba2883afeda0212daef8aaa661818c17844527)** (0/90 malicious) — Static Image Asset.
* **[a531061539589e5fb7f2657273ff961869426914df7ac2b31571bb8ae85e0010](https://www.virustotal.com/gui/url/a531061539589e5fb7f2657273ff961869426914df7ac2b31571bb8ae85e0010)** (Undetected) — Internal Web Resource.
* **[https://cambridgemuslimcollege.ac.uk/ghazali-course/](https://www.virustotal.com/gui/url/0308d53c3c424f7df247b0ce34a57c2e275666084407323ca718e1cace613438)** (0/79 malicious) — Educational Course Listing Page.

---

## Target (DOMAIN): [cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [eec1ff95c8e553c0e7d2f37c0c304046259db49dc5ff2e5936ccf80432546deb](https://www.virustotal.com/gui/file/eec1ff95c8e553c0e7d2f37c0c304046259db49dc5ff2e5936ccf80432546deb) (Type: FILE)
  - [849ca4374f6e3b61b23c0c9b120af37d09bef76d6754edd1781152d689293711](https://www.virustotal.com/gui/file/849ca4374f6e3b61b23c0c9b120af37d09bef76d6754edd1781152d689293711) (Type: FILE)
  - [55368e67e979fbc11ea31bd88973910e565e02b3e408505e34c0daa7530fd97c](https://www.virustotal.com/gui/file/55368e67e979fbc11ea31bd88973910e565e02b3e408505e34c0daa7530fd97c) (Type: FILE)
  - [3b1f318b67c22f280c1b3627903fb62d24fc94d02f3932aa7cf39790d3cc87a9](https://www.virustotal.com/gui/file/3b1f318b67c22f280c1b3627903fb62d24fc94d02f3932aa7cf39790d3cc87a9) (Type: FILE)
  - [cfbc18a48fc98e476b4cb0fecddb36615e524cf0bee81a4739b2c1bf18e89eb4](https://www.virustotal.com/gui/file/cfbc18a48fc98e476b4cb0fecddb36615e524cf0bee81a4739b2c1bf18e89eb4) (Type: FILE)
  - [e0012e886fc9d1e1197a5afadd5e0d4502affe9980f04570718d5f13b642d8cd](https://www.virustotal.com/gui/file/e0012e886fc9d1e1197a5afadd5e0d4502affe9980f04570718d5f13b642d8cd) (Type: FILE)
  - [7149ed02b0c27dbcea406225836ce0d926d64cf5020f9fb375eb2f2019750a10](https://www.virustotal.com/gui/file/7149ed02b0c27dbcea406225836ce0d926d64cf5020f9fb375eb2f2019750a10) (Type: FILE)
  - [18f7ae7c1ce1766afa35650795b608daf0e1a9a6cda1d016bca2496dd3c0ed6f](https://www.virustotal.com/gui/file/18f7ae7c1ce1766afa35650795b608daf0e1a9a6cda1d016bca2496dd3c0ed6f) (Type: FILE)
  - [12546a389cfb9773a21fbbcfb0c338fc6f7df08e1ac108f24df6aedb4aa19c68](https://www.virustotal.com/gui/file/12546a389cfb9773a21fbbcfb0c338fc6f7df08e1ac108f24df6aedb4aa19c68) (Type: FILE)
  - [c5eb0bf8cd1385092c2ec4bf3e9c11a5417dc451dd06e6fd638b94076a3688f1](https://www.virustotal.com/gui/file/c5eb0bf8cd1385092c2ec4bf3e9c11a5417dc451dd06e6fd638b94076a3688f1) (Type: FILE)
  - [62387ddca9303afde07b10670de92d8db835e425a9b03f6e6a09e534c95169fc](https://www.virustotal.com/gui/file/62387ddca9303afde07b10670de92d8db835e425a9b03f6e6a09e534c95169fc) (Type: FILE)
  - [d8d967097ec407ee58922e33d4767d9881edae9922d017cc5ce9f0c86fee4193](https://www.virustotal.com/gui/file/d8d967097ec407ee58922e33d4767d9881edae9922d017cc5ce9f0c86fee4193) (Type: FILE)
  - [759a01571c342e39996967b4274b7f2d2491649f43f2fcc0a1e726058c18740f](https://www.virustotal.com/gui/file/759a01571c342e39996967b4274b7f2d2491649f43f2fcc0a1e726058c18740f) (Type: FILE)
  - [31d62a47579d8448a5995023f7bebf8d1e6679381a496c52afa530287a473324](https://www.virustotal.com/gui/file/31d62a47579d8448a5995023f7bebf8d1e6679381a496c52afa530287a473324) (Type: FILE)
  - [083089dacc838bfa7ba0f2559307d2281a651602ac10897bb05ea3a807ef1bcf](https://www.virustotal.com/gui/file/083089dacc838bfa7ba0f2559307d2281a651602ac10897bb05ea3a807ef1bcf) (Type: FILE)
  - [e5cbc8866dbb5eb9bdfb184872d9b64774d7e1f7f8b656562db8b7b79ad3d635](https://www.virustotal.com/gui/file/e5cbc8866dbb5eb9bdfb184872d9b64774d7e1f7f8b656562db8b7b79ad3d635) (Type: FILE)
  - [36cbc3f14844865e5ab33ccd4a2c77f2d6dedd279bf3d17d3dd251e6162a8c7e](https://www.virustotal.com/gui/file/36cbc3f14844865e5ab33ccd4a2c77f2d6dedd279bf3d17d3dd251e6162a8c7e) (Type: FILE)
  - [146e92fe64e4fcf64e0c6f355b52c1778592bb66d9e74014ff65d8f9f32926f6](https://www.virustotal.com/gui/file/146e92fe64e4fcf64e0c6f355b52c1778592bb66d9e74014ff65d8f9f32926f6) (Type: FILE)
  - [d80c5e700b4fb647a062aa70df3c3ec77195d0eda2a30ba07dd64c0c9f2f0ebb](https://www.virustotal.com/gui/file/d80c5e700b4fb647a062aa70df3c3ec77195d0eda2a30ba07dd64c0c9f2f0ebb) (Type: FILE)
  - [61cea15d33cd4f4fba73544d9e38a0117184c9927fa4fa3624f100a38854b5fb](https://www.virustotal.com/gui/file/61cea15d33cd4f4fba73544d9e38a0117184c9927fa4fa3624f100a38854b5fb) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cambridgemuslimcollege.ac.uk/](https://www.virustotal.com/gui/url/082a198769729e7f993d439fb629e17ecfa64f9c0b3e9ee3f6dda00fe947fac2) *(Verdict: 0/92 malicious)*
  - [https://cambridgemuslimcollege.ac.uk/](https://www.virustotal.com/gui/url/a365f1bb507dd5114dd42d6c95200f2ee9e60557dc4cf454ef6e16f0fa3f2306) *(Verdict: 0/92 malicious)*
  - [https://cambridgemuslimcollege.ac.uk/wp-content/uploads/2020/04/CMCPapers4-Daqiq-al-Kalam.pdf](https://www.virustotal.com/gui/url/cc249a120bc5430be5ac3cb0c0d5e17263fae9aea66f942152b440cd5c56eb86) *(Verdict: 0/96 malicious)*
  - [https://cambridgemuslimcollege.ac.uk/donate](https://www.virustotal.com/gui/url/1d0fa632e193a347ff59a8b2e79e38eaba17c8e2b0e8d961796bdb71248357e9) *(Verdict: 0/91 malicious)*
  - [https://cambridgemuslimcollege.ac.uk/wp-content/uploads/2020/04/cmc-funding-arabic.pdf](https://www.virustotal.com/gui/url/f418efdb475ace0bf5676d80887f62f365a54277487cb824e30d089b563bcc3e) *(Verdict: 0/91 malicious)*
  - [http://cambridgemuslimcollege.ac.uk/email-ramadan/logo-cmc.png](https://www.virustotal.com/gui/url/96a1f3ffbce3c30aeab4685e1cba2883afeda0212daef8aaa661818c17844527) *(Verdict: 0/90 malicious)*
  - [a531061539589e5fb7f2657273ff961869426914df7ac2b31571bb8ae85e0010](https://www.virustotal.com/gui/url/a531061539589e5fb7f2657273ff961869426914df7ac2b31571bb8ae85e0010) *(Verdict: Undetected)*
  - [https://cambridgemuslimcollege.ac.uk/ghazali-course/](https://www.virustotal.com/gui/url/0308d53c3c424f7df247b0ce34a57c2e275666084407323ca718e1cace613438) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [165.232.46.86](https://www.virustotal.com/gui/ip-address/165.232.46.86) *(Date: 2020-09-28)*
  - [151.139.128.10](https://www.virustotal.com/gui/ip-address/151.139.128.10) *(Date: 2020-05-04)*
  - [185.119.173.47](https://www.virustotal.com/gui/ip-address/185.119.173.47) *(Date: 2019-10-12)*
- **Subdomains**:
  - [cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/cambridgemuslimcollege.ac.uk)
  - [www.cambridgemuslimcollege.ac.uk](https://www.virustotal.com/gui/domain/www.cambridgemuslimcollege.ac.uk)
---