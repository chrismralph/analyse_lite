# GTI Analysis Report
Generated on: 2026-07-31 13:48:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

---

### I. Executive Summary

This Executive Risk Report synthesizes aggregated threat intelligence data from VirusTotal/GTI spanning multiple academic domains primarily associated with the UK higher education sector (specifically the University of York and affiliated research organizations). 

**Key Findings:**
* **Overall Assessment:** The vast majority of domain targets evaluated—including [ads.ac.uk](https://www.virustotal.com/gui/domain/ads.ac.uk), [archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/archaeologydataservice.ac.uk), [oasis.ac.uk](https://www.virustotal.com/gui/domain/oasis.ac.uk), and [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk)—maintain an overall **UNDETECTED** domain reputation across 90+ threat intelligence vendors.
* **Malicious File Dynamics:** While domain root reputations remain clean, several communicative malicious binaries have been observed connecting to or masquerading within infrastructure associated with [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk) and [hyms.ac.uk](https://www.virustotal.com/gui/domain/hyms.ac.uk). Detected threats predominantly consist of executable drops, trojan loaders (e.g., `xc_loader_exe`), and obfuscated PE binaries.
* **Infrastructure Risk:** Observed malicious files exhibit persistence mechanisms utilizing temporary directories (`AppData\Local\Temp`), spoofed system executable paths (`C:\Windows\java.exe`, `C:\Windows\wm50sp.exe`), and self-extracting archive wrappers (`Wextract`).

---

### II. Threat Actors and Campaigns

Based on the provided telemetry, explicit threat actor attribution (e.g., APT groups or specific cybercrime syndicates) is **unspecified** in the source dataset. However, behavioral patterns derived from the detected artifacts indicate two primary campaign operational methodologies:

1. **Commodity Loader & Trojan Distribution:** 
   Multiple artifacts labeled as `xc_loader_exe` (such as [xc_loader_exe (0c36d57c3a15...)](https://www.virustotal.com/gui/file/0c36d57c3a156ec20afaca35db7456e6fec1738794a4b554d8ca57c1fc1fb747) and [xc_loader_exe (0b7f7668de1c...)](https://www.virustotal.com/gui/file/0b7f7668de1c91a001faa5fa0ff11c498757b2e3b5261160f83f2e49f2eec916)) point toward automated malware loader distribution. These loaders typically act as first-stage payloads designed to retrieve secondary threat modules.

2. **Academic Infrastructure Exploitation / Opportunistic C2 Traffic:** 
   The presence of high-detection malware connecting to university subdomains suggests that legitimate academic web servers may have been targeted for hosting malicious files or leveraged as ambient outbound network noise during command-and-control (C2) communication attempts.

---

### III. Actionable Summary

#### Prioritized Remediation Steps
1. **Endpoint Protection & Directory Monitoring:** Monitor and restrict execution rights within unprivileged user directories, specifically `%APPDATA%\Local\Temp\` and `C:\Windows\` for unauthorized executables such as `java.exe` or `wm50sp.exe`.
2. **Network Filtering:** Implement perimeter blocklists for external IP addresses observed communicating with compromised host files.
3. **Internal File Auditing:** Scan web server document roots (especially on host servers associated with [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk) and [hyms.ac.uk](https://www.virustotal.com/gui/domain/hyms.ac.uk)) for unauthorized executable uploads or dropped binaries.

#### Draft YARA Detection Rules
```yara
rule Detect_Academic_Communicating_Malware_Loaders {
    meta:
        description = "Detects suspicious executable drops and generic loaders associated with academic domain telemetry"
        author = "Threat Intelligence Team"
        date = "2026-07-31"
        severity = "High"
    strings:
        $p1 = "AppData\\Local\\Temp\\" ascii wide
        $p2 = "wm50sp.exe" ascii wide
        $s1 = "xc_loader" ascii wide
        $mz = "MZ"
    condition:
        $mz at 0 and (any of ($p*) or $s1)
}
```

#### Network Blocklist Candidates (Observed IP Resolutions)
The following IP addresses have historically resolved to impacted targets or served as host infrastructure and should be audited in network security logs:
* [185.18.139.8](https://www.virustotal.com/gui/ip-address/185.18.139.8) (Associated with [hyms.ac.uk](https://www.virustotal.com/gui/domain/hyms.ac.uk))
* [144.32.128.115](https://www.virustotal.com/gui/ip-address/144.32.128.115) (Associated with [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk))
* [194.83.247.23](https://www.virustotal.com/gui/ip-address/194.83.247.23) (Associated with [hyms.ac.uk](https://www.virustotal.com/gui/domain/hyms.ac.uk))
* [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) (Multi-domain infrastructure resolution)

---

### IV. Key Threats Identified

The dataset highlights a cluster of malicious files categorized by vendor detection severity.

#### High Severity Threats (Detection Rate > 50 Vendor Engine Flags)
* **[9d1a55deacbb84ab3726206781e7cf5c.virus (0798431e285c...)](https://www.virustotal.com/gui/file/0798431e285cca889a66833e25672ac9f9ad93e5c7e5f84dc92f5f3a2c3e8670)**
  * **Verdict:** 67/76 Malicious
  * **Impact:** Obfuscated malware binary communicating with [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk).
* **[C:\Users\Virtual\AppData\Local\Temp\0323675d625f363237e07930487f5eeebac2af17b4514190cd2cf635e28e5860.exe (0323675d625f...)](https://www.virustotal.com/gui/file/0323675d625f363237e07930487f5eeebac2af17b4514190cd2cf635e28e5860)**
  * **Verdict:** 64/77 Malicious
  * **Impact:** Malicious executable executing from a temporary directory context.
* **[drop/198383592b227681bcfeecd909e (003abab170ad...)](https://www.virustotal.com/gui/file/003abab170adc545d8ee9703e3bcdcc2d535a015c293c3cc8907df5aaba702f7)**
  * **Verdict:** 62/76 Malicious
  * **Impact:** Dropped malicious artifact communicating with university web resources.
* **[C:\Windows\java.exe (00b5e99a6cd2...)](https://www.virustotal.com/gui/file/00b5e99a6cd231c738c041707027f5ee3fe820929dbbfb392c1c9ec251a4e699)**
  * **Verdict:** 62/76 Malicious
  * **Impact:** Process masquerading using legitimate binary naming (`java.exe`) in system paths.
* **[E:\kEnRgRl\lMcKlC (0d709426e3ec...)](https://www.virustotal.com/gui/file/0d709426e3ecc8c4ca6375ab18543a1afe9c83217606d7c22ff312219a55a4dd)**
  * **Verdict:** 58/78 Malicious
* **[Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517)**
  * **Verdict:** 57/75 Malicious
  * **Impact:** Self-extracting archive packaging malicious payload dependencies.
* **[C:\Windows\wm50sp.exe (b9664a78d3be...)](https://www.virustotal.com/gui/file/b9664a78d3bec6a251036f4b1c6a6c2614974a821f00a3696462c7e99649550d)**
  * **Verdict:** 55/74 Malicious
* **[fbcf817ae28ceec02727a14ecf0e6a14.virus (026d2ba0f6fc...)](https://www.virustotal.com/gui/file/026d2ba0f6fca15b3adb464af157cbd3b4854a1203d7c5fe74c14fc8a9957ccb)**
  * **Verdict:** 54/72 Malicious
* **[C:\Users\<USER>\AppData\Local\Temp\zcmszkdt.exe (09899314243f...)](https://www.virustotal.com/gui/file/09899314243f2ac36ee2fa8ce808379e25b1e363415f267ba357d1f7cccbbbbe)**
  * **Verdict:** 51/71 Malicious

#### Medium Severity Threats (Detection Rate 10 - 50 Vendor Engine Flags)
* **[C:\Users\user\AppData\Local\Temp\jhrppfoe.exe (01458264848e...)](https://www.virustotal.com/gui/file/01458264848e023c9efe6ef7fadc0e1ab9ac9ff273b10f00c7ead7ba946f8328)** *(Verdict: 44/74 malicious)*
* **[xc_loader_exe (0c36d57c3a15...)](https://www.virustotal.com/gui/file/0c36d57c3a156ec20afaca35db7456e6fec1738794a4b554d8ca57c1fc1fb747)** *(Verdict: 26/77 malicious)*
* **[xc_loader_exe (0b7f7668de1c...)](https://www.virustotal.com/gui/file/0b7f7668de1c91a001faa5fa0ff11c498757b2e3b5261160f83f2e49f2eec916)** *(Verdict: 19/70 malicious)*

#### Low Severity / Low Detection Loader Variants
* **[xc_loader_exe (0911771a9ab3...)](https://www.virustotal.com/gui/file/0911771a9ab3f90d7878075d32cfc325ba0164d2dfff816358066d7e473fbb75)** *(Verdict: 4/72 malicious)*
* **[xc_loader_exe (0c80a809005a...)](https://www.virustotal.com/gui/file/0c80a809005a13c20dacdd7a8fa13fc3ec97b7aeda2b7dad20087ccc94095bbf)** *(Verdict: 3/70 malicious)*

---

### V. Undetected/Benign Observations

Alongside threat telemetry, a notable volume of legitimate research data and academic documents were observed during communication monitoring. These files exhibit 0 vendor flags and represent standard educational operations:

* **Legitimate Academic Documents:**
  * [Settlement_continuity_in_Kurdistan.pdf (c398b11bb30a...)](https://www.virustotal.com/gui/file/c398b11bb30a775cb28a174e8644a1a6ed4e8efe3f956ae11a52d43d0c75b176) *(Verdict: 0/77 malicious)* – Research document associated with [antiquity.ac.uk](https://www.virustotal.com/gui/domain/antiquity.ac.uk).
  * [GNA_ELAIUSSA_2017/GNA_metadati_Elaiussa.pdf (aac6198c5fa8...)](https://www.virustotal.com/gui/file/aac6198c5fa82d43fef5c81360911c89f2161c993a3e0e6acde3724b5575fc96) *(Verdict: 0/76 malicious)* – Metadata document linked to [archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/archaeologydataservice.ac.uk).
  * [Combined_Answers.pdf (0208af792162...)](https://www.virustotal.com/gui/file/0208af7921625f7a98d9fbf366d9b4e7bde391d747a21263d642a989c4e93ce3) *(Verdict: 0/75 malicious)* – Educational resource PDF hosted via [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk).
  * [CRD42016033231.pdf (0d07ca9e2b12...)](https://www.virustotal.com/gui/file/0d07ca9e2b12b6e4400175f1b3d32f4989409874aff7181cdf332e9ab8505ee1) *(Verdict: 0/72 malicious)* – Academic report file under Center for Reviews and Dissemination at York.

* **Undetected Utility/Data Files:**
  * [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  * [vnd.openxmlformats-officedocument.wordprocessingml.document;%20name=%222017-05-17_SMR_Forum_Minutes_draft.docx%22&N=2017-05-17_SMR_Forum_Minutes_draft.docx&attachment=q&XSS=3 (e8fd8c23f0f3...)](https://www.virustotal.com/gui/file/e8fd8c23f0f396c01a64608dc7bca5e7ed848e48ec24284a962af3ae85d90360) *(Verdict: 0/75 malicious)* – Meeting minutes DOCX document.

**Conclusion:** The infrastructure evaluated across the academic domains remains mostly clean at the domain level, but host environments must enforce rigorous file-upload security and endpoint monitoring to prevent opportunistic malicious binary hosting and execution.

---

## Target (DOMAIN): [ads.ac.uk](https://www.virustotal.com/gui/domain/ads.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://public.ads.ac.uk/](https://www.virustotal.com/gui/url/02831015924f885cab181e80d2ee3beef183dfe964dad2514d9177eac817c05a) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [144.32.124.23](https://www.virustotal.com/gui/ip-address/144.32.124.23) *(Date: 2025-05-02)*
  - [144.32.124.43](https://www.virustotal.com/gui/ip-address/144.32.124.43) *(Date: 2023-09-08)*
  - [144.32.123.41](https://www.virustotal.com/gui/ip-address/144.32.123.41) *(Date: 2021-04-14)*
  - [144.32.124.205](https://www.virustotal.com/gui/ip-address/144.32.124.205) *(Date: 2019-12-09)*
  - [144.32.125.84](https://www.virustotal.com/gui/ip-address/144.32.125.84) *(Date: 2015-10-27)*
  - [144.32.125.209](https://www.virustotal.com/gui/ip-address/144.32.125.209) *(Date: 2015-08-07)*
- **Subdomains**:
  - [iiif.ads.ac.uk](https://www.virustotal.com/gui/domain/iiif.ads.ac.uk)
  - [unpathd.ads.ac.uk](https://www.virustotal.com/gui/domain/unpathd.ads.ac.uk)
  - [public.ads.ac.uk](https://www.virustotal.com/gui/domain/public.ads.ac.uk)
  - [ads.ac.uk](https://www.virustotal.com/gui/domain/ads.ac.uk)
  - [www.ads.ac.uk](https://www.virustotal.com/gui/domain/www.ads.ac.uk)
---
## Target (DOMAIN): [antiquity.ac.uk](https://www.virustotal.com/gui/domain/antiquity.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://antiquity.ac.uk/ant/086/ant0860115.htm](https://www.virustotal.com/gui/url/4f6c56d6f40f835bb54322e878eb752326c9c29c3cb14149c2de1a02a6e240ee) *(Verdict: 1/92 malicious)*
  - [http://antiquity.ac.uk/projgall/aali333/](https://www.virustotal.com/gui/url/413e8488d16425536857e328258dc4b3c6e2f0c3d1ae66be253de77938b9c7fc) *(Verdict: 1/91 malicious)*
  - [https://antiquity.ac.uk/projgall/powis314](https://www.virustotal.com/gui/url/9236d6dee52b5faf55fc09d28c7128f0ad796b32574e2e6935d35fc460d82548) *(Verdict: 0/92 malicious)*
  - [https://antiquity.ac.uk/](https://www.virustotal.com/gui/url/bb1353550068c6d87179867fb3e1df6763e5db6cadbb78eff2122446c7e7d156) *(Verdict: 0/92 malicious)*
  - [https://antiquity.ac.uk/projgall/okse306](https://www.virustotal.com/gui/url/cf354ed6ef9e72fcb0b950abc040e1304fff9296bfdb3bfd8874ca0fb3911643) *(Verdict: 0/92 malicious)*
  - [https://www.antiquity.ac.uk/](https://www.virustotal.com/gui/url/a2503965ecc6381a12c285ddb89f2822facb912fa2433ffe183118c666a2a2e5) *(Verdict: 0/92 malicious)*
  - [http://antiquity.ac.uk/projgall/huyge/index.html](https://www.virustotal.com/gui/url/a86bf272f1e24c6e7cc9c36bb8ef28d01dec83b95f15dfe036c1c674b3ba4feb) *(Verdict: 0/92 malicious)*
  - [http://journal.antiquity.ac.uk/](https://www.virustotal.com/gui/url/ea5bd767c0d92736472ec0659ce53bd73e7e6f6c67c459e99f29ee9764d4ca39) *(Verdict: 0/92 malicious)*
  - [https://journal.antiquity.ac.uk/](https://www.virustotal.com/gui/url/780afeac185a9dc5e69cb41235ee12d972a44a0f60da09da7f5a52234b922a1e) *(Verdict: 0/92 malicious)*
  - [http://antiquity.ac.uk/](https://www.virustotal.com/gui/url/f005f802704b7ce172741a20722aa1a18044d0ebca0eb53d57e3fd6ffeba4670) *(Verdict: 0/92 malicious)*
  - [http://antiquity.ac.uk/projgall/kulakoglu343](https://www.virustotal.com/gui/url/95c6bccebcfbbeab0e338440731ba37831cba3f5b16deb0b888755806c581aff) *(Verdict: 0/91 malicious)*
  - [http://antiquity.ac.uk/projgall/570](https://www.virustotal.com/gui/url/fc62b0e6e192b3b5d148b4b3651f3364b8c0edaf53e6a2f77ec6341231b591fd) *(Verdict: 0/95 malicious)*
  - [http://antiquity.ac.uk/projgall/alibaigi322/](https://www.virustotal.com/gui/url/fd21255d5782e149b4f392202a015a670e78b6b33a0eeab41271b25327e5ab93) *(Verdict: 0/95 malicious)*
  - [http://antiquity.ac.uk/projgall/chapman339/)/S/URI](https://www.virustotal.com/gui/url/ff0ff477c079d62a539f504eb349fe71476f237a9ccdaf83af642724ab7d9ffc) *(Verdict: 0/94 malicious)*
  - [http://antiquity.ac.uk/projgall/chapman339/](https://www.virustotal.com/gui/url/92ee5ada1e7d6cccdc5a049de8e91597355ed38fa01b5691d636908c88b35825) *(Verdict: 0/94 malicious)*
- **Communicating Malicious Files**:
  - [Settlement_continuity_in_Kurdistan.pdf (c398b11bb30a...)](https://www.virustotal.com/gui/file/c398b11bb30a775cb28a174e8644a1a6ed4e8efe3f956ae11a52d43d0c75b176) *(Verdict: 0/77 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2024-11-21)*
  - [45.8.225.87](https://www.virustotal.com/gui/ip-address/45.8.225.87) *(Date: 2023-12-20)*
  - [212.48.68.54](https://www.virustotal.com/gui/ip-address/212.48.68.54) *(Date: 2019-11-14)*
  - [109.234.194.138](https://www.virustotal.com/gui/ip-address/109.234.194.138) *(Date: 2018-12-31)*
  - [95.138.156.89](https://www.virustotal.com/gui/ip-address/95.138.156.89) *(Date: 2014-11-19)*
  - [82.45.151.64](https://www.virustotal.com/gui/ip-address/82.45.151.64) *(Date: 2014-03-27)*
  - [212.250.180.64](https://www.virustotal.com/gui/ip-address/212.250.180.64) *(Date: 2013-12-11)*
- **Subdomains**:
  - [drupal7.antiquity.ac.uk](https://www.virustotal.com/gui/domain/drupal7.antiquity.ac.uk)
  - [mail.antiquity.ac.uk](https://www.virustotal.com/gui/domain/mail.antiquity.ac.uk)
  - [ftp.antiquity.ac.uk](https://www.virustotal.com/gui/domain/ftp.antiquity.ac.uk)
  - [archive.antiquity.ac.uk](https://www.virustotal.com/gui/domain/archive.antiquity.ac.uk)
  - [journal.antiquity.ac.uk](https://www.virustotal.com/gui/domain/journal.antiquity.ac.uk)
  - [antiquity.ac.uk](https://www.virustotal.com/gui/domain/antiquity.ac.uk)
  - [www.antiquity.ac.uk](https://www.virustotal.com/gui/domain/www.antiquity.ac.uk)
---
## Target (DOMAIN): [archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/archaeologydataservice.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://archaeologydataservice.ac.uk/](https://www.virustotal.com/gui/url/def38020aafbb63ea9f52d760b6e49c60a5943d866d7a13e6333fcb7d601749e) *(Verdict: 0/92 malicious)*
  - [https://archaeologydataservice.ac.uk/archives/view/hadra_ba_2007/](https://www.virustotal.com/gui/url/330dcb1531421ea844d68d189aef5ab7f31b7f0219eb0badb5dbb970040ec4fb) *(Verdict: 0/92 malicious)*
  - [https://archaeologydataservice.ac.uk/search-data/](https://www.virustotal.com/gui/url/be9bd9eb8f7369f3b6c20c93cc645e925154b584621a26c9d64c904159253dd6) *(Verdict: 0/92 malicious)*
  - [http://archaeologydataservice.ac.uk/library/browse/series.xhtml?recordId=144](https://www.virustotal.com/gui/url/fa255ed8f7d439bf8508ade572cfbf623c61dba7a6e4c300464882cdc6443b0b) *(Verdict: 0/92 malicious)*
  - [https://archaeologydataservice.ac.uk/library/browse/360](https://www.virustotal.com/gui/url/57a92708376bdafcf9e24a81075c237758790524f59acbb6e487bad51869fda8) *(Verdict: 0/92 malicious)*
  - [http://archaeologydataservice.ac.uk/archives/view/seaprehist_eh_2009](https://www.virustotal.com/gui/url/4a0703a732b64a919673cc88055d950ed80f125bb0740ef1ebba93944c063cf6) *(Verdict: 0/92 malicious)*
  - [http://archaeologydataservice.ac.uk/](https://www.virustotal.com/gui/url/702ede725a8aebb3212de6f594e51ee4ebec60562e499e24460a8909a1b5759c) *(Verdict: 0/91 malicious)*
  - [https://archaeologydataservice.ac.uk/archsearch/record.jsf?titleId=1873255](https://www.virustotal.com/gui/url/f822f0f459a8f667937a60ee105c9434a73aa0bfb51ece2c93d1a89a8194316a) *(Verdict: 0/92 malicious)*
  - [http://www.archaeologydataservice.ac.uk/](https://www.virustotal.com/gui/url/bae5b9534e0b614fcee9a07fa11dd0bbe249ff01dfaf384ed17bc27cc87fc08d) *(Verdict: 0/93 malicious)*
  - [http://archaeologydataservice.ac.uk/advice/guidelinesForDepositors](https://www.virustotal.com/gui/url/de61a4f78edcf36f251b5d4e37f35213e2eca79268ee682d3072603ce1139a1e) *(Verdict: 0/93 malicious)*
  - [https://archaeologydataservice.ac.uk/help-guidance/guides-to-good-practice/data-collection-and-fieldwork/geophysics/documenting-and-archiving/reasons-for-archiving/](https://www.virustotal.com/gui/url/5480a3428fa7a512131f28057bf33640cdcca1bd96f646c640a8d21e57a1d66c) *(Verdict: 0/93 malicious)*
  - [http://archaeologydataservice.ac.uk/data-catalogue/](https://www.virustotal.com/gui/url/83c37b44dcdb75bda73c028e9c76cf297c324db1b1192e6dc1a07d61d2e50037) *(Verdict: 0/92 malicious)*
  - [https://archaeologydataservice.ac.uk/about/policies/](https://www.virustotal.com/gui/url/56674be73cac462582ac290e22b4c61523c0baeb580993001a756c94897ae40b) *(Verdict: 0/92 malicious)*
  - [https://archaeologydataservice.ac.uk/help-guidance/instructions-for-depositors/files-and-metadata/](https://www.virustotal.com/gui/url/6f09107a64d0634b73cee79c75831b2f3235cdbdc51f93241053e6ff37ce5544) *(Verdict: 0/92 malicious)*
  - [https://archaeologydataservice.ac.uk/data-catalogue/subject/300264956?derivedSubject=Cistercian%20ware](https://www.virustotal.com/gui/url/aa99a4d53b188b3a82af4e2bc623fb23f1e4247e22828e037ec0b2d7fdcccd8c) *(Verdict: 0/91 malicious)*
- **Communicating Malicious Files**:
  - [GNA_ELAIUSSA_2017/GNA_metadati_Elaiussa.pdf (aac6198c5fa8...)](https://www.virustotal.com/gui/file/aac6198c5fa82d43fef5c81360911c89f2161c993a3e0e6acde3724b5575fc96) *(Verdict: 0/76 malicious)*
  - [vnd.openxmlformats-officedocument.wordprocessingml.document;%20name=%222017-05-17_SMR_Forum_Minutes_draft.docx%22&N=2017-05-17_SMR_Forum_Minutes_draft.docx&attachment=q&XSS=3 (e8fd8c23f0f3...)](https://www.virustotal.com/gui/file/e8fd8c23f0f396c01a64608dc7bca5e7ed848e48ec24284a962af3ae85d90360) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.177.120](https://www.virustotal.com/gui/ip-address/172.67.177.120) *(Date: 2025-09-27)*
  - [104.21.75.139](https://www.virustotal.com/gui/ip-address/104.21.75.139) *(Date: 2025-09-27)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-05-19)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-05-19)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-05-19)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-05-19)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-05-19)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-05-19)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-05-19)*
  - [144.32.124.37](https://www.virustotal.com/gui/ip-address/144.32.124.37) *(Date: 2025-03-29)*
  - [144.32.124.18](https://www.virustotal.com/gui/ip-address/144.32.124.18) *(Date: 2023-02-07)*
  - [144.32.123.53](https://www.virustotal.com/gui/ip-address/144.32.123.53) *(Date: 2019-11-21)*
  - [144.32.125.209](https://www.virustotal.com/gui/ip-address/144.32.125.209) *(Date: 2019-05-21)*
  - [144.32.125.19](https://www.virustotal.com/gui/ip-address/144.32.125.19) *(Date: 2013-04-08)*
- **Subdomains**:
  - [ingest.archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/ingest.archaeologydataservice.ac.uk)
  - [data.archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/data.archaeologydataservice.ac.uk)
  - [mapserver.archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/mapserver.archaeologydataservice.ac.uk)
  - [www.archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/www.archaeologydataservice.ac.uk)
  - [guides.archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/guides.archaeologydataservice.ac.uk)
  - [archaeologydataservice.ac.uk](https://www.virustotal.com/gui/domain/archaeologydataservice.ac.uk)
---
## Target (DOMAIN): [bestofu.ac.uk](https://www.virustotal.com/gui/domain/bestofu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [216.239.32.21](https://www.virustotal.com/gui/ip-address/216.239.32.21) *(Date: 2019-11-06)*
  - [216.239.38.21](https://www.virustotal.com/gui/ip-address/216.239.38.21) *(Date: 2019-11-06)*
  - [216.239.34.21](https://www.virustotal.com/gui/ip-address/216.239.34.21) *(Date: 2019-11-06)*
  - [216.239.36.21](https://www.virustotal.com/gui/ip-address/216.239.36.21) *(Date: 2019-11-06)*
- **Subdomains**:
  - [www.bestofu.ac.uk](https://www.virustotal.com/gui/domain/www.bestofu.ac.uk)
---
## Target (DOMAIN): [bioyork.ac.uk](https://www.virustotal.com/gui/domain/bioyork.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [144.32.128.60](https://www.virustotal.com/gui/ip-address/144.32.128.60) *(Date: 2025-03-18)*
---
## Target (DOMAIN): [cvma.ac.uk](https://www.virustotal.com/gui/domain/cvma.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cvma.ac.uk/](https://www.virustotal.com/gui/url/3f577389d369531032854b686683fc301fb993a54b44f2c595cc7746ccdb66c4) *(Verdict: 0/93 malicious)*
  - [https://cvma.ac.uk/](https://www.virustotal.com/gui/url/a1103425dcdf7431be99a52c5f84c9dfafb770d1a4913854d7787d04fa82530d) *(Verdict: 0/93 malicious)*
  - [https://www.cvma.ac.uk/](https://www.virustotal.com/gui/url/0cd6ba56992ffd226f6248615ce4a11fc6ad4cff2635d359c3b5754890f9bd8a) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [images.cvma.ac.uk](https://www.virustotal.com/gui/domain/images.cvma.ac.uk)
  - [dbmi.cvma.ac.uk](https://www.virustotal.com/gui/domain/dbmi.cvma.ac.uk)
  - [www.cvma.ac.uk](https://www.virustotal.com/gui/domain/www.cvma.ac.uk)
---
## Target (DOMAIN): [debs.ac.uk](https://www.virustotal.com/gui/domain/debs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://debs.ac.uk/monumenttypes.html](https://www.virustotal.com/gui/url/ae6b17c6ce934077fe12e233a93929b8cd9e0daf3a1c5aa53c7868382ce04254) *(Verdict: 0/92 malicious)*
  - [https://www.debs.ac.uk/](https://www.virustotal.com/gui/url/3893b94cd65bb198f44b34fb9be201f9a219972088efa95725e4926e00fcbdbe) *(Verdict: 0/97 malicious)*
  - [https://debs.ac.uk/communitygroups.html](https://www.virustotal.com/gui/url/5844c4967ededef3cb169afad4be61342254a70ef20c3f273c95b5f24ced4094) *(Verdict: 0/98 malicious)*
  - [https://debs.ac.uk/files/Mytum_et_al_2017-RTI.pdf](https://www.virustotal.com/gui/url/5d6e20537a5ca9b6aede98ea651f8800bf35045b5f1be95fb75895f829cc22a9) *(Verdict: 0/97 malicious)*
  - [https://debs.ac.uk/recording.html](https://www.virustotal.com/gui/url/8752cf8cd72e2b164418987ca5f5a3e50497f91ee8630ecc8a776b20f19cc66e) *(Verdict: 0/94 malicious)*
  - [https://debs.ac.uk/planning.html](https://www.virustotal.com/gui/url/014131e214fbe54f1d3eb7a9c46b95dee3b755e30c40db43818efd0c5aa5e089) *(Verdict: 0/91 malicious)*
  - [http://debs.ac.uk/planning.html](https://www.virustotal.com/gui/url/bcf1fc3c5492f6f599373d0fd5cbf38426b2b52df0efcb56d60edbdfa85e13c8) *(Verdict: 0/90 malicious)*
  - [http://debs.ac.uk/monumenttypes.html](https://www.virustotal.com/gui/url/0264e4546bb13658a5d1927e42dfc055111f9765f94cb54729c06d99d2e11bd5) *(Verdict: 0/90 malicious)*
  - [http://debs.ac.uk/](https://www.virustotal.com/gui/url/1fcdc05cb0bc55ee0dd1b40fcd6de83c99da8299980dd43821cd54a136324fda) *(Verdict: 0/90 malicious)*
  - [8d417e1b2388f02379ea72dec208870a8a7946811934ad13eca4b58ca71bfc5b](https://www.virustotal.com/gui/url/8d417e1b2388f02379ea72dec208870a8a7946811934ad13eca4b58ca71bfc5b) *(Verdict: Undetected)*
  - [http://debs.ac.uk/index.html](https://www.virustotal.com/gui/url/14fc49118dff395fe93fab5b3be5d8bc29a522d5172415fc2bf7e81b79f84b31) *(Verdict: 0/93 malicious)*
  - [http://debs.ac.uk/communitygroups.html](https://www.virustotal.com/gui/url/cdfbec1de2d94e699b83d24ce87ca6546df705ee11756695ecfc080e17ac5fe7) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [144.32.124.23](https://www.virustotal.com/gui/ip-address/144.32.124.23) *(Date: 2025-04-05)*
  - [144.32.124.43](https://www.virustotal.com/gui/ip-address/144.32.124.43) *(Date: 2023-01-05)*
  - [144.32.123.41](https://www.virustotal.com/gui/ip-address/144.32.123.41) *(Date: 2020-10-31)*
  - [144.32.124.205](https://www.virustotal.com/gui/ip-address/144.32.124.205) *(Date: 2019-11-05)*
- **Subdomains**:
  - [debs.ac.uk](https://www.virustotal.com/gui/domain/debs.ac.uk)
  - [www.debs.ac.uk](https://www.virustotal.com/gui/domain/www.debs.ac.uk)
---
## Target (DOMAIN): [fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/fusion-cdt.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://fusion-cdt.ac.uk/](https://www.virustotal.com/gui/url/ab7f8e33cbb9db414dff0fef972b32a99eb82d016adaab3b8a23091ba752513f) *(Verdict: 0/92 malicious)*
  - [http://fusion-cdt.ac.uk/](https://www.virustotal.com/gui/url/a9930aeb79297f27293ae3d3e34f23247968b17e5994173282a8deb6e54ae9ea) *(Verdict: 0/92 malicious)*
  - [https://fusion-cdt.ac.uk/fusion-industry-school/previousevents/speakers-2023/](https://www.virustotal.com/gui/url/79fd4fe9f688d2120406293db29a1845d8eace226dede44bd70b4ebef176fa8c) *(Verdict: 0/96 malicious)*
  - [https://fusion-cdt.ac.uk/study-with-us/projects/](https://www.virustotal.com/gui/url/171719292039d83ff98fb1c691529b67ebb5d8273bf82ace5801d1b92a111fa2) *(Verdict: 0/90 malicious)*
  - [https://fusion-cdt.ac.uk/student/alexander-liptak/](https://www.virustotal.com/gui/url/c12461b5de18f106231da314d1a881804f1cd1d55f50f80f1dc8d7802542be9f) *(Verdict: 0/90 malicious)*
  - [https://fusion-cdt.ac.uk/research/magnetic-confinement-fusion/](https://www.virustotal.com/gui/url/aaf5ba1fc64282101fb44cfc3d22fe069c618829d7b69a6342602a1e023888f9) *(Verdict: 0/90 malicious)*
  - [https://fusion-cdt.ac.uk/student/francesco-ferroni/](https://www.virustotal.com/gui/url/f4b4e5c53d0a6b16fa6d557234438624f8905cc5f4da134366237881bf7dec02) *(Verdict: 0/90 malicious)*
  - [https://fusion-cdt.ac.uk/student/eleanor-tubman/](https://www.virustotal.com/gui/url/e0a5fedd226dbcac9a9daf64397533ec21ed3a77f93c0212277b67579fa84698) *(Verdict: 0/88 malicious)*
  - [https://fusion-cdt.ac.uk/student/lara-debenham/](https://www.virustotal.com/gui/url/b4c55435fbdb6025e5f501078c819a838224a6f2d5587e648deea6f09f892dad) *(Verdict: 0/89 malicious)*
  - [https://fusion-cdt.ac.uk/research/low-temperature-plasmas/](https://www.virustotal.com/gui/url/674c86c37c05e464ba80bccbd1028e445fcf18971483597a327c51d3a4402379) *(Verdict: 0/88 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2021-02-18)*
  - [5.134.8.160](https://www.virustotal.com/gui/ip-address/5.134.8.160) *(Date: 2020-02-18)*
  - [91.102.64.132](https://www.virustotal.com/gui/ip-address/91.102.64.132) *(Date: 2019-08-26)*
- **Subdomains**:
  - [dev.fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/dev.fusion-cdt.ac.uk)
  - [student.fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/student.fusion-cdt.ac.uk)
  - [staff.fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/staff.fusion-cdt.ac.uk)
  - [fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/fusion-cdt.ac.uk)
  - [webmail.fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/webmail.fusion-cdt.ac.uk)
  - [www.fusion-cdt.ac.uk](https://www.virustotal.com/gui/domain/www.fusion-cdt.ac.uk)
---
## Target (DOMAIN): [generationresearch.ac.uk](https://www.virustotal.com/gui/domain/generationresearch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://generationresearch.ac.uk/mres-and-phd-studentships](https://www.virustotal.com/gui/url/5e2580635b94ac6b21afa6797d7877339da4a1562f4fc5b124a91b4f4e414143) *(Verdict: 0/95 malicious)*
  - [https://generationresearch.ac.uk/summer-studentships/york-students/](https://www.virustotal.com/gui/url/8cdda8bb9e4a017298810e1864445c1f71bced5d2728c77bc62407bedef10354) *(Verdict: 0/97 malicious)*
  - [https://generationresearch.ac.uk/summer-studentships/](https://www.virustotal.com/gui/url/305eaaaa59c23f257dc58d669fa3504d6c9e0c7cbadfb7988fe6364ba49cdd8c) *(Verdict: 0/96 malicious)*
  - [https://generationresearch.ac.uk/studentships/understanding-the-value-of-community-food-programmes-2/](https://www.virustotal.com/gui/url/231f71f8882050827e3c2ac25fbb6f4f06d3d68102928c7808bc1eecf12d736c) *(Verdict: 0/96 malicious)*
  - [https://generationresearch.ac.uk/studentships/investigating-why-birds-crossed-the-k-pg-boundary-as-a-model-of-mass-extinction-survival/](https://www.virustotal.com/gui/url/803180be1e4716124f7da814cbce36e966a879b0d5c509874efc69b2cb91e8cb) *(Verdict: 0/96 malicious)*
  - [https://generationresearch.ac.uk/studentships/14-manipulating-resource-flow-between-parasites-and-mutualists-of-crop-plants-2/](https://www.virustotal.com/gui/url/e6d7c2ae8ae636a5079cda90dc8ea331c88f3e878c377c30b050b1fef351864f) *(Verdict: 0/94 malicious)*
  - [https://generationresearch.ac.uk/wp-content/themes/pro/framework/dist/js/site/x.js](https://www.virustotal.com/gui/url/f9312d63cdbfc49cbbde4fa28ed73be51b477cad934e39add86f07ff23ce9dd1) *(Verdict: 0/95 malicious)*
  - [http://generationresearch.ac.uk/](https://www.virustotal.com/gui/url/98e8e85096bd997a9c601e982ac36949b2dd16d7b5fca732c3a9e5f87b59f2e9) *(Verdict: 0/95 malicious)*
  - [https://generationresearch.ac.uk/about-us/](https://www.virustotal.com/gui/url/5afcb2c50012a176176bdee78660d2ae341f21357ebe62fdebce46665639b0dc) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [198.202.211.1](https://www.virustotal.com/gui/ip-address/198.202.211.1) *(Date: 2026-03-17)*
  - [104.21.9.185](https://www.virustotal.com/gui/ip-address/104.21.9.185) *(Date: 2023-03-10)*
  - [172.67.143.104](https://www.virustotal.com/gui/ip-address/172.67.143.104) *(Date: 2023-03-10)*
- **Subdomains**:
  - [www.generationresearch.ac.uk](https://www.virustotal.com/gui/domain/www.generationresearch.ac.uk)
  - [generationresearch.ac.uk](https://www.virustotal.com/gui/domain/generationresearch.ac.uk)
---
## Target (DOMAIN): [heritagesciencedataservice.ac.uk](https://www.virustotal.com/gui/domain/heritagesciencedataservice.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://heritagesciencedataservice.ac.uk/](https://www.virustotal.com/gui/url/35afc4338803ec4f8528015eaef73205aa3ff5dda425f984cb3ea9732f97c246) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [144.32.124.33](https://www.virustotal.com/gui/ip-address/144.32.124.33) *(Date: 2025-02-04)*
  - [144.32.124.43](https://www.virustotal.com/gui/ip-address/144.32.124.43) *(Date: 2024-07-18)*
- **Subdomains**:
  - [www.heritagesciencedataservice.ac.uk](https://www.virustotal.com/gui/domain/www.heritagesciencedataservice.ac.uk)
---
## Target (DOMAIN): [hsds.ac.uk](https://www.virustotal.com/gui/domain/hsds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://hsds.ac.uk/](https://www.virustotal.com/gui/url/dbaa05ac497d435eb008c51f7ecef9c258bd795f83239e9bca476f113367ec83) *(Verdict: 0/93 malicious)*
  - [https://hsds.ac.uk/about/the-organisation/](https://www.virustotal.com/gui/url/ea3ba3d0439354b4ee616f74fc1b5c0cf7de2aecb8234a408aa80feced460d9a) *(Verdict: 0/91 malicious)*
  - [https://hsds.ac.uk/services-catalogue](https://www.virustotal.com/gui/url/dbc4c3e8e90a553e4f39251d47f10edfe08b9e8862cf1bc93052e3b9149d23b7) *(Verdict: 0/95 malicious)*
  - [http://hsds.ac.uk/](https://www.virustotal.com/gui/url/f2ddc27a2a90ebe3c9f6565a4f4adebc7d66924eae3502e23d93a540d56fabd0) *(Verdict: 0/97 malicious)*
  - [https://hsds.ac.uk/help-guidance/what-is-heritage-science/](https://www.virustotal.com/gui/url/48257c4c7b4069e672b9e9af0fd6bb110f17eb41cda75d17c509a4898d623d1d) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.170.229](https://www.virustotal.com/gui/ip-address/172.67.170.229) *(Date: 2025-05-29)*
  - [104.21.28.153](https://www.virustotal.com/gui/ip-address/104.21.28.153) *(Date: 2025-05-29)*
  - [144.32.124.33](https://www.virustotal.com/gui/ip-address/144.32.124.33) *(Date: 2025-02-04)*
  - [144.32.124.43](https://www.virustotal.com/gui/ip-address/144.32.124.43) *(Date: 2024-08-09)*
- **Subdomains**:
  - [hsds.ac.uk](https://www.virustotal.com/gui/domain/hsds.ac.uk)
  - [www.hsds.ac.uk](https://www.virustotal.com/gui/domain/www.hsds.ac.uk)
---
## Target (DOMAIN): [hyms.ac.uk](https://www.virustotal.com/gui/domain/hyms.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://howto.hyms.ac.uk/](https://www.virustotal.com/gui/url/698c96ba3de5565fca1fcb46b9dc782d334b95cfae1421e3e6d9bf546420acf7) *(Verdict: 0/92 malicious)*
  - [https://www.hyms.ac.uk/](https://www.virustotal.com/gui/url/24513259b61f09d1916bed3cf27e85bdfffb3295651181eca544b4b7245f9fe9) *(Verdict: 0/92 malicious)*
  - [http://hyms.ac.uk/](https://www.virustotal.com/gui/url/9dd779e9ab1fe9d5e16526438482a941e0b36f879c5ba36275fe9865cc6d6ed1) *(Verdict: 0/92 malicious)*
  - [https://hyms.ac.uk/](https://www.virustotal.com/gui/url/675c7b732cf01da432e18c69dcc77fdefed458f8d91913373eb2cf291ee65f58) *(Verdict: 0/92 malicious)*
  - [http://www.hyms.ac.uk/](https://www.virustotal.com/gui/url/e18d558ac965fc65a6ea180e11bad72fa3a0f53edbca4880b07af2d0699fbecc) *(Verdict: 0/97 malicious)*
  - [http://people.hyms.ac.uk/](https://www.virustotal.com/gui/url/90fedf697f00a6c32deb927c24a40074ccdbfa0a8ee7e90e1a8256172fdbc12d) *(Verdict: 0/97 malicious)*
  - [https://opencampus.hyms.ac.uk/](https://www.virustotal.com/gui/url/7d9b4ee11c3b44b6bb873ebaf3dfad0239d11afdceb0e3c3fba1d800d9662949) *(Verdict: 0/97 malicious)*
  - [https://hyms.ac.uk/site-elements/img/logo/hyms-logo.svg](https://www.virustotal.com/gui/url/b3bff36cb0e9e047be2920e4f7278ae2bd55a1e588f3c6fbd40fe7f2c2a02d07) *(Verdict: 0/93 malicious)*
  - [https://hyms.ac.uk/...](https://www.virustotal.com/gui/url/a9e30c91184fc9825fd94b04cf24622ab177a1a504132c4dc8841192454c3e32) *(Verdict: 0/79 malicious)*
- **Communicating Malicious Files**:
  - [Wextract (3656f8a2d103...)](https://www.virustotal.com/gui/file/3656f8a2d103edf862b12b014646e6064bbec245abea4ecf363e6ae789c0f517) *(Verdict: 57/75 malicious)*
  - [C:\Windows\wm50sp.exe (b9664a78d3be...)](https://www.virustotal.com/gui/file/b9664a78d3bec6a251036f4b1c6a6c2614974a821f00a3696462c7e99649550d) *(Verdict: 55/74 malicious)*
- **IP / Domain Resolutions**:
  - [185.18.139.8](https://www.virustotal.com/gui/ip-address/185.18.139.8) *(Date: 2019-12-04)*
  - [194.83.247.23](https://www.virustotal.com/gui/ip-address/194.83.247.23) *(Date: 2015-07-22)*
  - [194.83.246.57](https://www.virustotal.com/gui/ip-address/194.83.246.57) *(Date: 2014-09-02)*
- **Subdomains**:
  - [spotlight.hyms.ac.uk](https://www.virustotal.com/gui/domain/spotlight.hyms.ac.uk)
  - [hymscf0.hyms.ac.uk](https://www.virustotal.com/gui/domain/hymscf0.hyms.ac.uk)
  - [hymscf2.hyms.ac.uk](https://www.virustotal.com/gui/domain/hymscf2.hyms.ac.uk)
  - [ldap1.hyms.ac.uk](https://www.virustotal.com/gui/domain/ldap1.hyms.ac.uk)
  - [hapi.hyms.ac.uk](https://www.virustotal.com/gui/domain/hapi.hyms.ac.uk)
  - [studentsupport.hyms.ac.uk](https://www.virustotal.com/gui/domain/studentsupport.hyms.ac.uk)
  - [catalyst.hyms.ac.uk](https://www.virustotal.com/gui/domain/catalyst.hyms.ac.uk)
  - [test-www.hyms.ac.uk](https://www.virustotal.com/gui/domain/test-www.hyms.ac.uk)
  - [hymsechofed0.hyms.ac.uk](https://www.virustotal.com/gui/domain/hymsechofed0.hyms.ac.uk)
  - [hymshapi1.hyms.ac.uk](https://www.virustotal.com/gui/domain/hymshapi1.hyms.ac.uk)
  - [studentgroups.hyms.ac.uk](https://www.virustotal.com/gui/domain/studentgroups.hyms.ac.uk)
  - [tutortraining.hyms.ac.uk](https://www.virustotal.com/gui/domain/tutortraining.hyms.ac.uk)
  - [people.hyms.ac.uk](https://www.virustotal.com/gui/domain/people.hyms.ac.uk)
  - [yorktime2.hyms.ac.uk](https://www.virustotal.com/gui/domain/yorktime2.hyms.ac.uk)
  - [hymsysnmp1.hyms.ac.uk](https://www.virustotal.com/gui/domain/hymsysnmp1.hyms.ac.uk)
---
## Target (DOMAIN): [intarch.ac.uk](https://www.virustotal.com/gui/domain/intarch.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://intarch.ac.uk/journal/issue48/9/1.html](https://www.virustotal.com/gui/url/e9672138f86d512424082322febd992b73c6c8ee215cbc36f3a38fbe4bad20eb) *(Verdict: 0/92 malicious)*
  - [https://intarch.ac.uk/](https://www.virustotal.com/gui/url/8ef24f19abf078b6c6644600e4423b2c657d480959c37f21dee0cd5523b4d1f6) *(Verdict: 0/92 malicious)*
  - [http://intarch.ac.uk/](https://www.virustotal.com/gui/url/91cd82a51b7d6720f5f7dae27685a3c3dfbe1ec69012e8cfb5ecd9c809c2e477) *(Verdict: 0/92 malicious)*
  - [http://intarch.ac.uk/journal/issue15/orton_index.html](https://www.virustotal.com/gui/url/5ef194b8083d8b48ecd3a9dc7e5a05d9fd6239dcad5e0cfebf98a854943502de) *(Verdict: 0/92 malicious)*
  - [https://intarch.ac.uk/journal/issue41/8/](https://www.virustotal.com/gui/url/af77d6ce472fcca480b0d2ce4c55c502cfa86018d7a46bf9e1de94d28fc44b65) *(Verdict: 0/92 malicious)*
  - [http://intarch.ac.uk/journal/issue7/buck/](https://www.virustotal.com/gui/url/b4bd054aede91b6561b72c09171130078c2caece1b74d4dc330cb9ff72f92628) *(Verdict: 0/92 malicious)*
  - [http://intarch.ac.uk/journal/issue40/2/](https://www.virustotal.com/gui/url/2dddd01c921c992d33d2f70c40ff6a5036bb370bc60912ff2139488f9fde8057) *(Verdict: 0/91 malicious)*
  - [http://intarch.ac.uk/journal/issue6/mcdavid/toc.html](https://www.virustotal.com/gui/url/402167710bb344e668731e7c7f7d9e9781c47471ec05bb59c4870265b8460e20) *(Verdict: 0/93 malicious)*
  - [https://intarch.ac.uk/journal/issue9/knappett](https://www.virustotal.com/gui/url/6342d1b5c8c7e63e0f1f875eecd3ea0862fabe56de941627191615a6b0e8886e) *(Verdict: 0/93 malicious)*
  - [http://intarch.ac.uk/journal/issue9/knappett](https://www.virustotal.com/gui/url/bfc1054104391253702a4d31efaec41d9ad5a4f58b7ae312c12c2f6ba4735621) *(Verdict: 0/93 malicious)*
  - [http://intarch.ac.uk/journal/issue42/3/index.html](https://www.virustotal.com/gui/url/1c8b5ae39cc6e4698a917268c6dc30126e8d791cd666a5ddf3ab6b00f6ab1e5e) *(Verdict: 0/92 malicious)*
  - [https://intarch.ac.uk/journal/issue65/7/](https://www.virustotal.com/gui/url/d6cddbd5a1ff8061b25d67880f26939ecb00114a75f588786ddba26ebfeebea9) *(Verdict: 0/92 malicious)*
  - [http://intarch.ac.uk/journal/issue2/daniels/index.html](https://www.virustotal.com/gui/url/e417fc11fa13e2c00ef69d2ca1816046c6dd3b2ab84c2155534a92ec5ecac68c) *(Verdict: 0/92 malicious)*
  - [https://intarch.ac.uk/journal/issue57/17/](https://www.virustotal.com/gui/url/d3c036f05257d9d0de06e94dc36e2337fbc3dcbb4e98b66d906429e2f443cdb7) *(Verdict: 0/91 malicious)*
  - [https://intarch.ac.uk/journal/issue72/](https://www.virustotal.com/gui/url/4640df4c7bf22833b3078d62fab8382230e8ea112dc535c0fb9f0713a056d883) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.199.253](https://www.virustotal.com/gui/ip-address/172.67.199.253) *(Date: 2025-06-13)*
  - [104.21.44.130](https://www.virustotal.com/gui/ip-address/104.21.44.130) *(Date: 2025-06-13)*
  - [144.32.124.74](https://www.virustotal.com/gui/ip-address/144.32.124.74) *(Date: 2023-05-31)*
  - [144.32.123.139](https://www.virustotal.com/gui/ip-address/144.32.123.139) *(Date: 2019-11-01)*
  - [144.32.125.236](https://www.virustotal.com/gui/ip-address/144.32.125.236) *(Date: 2019-06-15)*
  - [144.32.125.30](https://www.virustotal.com/gui/ip-address/144.32.125.30) *(Date: 2014-03-17)*
- **Subdomains**:
  - [www.intarch.ac.uk](https://www.virustotal.com/gui/domain/www.intarch.ac.uk)
  - [intarch.ac.uk](https://www.virustotal.com/gui/domain/intarch.ac.uk)
---
## Target (DOMAIN): [n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/n8agrifood.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://n8agrifood.ac.uk/](https://www.virustotal.com/gui/url/edfd88540fa3c041844a31a8a4f2b7a5393ac766512271b18e301dd5df0c39e5) *(Verdict: 0/92 malicious)*
  - [https://n8agrifood.ac.uk/](https://www.virustotal.com/gui/url/6f8d1669e314a0296617b9d2a47215e22bfd02a4e2d3ac5463c6e447bffef22f) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.246.24.25](https://www.virustotal.com/gui/ip-address/35.246.24.25) *(Date: 2022-02-14)*
  - [109.123.101.253](https://www.virustotal.com/gui/ip-address/109.123.101.253) *(Date: 2019-11-15)*
  - [91.102.64.151](https://www.virustotal.com/gui/ip-address/91.102.64.151) *(Date: 2015-09-29)*
- **Subdomains**:
  - [n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/n8agrifood.ac.uk)
  - [policyhub.n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/policyhub.n8agrifood.ac.uk)
  - [2019.n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/2019.n8agrifood.ac.uk)
  - [dev23.n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/dev23.n8agrifood.ac.uk)
  - [www.n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/www.n8agrifood.ac.uk)
  - [mail.n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/mail.n8agrifood.ac.uk)
  - [dev.n8agrifood.ac.uk](https://www.virustotal.com/gui/domain/dev.n8agrifood.ac.uk)
---
## Target (DOMAIN): [oasis.ac.uk](https://www.virustotal.com/gui/domain/oasis.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://oasis.ac.uk/](https://www.virustotal.com/gui/url/3879859a0fa7f15f9bb6667fb47c006906162a9d813b838ae01033cc9c33d371) *(Verdict: 0/93 malicious)*
  - [https://oasis.ac.uk/int/](https://www.virustotal.com/gui/url/cd151fd7e4abd4c6b8bf7c474fdd649957bef4740478a56b9269fed8f3806a91) *(Verdict: 0/91 malicious)*
  - [https://oasis.ac.uk/dashboard/](https://www.virustotal.com/gui/url/b70b9770cd4e795d7b56feddf0bac2fd11e004e23e053726009cfe08205c81e1) *(Verdict: 0/91 malicious)*
  - [https://oasis.ac.uk/form/form.cfm](https://www.virustotal.com/gui/url/582d11fbeebff3b5b59aaa54d0bfea33325c6ad7a43d36cd2cacd774d6d79722) *(Verdict: 0/94 malicious)*
  - [https://oasis.ac.uk/dashboard/index.xhtml](https://www.virustotal.com/gui/url/ed8a3161e2a5a185c5f3aefa48665fee49e32a6756be120a8a451dcf76a28619) *(Verdict: 0/96 malicious)*
  - [https://oasis.ac.uk/dashboard/login.xhtml](https://www.virustotal.com/gui/url/7eac14a1ed379d4d468e6783ac2043b6013088e224d0cdc3312ab34e938e47ed) *(Verdict: 0/94 malicious)*
  - [https://oasis.ac.uk/?sn=1](https://www.virustotal.com/gui/url/82f4a997532a6de29c09f842d3b016e7b50f205812602804ecadd50878f29cff) *(Verdict: 0/94 malicious)*
  - [https://oasis.ac.uk/login.xhtml?continue=true](https://www.virustotal.com/gui/url/db17dcf1348b6f75fe4270410ada98f670af3f066ed5652c30c887a65fb4e0bd) *(Verdict: 0/94 malicious)*
  - [https://oasis.ac.uk/?id=oas](https://www.virustotal.com/gui/url/6f8b661b8a6b3486456cbd269a928acc729a999e530276a9d923dc5530fe64df) *(Verdict: 0/92 malicious)*
  - [https://oasis.ac.uk/form/choose_country.cfm?CFID=eebffdae-e66e-4355-8888-1ed5026e7c92&CFTOKEN=0](https://www.virustotal.com/gui/url/f5ed547634163ac3921c1127aa6b6cf1108e11a84726feef6febb2c8d41d213f) *(Verdict: 0/90 malicious)*
  - [https://oasis.ac.uk/form/](https://www.virustotal.com/gui/url/ac27625571ded011d92c80201e643f543148ea7b540cf7b1daab990cdcb93903) *(Verdict: 0/89 malicious)*
  - [https://oasis.ac.uk/login.xhtml](https://www.virustotal.com/gui/url/7609293c4d10a904211460f2526e5630fdb75ee45bea01f270fc0d397ae5f9a2) *(Verdict: 0/95 malicious)*
  - [https://oasis.ac.uk/int/project/](https://www.virustotal.com/gui/url/715b9d1a2168af6133f07b3fe6d377c47671cdc6b1f2c622d62ddcc6581a5c80) *(Verdict: 0/92 malicious)*
  - [http://oasis.ac.uk/england/](https://www.virustotal.com/gui/url/7d11aa30fd03159b75deb11b81ebe4cf7f3f8375bd151511e6329e9b7132b057) *(Verdict: 0/92 malicious)*
  - [https://oasis.ac.uk/form/stats.cfm](https://www.virustotal.com/gui/url/0c087f150ccf591212c37524b05d79eb7e265449e7cb8aff92f5ac2ff800b1ef) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [144.32.124.84](https://www.virustotal.com/gui/ip-address/144.32.124.84) *(Date: 2023-05-02)*
  - [144.32.123.5](https://www.virustotal.com/gui/ip-address/144.32.123.5) *(Date: 2019-10-22)*
  - [144.32.124.2](https://www.virustotal.com/gui/ip-address/144.32.124.2) *(Date: 2019-08-23)*
  - [144.32.125.30](https://www.virustotal.com/gui/ip-address/144.32.125.30) *(Date: 2014-07-25)*
- **Subdomains**:
  - [docs.oasis.ac.uk](https://www.virustotal.com/gui/domain/docs.oasis.ac.uk)
  - [api.oasis.ac.uk](https://www.virustotal.com/gui/domain/api.oasis.ac.uk)
  - [www.oasis.ac.uk](https://www.virustotal.com/gui/domain/www.oasis.ac.uk)
  - [oasis.ac.uk](https://www.virustotal.com/gui/domain/oasis.ac.uk)
---
## Target (DOMAIN): [panda.ac.uk](https://www.virustotal.com/gui/domain/panda.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://panda.ac.uk/log-in/](https://www.virustotal.com/gui/url/95dac0a8a31fd9777060f0bf6c97cd56963b888f56ddc634a71d08c33f32ffd2) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [35.214.113.147](https://www.virustotal.com/gui/ip-address/35.214.113.147) *(Date: 2026-05-02)*
  - [147.143.2.199](https://www.virustotal.com/gui/ip-address/147.143.2.199) *(Date: 2026-03-26)*
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2021-01-11)*
  - [5.134.8.160](https://www.virustotal.com/gui/ip-address/5.134.8.160) *(Date: 2020-03-20)*
- **Subdomains**:
  - [www.panda.ac.uk](https://www.virustotal.com/gui/domain/www.panda.ac.uk)
---
## Target (DOMAIN): [pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/pilgrimageandcathedrals.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pilgrimageandcathedrals.ac.uk/](https://www.virustotal.com/gui/url/688b76e3140ed1b4fef0d21d32060fb3c3b22b81566670634657357512d151a5) *(Verdict: 0/92 malicious)*
  - [http://pilgrimageandcathedrals.ac.uk/](https://www.virustotal.com/gui/url/35bb5157bbf2538a0b22a96397be197183a9213f8fccf16ae7a14f9e3145e677) *(Verdict: 0/92 malicious)*
  - [https://pilgrimageandcathedrals.ac.uk/blog/st-thomas-and-peacock-1439813031](https://www.virustotal.com/gui/url/7d44020724644df6706eed9c58f6198c2e0f0f7165fb4aa33c7bd53ae5693b26) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2021-01-14)*
  - [5.134.8.160](https://www.virustotal.com/gui/ip-address/5.134.8.160) *(Date: 2020-06-25)*
  - [212.48.68.54](https://www.virustotal.com/gui/ip-address/212.48.68.54) *(Date: 2019-10-21)*
  - [109.234.194.138](https://www.virustotal.com/gui/ip-address/109.234.194.138) *(Date: 2018-07-06)*
- **Subdomains**:
  - [pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/pilgrimageandcathedrals.ac.uk)
  - [webdisk.pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/webdisk.pilgrimageandcathedrals.ac.uk)
  - [cpanel.pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/cpanel.pilgrimageandcathedrals.ac.uk)
  - [webmail.pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/webmail.pilgrimageandcathedrals.ac.uk)
  - [cpcalendars.pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.pilgrimageandcathedrals.ac.uk)
  - [mail.pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/mail.pilgrimageandcathedrals.ac.uk)
  - [www.pilgrimageandcathedrals.ac.uk](https://www.virustotal.com/gui/domain/www.pilgrimageandcathedrals.ac.uk)
---
## Target (DOMAIN): [pilgrimagestudies.ac.uk](https://www.virustotal.com/gui/domain/pilgrimagestudies.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://pilgrimagestudies.ac.uk/](https://www.virustotal.com/gui/url/be60bdece430bfc184491b74722cde0bb6c59c5591a487e6d755c138ed297d47) *(Verdict: 0/92 malicious)*
  - [https://pilgrimagestudies.ac.uk/](https://www.virustotal.com/gui/url/ddee1b5ba80f69f5ff006677e57ad2463f2a941c91475a5eb1ac850b03a40b49) *(Verdict: 0/92 malicious)*
  - [https://pilgrimagestudies.ac.uk/node/1082](https://www.virustotal.com/gui/url/4ba3e95646e31d546b6d8356449313df502669a991744bc31ec19811fffbdf2c) *(Verdict: 0/98 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2021-01-14)*
  - [5.134.8.160](https://www.virustotal.com/gui/ip-address/5.134.8.160) *(Date: 2020-06-25)*
  - [212.48.68.54](https://www.virustotal.com/gui/ip-address/212.48.68.54) *(Date: 2019-10-21)*
  - [109.234.194.138](https://www.virustotal.com/gui/ip-address/109.234.194.138) *(Date: 2018-09-06)*
- **Subdomains**:
  - [pilgrimagestudies.ac.uk](https://www.virustotal.com/gui/domain/pilgrimagestudies.ac.uk)
  - [mail.pilgrimagestudies.ac.uk](https://www.virustotal.com/gui/domain/mail.pilgrimagestudies.ac.uk)
  - [www.pilgrimagestudies.ac.uk](https://www.virustotal.com/gui/domain/www.pilgrimagestudies.ac.uk)
---
## Target (DOMAIN): [realsupply.ac.uk](https://www.virustotal.com/gui/domain/realsupply.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://realsupply.ac.uk/about/](https://www.virustotal.com/gui/url/99200fa0d71de561dbbaa86b756ea61fc3960da6a4b7aacdb0e4106462c459f3) *(Verdict: 0/95 malicious)*
  - [https://realsupply.ac.uk/](https://www.virustotal.com/gui/url/c57edccdc400a9b020a7adccb7aa2057e0720ddefa30d09769580f6174c7d052) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.22.121](https://www.virustotal.com/gui/ip-address/62.182.22.121) *(Date: 2024-11-01)*
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2023-11-08)*
  - [185.230.63.186](https://www.virustotal.com/gui/ip-address/185.230.63.186) *(Date: 2023-11-08)*
  - [185.230.63.171](https://www.virustotal.com/gui/ip-address/185.230.63.171) *(Date: 2023-11-08)*
- **Subdomains**:
  - [autoconfig.realsupply.ac.uk](https://www.virustotal.com/gui/domain/autoconfig.realsupply.ac.uk)
  - [realsupply.ac.uk](https://www.virustotal.com/gui/domain/realsupply.ac.uk)
  - [cpcontacts.realsupply.ac.uk](https://www.virustotal.com/gui/domain/cpcontacts.realsupply.ac.uk)
  - [cpanel.realsupply.ac.uk](https://www.virustotal.com/gui/domain/cpanel.realsupply.ac.uk)
  - [autodiscover.realsupply.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.realsupply.ac.uk)
  - [mail.realsupply.ac.uk](https://www.virustotal.com/gui/domain/mail.realsupply.ac.uk)
  - [dev.realsupply.ac.uk](https://www.virustotal.com/gui/domain/dev.realsupply.ac.uk)
  - [cpcalendars.realsupply.ac.uk](https://www.virustotal.com/gui/domain/cpcalendars.realsupply.ac.uk)
  - [webmail.realsupply.ac.uk](https://www.virustotal.com/gui/domain/webmail.realsupply.ac.uk)
  - [webdisk.realsupply.ac.uk](https://www.virustotal.com/gui/domain/webdisk.realsupply.ac.uk)
  - [www.realsupply.ac.uk](https://www.virustotal.com/gui/domain/www.realsupply.ac.uk)
---
## Target (DOMAIN): [rsvp.ac.uk](https://www.virustotal.com/gui/domain/rsvp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://www.rsvp.ac.uk/](https://www.virustotal.com/gui/url/2d8a4b66c4978ef551266b5c6071a8b2d3f45162ef3b6d6644af5feba875c077) *(Verdict: 0/92 malicious)*
  - [http://www.rsvp.ac.uk/](https://www.virustotal.com/gui/url/3708c43b832944e0ba0027a7c1fb3e832247ca03729624206d6ab9407260a51c) *(Verdict: 0/92 malicious)*
  - [http://rsvp.ac.uk/](https://www.virustotal.com/gui/url/ec67781103d45c737f7397026a32069af8519dafffc8ed947d35bf19897ae2ca) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [185.230.63.107](https://www.virustotal.com/gui/ip-address/185.230.63.107) *(Date: 2024-02-10)*
- **Subdomains**:
  - [www.rsvp.ac.uk](https://www.virustotal.com/gui/domain/www.rsvp.ac.uk)
---
## Target (DOMAIN): [sdds.ac.uk](https://www.virustotal.com/gui/domain/sdds.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://sdds.ac.uk/news/meet-the-team-director-david-zendle/](https://www.virustotal.com/gui/url/a5dd27c95844acc7c113cf3c1e7effc922c17a660ef6056d7b5da24d8c44ae33) *(Verdict: 0/92 malicious)*
  - [http://sdds.ac.uk/](https://www.virustotal.com/gui/url/33cb89398c63080ed87643187bf3949f8cdc4558fefe0f88b300978a4fe21496) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [172.66.150.186](https://www.virustotal.com/gui/ip-address/172.66.150.186) *(Date: 2025-11-24)*
  - [104.20.34.169](https://www.virustotal.com/gui/ip-address/104.20.34.169) *(Date: 2025-11-24)*
  - [104.21.32.1](https://www.virustotal.com/gui/ip-address/104.21.32.1) *(Date: 2025-07-13)*
  - [104.21.96.1](https://www.virustotal.com/gui/ip-address/104.21.96.1) *(Date: 2025-07-13)*
  - [104.21.64.1](https://www.virustotal.com/gui/ip-address/104.21.64.1) *(Date: 2025-07-13)*
  - [104.21.80.1](https://www.virustotal.com/gui/ip-address/104.21.80.1) *(Date: 2025-07-13)*
  - [104.21.48.1](https://www.virustotal.com/gui/ip-address/104.21.48.1) *(Date: 2025-07-13)*
  - [104.21.112.1](https://www.virustotal.com/gui/ip-address/104.21.112.1) *(Date: 2025-07-13)*
  - [104.21.16.1](https://www.virustotal.com/gui/ip-address/104.21.16.1) *(Date: 2025-07-13)*
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2024-11-29)*
- **Subdomains**:
  - [api.sdds.ac.uk](https://www.virustotal.com/gui/domain/api.sdds.ac.uk)
  - [sdds.ac.uk](https://www.virustotal.com/gui/domain/sdds.ac.uk)
  - [trust.sdds.ac.uk](https://www.virustotal.com/gui/domain/trust.sdds.ac.uk)
  - [donate.sdds.ac.uk](https://www.virustotal.com/gui/domain/donate.sdds.ac.uk)
  - [rebecca-youtube-poc.sdds.ac.uk](https://www.virustotal.com/gui/domain/rebecca-youtube-poc.sdds.ac.uk)
  - [youtube-poc.sdds.ac.uk](https://www.virustotal.com/gui/domain/youtube-poc.sdds.ac.uk)
  - [aws-poc.sdds.ac.uk](https://www.virustotal.com/gui/domain/aws-poc.sdds.ac.uk)
  - [www.sdds.ac.uk](https://www.virustotal.com/gui/domain/www.sdds.ac.uk)
---
## Target (DOMAIN): [seeingthedead.ac.uk](https://www.virustotal.com/gui/domain/seeingthedead.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://seeingthedead.ac.uk/about/team](https://www.virustotal.com/gui/url/829c963decfe6f930c78229be7af0d63e3f6b1cac05e157dc57f3b6bf09aca6e) *(Verdict: 0/94 malicious)*
  - [https://seeingthedead.ac.uk/blog/introducing-project](https://www.virustotal.com/gui/url/a203bfdf294b5caf13ebf0edd2dcc59fc0e37fd060b529f80b406911945a2151) *(Verdict: 0/98 malicious)*
  - [http://seeingthedead.ac.uk/](https://www.virustotal.com/gui/url/464b318130b1e2ea182f09cdbbb88e95fb667ca5c178e00ca1740039be234520) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2025-01-22)*
- **Subdomains**:
  - [seeingthedead.ac.uk](https://www.virustotal.com/gui/domain/seeingthedead.ac.uk)
---
## Target (DOMAIN): [talk-culture.ac.uk](https://www.virustotal.com/gui/domain/talk-culture.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://talk-culture.ac.uk/](https://www.virustotal.com/gui/url/7bc1613db1288e55017c16a246f227844e4874a87e1a5a662402d61a994b1d3b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [88.202.183.160](https://www.virustotal.com/gui/ip-address/88.202.183.160) *(Date: 2025-08-08)*
- **Subdomains**:
  - [www.talk-culture.ac.uk](https://www.virustotal.com/gui/domain/www.talk-culture.ac.uk)
---
## Target (DOMAIN): [tdotp.ac.uk](https://www.virustotal.com/gui/domain/tdotp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://bibliography.tdotp.ac.uk/](https://www.virustotal.com/gui/url/b2b4566d4fddf482c781431500b4af2767a45f558338b4de8976c7b90a8a2650) *(Verdict: 0/92 malicious)*
  - [http://tdotp.ac.uk/](https://www.virustotal.com/gui/url/e119b4fdd6a0852c9d0b1db2c77b662a5d848f178652923545c4b8ed9ee5e1f5) *(Verdict: 0/92 malicious)*
  - [https://bibliography.tdotp.ac.uk/](https://www.virustotal.com/gui/url/f3901d8d1d2d931e44a6fff9b7be3ae690155eedde7d5eb6407f241da8be5545) *(Verdict: 0/96 malicious)*
- **IP / Domain Resolutions**:
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2021-03-06)*
  - [5.134.8.160](https://www.virustotal.com/gui/ip-address/5.134.8.160) *(Date: 2019-12-11)*
- **Subdomains**:
  - [tdotp.ac.uk](https://www.virustotal.com/gui/domain/tdotp.ac.uk)
  - [bibliography.tdotp.ac.uk](https://www.virustotal.com/gui/domain/bibliography.tdotp.ac.uk)
  - [www.tdotp.ac.uk](https://www.virustotal.com/gui/domain/www.tdotp.ac.uk)
---
## Target (DOMAIN): [ushare.ac.uk](https://www.virustotal.com/gui/domain/ushare.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [valuing-voices.ac.uk](https://www.virustotal.com/gui/domain/valuing-voices.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://valuing-voices.ac.uk/resources/inclusive-and-accessible-events-good-practice-guidance/](https://www.virustotal.com/gui/url/b37df2eb0f9581f9f4770e04cea5b6c0c36d7f4b1f408537d772158a5aa54a95) *(Verdict: 0/94 malicious)*
  - [https://valuing-voices.ac.uk/resources/reflection-toolkit/](https://www.virustotal.com/gui/url/bdc498f5731a36909e7c9a693a0565c0e46c8a94c70427c7a1d0f4d875c41691) *(Verdict: 0/98 malicious)*
  - [http://valuing-voices.ac.uk/](https://www.virustotal.com/gui/url/a49c4db40d43adbeade85cf5a8735b3c34b4d22e802506f1d77aca98e2ad4d75) *(Verdict: 0/97 malicious)*
  - [https://valuing-voices.ac.uk/](https://www.virustotal.com/gui/url/cf361ceea255a74b54d6a06c2aca6e8d6931324f7f697079d54ec4c921b9ca3b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [172.67.74.24](https://www.virustotal.com/gui/ip-address/172.67.74.24) *(Date: 2025-07-02)*
  - [104.26.1.81](https://www.virustotal.com/gui/ip-address/104.26.1.81) *(Date: 2025-07-02)*
  - [104.26.0.81](https://www.virustotal.com/gui/ip-address/104.26.0.81) *(Date: 2025-07-02)*
  - [172.67.148.129](https://www.virustotal.com/gui/ip-address/172.67.148.129) *(Date: 2025-05-13)*
  - [104.21.29.60](https://www.virustotal.com/gui/ip-address/104.21.29.60) *(Date: 2025-05-13)*
- **Subdomains**:
  - [valuing-voices.ac.uk](https://www.virustotal.com/gui/domain/valuing-voices.ac.uk)
  - [www.valuing-voices.ac.uk](https://www.virustotal.com/gui/domain/www.valuing-voices.ac.uk)
---
## Target (DOMAIN): [welfareconditionality.ac.uk](https://www.virustotal.com/gui/domain/welfareconditionality.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://welfareconditionality.ac.uk/](https://www.virustotal.com/gui/url/2052f5bd101b0471c12532937f62dabec2c2f9b3f75067af9bf200983b44a597) *(Verdict: 0/92 malicious)*
  - [https://welfareconditionality.ac.uk/](https://www.virustotal.com/gui/url/f8099678c5f42ea0da162310352d2ac3ffda0244ede58b3b971f3572c87f852f) *(Verdict: 0/92 malicious)*
  - [http://www.welfareconditionality.ac.uk/](https://www.virustotal.com/gui/url/76d9f467a3f6b60e9794d615b09f25ec45dc00d9d29f5093c1643a0349b08fa8) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [77.68.95.136](https://www.virustotal.com/gui/ip-address/77.68.95.136) *(Date: 2019-08-15)*
  - [46.101.48.164](https://www.virustotal.com/gui/ip-address/46.101.48.164) *(Date: 2018-08-28)*
- **Subdomains**:
  - [welfareconditionality.ac.uk](https://www.virustotal.com/gui/domain/welfareconditionality.ac.uk)
  - [www.welfareconditionality.ac.uk](https://www.virustotal.com/gui/domain/www.welfareconditionality.ac.uk)
---
## Target (DOMAIN): [wripa.ac.uk](https://www.virustotal.com/gui/domain/wripa.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://wripa.ac.uk/for-students/](https://www.virustotal.com/gui/url/c2c2ccbdc0399fef9a3c1731b20c9f41cc4edc239f70835e75f208772f67c635) *(Verdict: 0/93 malicious)*
  - [https://wripa.ac.uk/for-companies/case-studies/aire-global/](https://www.virustotal.com/gui/url/48a9a876c3cd9e368f5dc12b85746c795e2a76dcf97a6b2c85cf45634c8e2a91) *(Verdict: 0/97 malicious)*
  - [https://wripa.ac.uk/for-students/career-tools/careers-app/computational-physicist/](https://www.virustotal.com/gui/url/4806a65b1b3aa0ab7ed364ff89eacc15ebd0b6f2aa5959ae24659679914719af) *(Verdict: 0/96 malicious)*
  - [https://wripa.ac.uk/for-students/work-experience/](https://www.virustotal.com/gui/url/efcd2fae2993c90f39e6c56f18a0561d711ed80e17c63aa597fc2d4f604b06bd) *(Verdict: 0/96 malicious)*
  - [https://wripa.ac.uk/for-students/student-case-studies/](https://www.virustotal.com/gui/url/617c01bb9d687545b3b19cfa1f575782a0760571d6771465c7487029456f618e) *(Verdict: 0/95 malicious)*
  - [https://wripa.ac.uk/for-students/student-case-studies/daisy-richardson/](https://www.virustotal.com/gui/url/41554d08aa013b2b3c79d92f3caf048b18aa6568458d28c8a029722fd9463585) *(Verdict: 0/90 malicious)*
  - [https://wripa.ac.uk/](https://www.virustotal.com/gui/url/197bb543766bd6cea190693eb1c3beffeab0b8c999c008c943ceb6c0dcd12974) *(Verdict: 0/89 malicious)*
  - [https://wripa.ac.uk/success-stories/year-in-industry/](https://www.virustotal.com/gui/url/5e265e57c11bd07a2e15e61291dad282e9c515bd0b8a8948ffdc0135291fdb2c) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [141.193.213.21](https://www.virustotal.com/gui/ip-address/141.193.213.21) *(Date: 2026-03-28)*
  - [141.193.213.20](https://www.virustotal.com/gui/ip-address/141.193.213.20) *(Date: 2026-03-28)*
  - [85.92.70.250](https://www.virustotal.com/gui/ip-address/85.92.70.250) *(Date: 2021-01-06)*
  - [5.134.8.160](https://www.virustotal.com/gui/ip-address/5.134.8.160) *(Date: 2020-02-28)*
  - [91.102.64.132](https://www.virustotal.com/gui/ip-address/91.102.64.132) *(Date: 2019-09-02)*
- **Subdomains**:
  - [wripa.ac.uk](https://www.virustotal.com/gui/domain/wripa.ac.uk)
  - [mail.wripa.ac.uk](https://www.virustotal.com/gui/domain/mail.wripa.ac.uk)
  - [dev.wripa.ac.uk](https://www.virustotal.com/gui/domain/dev.wripa.ac.uk)
  - [www.wripa.ac.uk](https://www.virustotal.com/gui/domain/www.wripa.ac.uk)
---
## Target (DOMAIN): [wrocah.ac.uk](https://www.virustotal.com/gui/domain/wrocah.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://wrocah.ac.uk/](https://www.virustotal.com/gui/url/de371ce4a7671cfc31f47035e0fb4a47ad67b1250e30aa86e823fc41fff85d0f) *(Verdict: 0/92 malicious)*
  - [https://wrocah.ac.uk/](https://www.virustotal.com/gui/url/161411832c730681c99bad2d149ad77ecdbd7cfebc020264cd5450a3f888e4d0) *(Verdict: 0/92 malicious)*
  - [https://wrocah.ac.uk/about/](https://www.virustotal.com/gui/url/aa423b823f41d7946736a14409fa4b8f014ae4281b77f94a8456cc5d40f5a862) *(Verdict: 0/97 malicious)*
  - [https://wrocah.ac.uk/funding/current-funding-for-2019-2025-students/](https://www.virustotal.com/gui/url/52e96e6c62a63044f5c06dc3cf6560f325df958fb1d6629a647031ce9011e329) *(Verdict: 0/96 malicious)*
  - [https://wrocah.ac.uk/wp-content/uploads/2014/08/StudentUniversityandHostOrganisationResponsibiltiesforWRoCAHTripartiteAgreements.pdf](https://www.virustotal.com/gui/url/04169dea945f36e81e588ba9d610878b613792799ab9defbd6d0be7daedd3753) *(Verdict: 0/95 malicious)*
  - [57446b3d143187d1f688ae08d459698aa5ac0a4cf0b5d76486494cd481f6e922](https://www.virustotal.com/gui/url/57446b3d143187d1f688ae08d459698aa5ac0a4cf0b5d76486494cd481f6e922) *(Verdict: Undetected)*
  - [https://wrocah.ac.uk/funding/wrocah-small-awards/](https://www.virustotal.com/gui/url/3b0715a72ff13217baaf84389d69ce596d88398a995daf0f17549f35d7951cea) *(Verdict: 0/90 malicious)*
  - [https://wrocah.ac.uk/funding/current-funding-for-2019-2023-students/](https://www.virustotal.com/gui/url/3e601ca9db576f5f01adc76e8ed07490df1408a50712873808c6327bec598a38) *(Verdict: 0/90 malicious)*
  - [https://wrocah.ac.uk/wrocah-supporting-student-led-forums/](https://www.virustotal.com/gui/url/cad555c948651685d30fe96acec5d05ce26a3d024bb7bd19c2238a08136784ff) *(Verdict: 0/90 malicious)*
  - [https://wrocah.ac.uk/about/vision/](https://www.virustotal.com/gui/url/0cf5775771ef8fd7b6afb8e0f6c8a117cf06a0254e262bcc9b2cd2c5714c9859) *(Verdict: 0/89 malicious)*
  - [https://wrocah.ac.uk/>](https://www.virustotal.com/gui/url/92c83c097b0d986872f6b1e6861b436c1bd75ac774939d4b0a49ae6742832db1) *(Verdict: 0/90 malicious)*
  - [http://wrocah.ac.uk/funding/current-students/](https://www.virustotal.com/gui/url/6b5c7adee9a3a8e34bf8db085e61947f0cca6cbd91c8e46a32f5ce21e6b1741e) *(Verdict: 0/88 malicious)*
  - [https://wrocah.ac.uk/looking-back-on-the-wrocah-conference-2019-by-gabriel-jones/](https://www.virustotal.com/gui/url/c183fc05c5b9066350f8feab9e0909bc93b5462cebffde64016209445860adf6) *(Verdict: 0/89 malicious)*
  - [https://wrocah.ac.uk/new-student/2021-wrocah-open-competition/](https://www.virustotal.com/gui/url/8c67c0c3abf2c351ca29d956caecc217f474790d4182ee27e1ffd1c315e47e11) *(Verdict: 0/83 malicious)*
  - [https://wrocah.ac.uk/training/supervision/](https://www.virustotal.com/gui/url/87db5e4cf1b7e1697d7e00677b7b18f7e125a9127234bfd29297af0f8a57fdc6) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [62.182.20.25](https://www.virustotal.com/gui/ip-address/62.182.20.25) *(Date: 2021-11-07)*
  - [46.29.93.20](https://www.virustotal.com/gui/ip-address/46.29.93.20) *(Date: 2019-09-04)*
  - [91.102.64.132](https://www.virustotal.com/gui/ip-address/91.102.64.132) *(Date: 2018-06-30)*
- **Subdomains**:
  - [docs.wrocah.ac.uk](https://www.virustotal.com/gui/domain/docs.wrocah.ac.uk)
  - [mail.wrocah.ac.uk](https://www.virustotal.com/gui/domain/mail.wrocah.ac.uk)
  - [www.wrocah.ac.uk](https://www.virustotal.com/gui/domain/www.wrocah.ac.uk)
  - [journal.wrocah.ac.uk](https://www.virustotal.com/gui/domain/journal.wrocah.ac.uk)
  - [wrocah.ac.uk](https://www.virustotal.com/gui/domain/wrocah.ac.uk)
---
## Target (DOMAIN): [ycede.ac.uk](https://www.virustotal.com/gui/domain/ycede.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ycede.ac.uk/](https://www.virustotal.com/gui/url/275bf9c197761a92cfcfa5a8cc2faf1cd1ddd406f5c64fea585649acc02c3017) *(Verdict: 0/92 malicious)*
  - [https://ycede.ac.uk/university-of-leeds-phd-scholarships/](https://www.virustotal.com/gui/url/8087ef4f2229658c906f2c26455afbbe7bd699cc7f62bf2341129c31bfeab9bd) *(Verdict: 0/92 malicious)*
  - [http://ycede.ac.uk/](https://www.virustotal.com/gui/url/ca2f235bb3acf4d9af6ae49a5693fdfbd3cf8de0caf7ac128097bd1ad6809c42) *(Verdict: 0/94 malicious)*
  - [https://ycede.ac.uk/staff/prof-kate-arnold/](https://www.virustotal.com/gui/url/240af1ab2e5643318ac19b0445c732f98e7f221c0d6e809049a3013b7d8df9e7) *(Verdict: 0/97 malicious)*
  - [https://ycede.ac.uk/wp-content/plugins/revslider/public/assets/js/rbtools.min.js](https://www.virustotal.com/gui/url/2ad41ced14e6cd7052152edc95466105fb0965a0f049b0eac4d5a7ae22485384) *(Verdict: 0/95 malicious)*
  - [https://ycede.ac.uk/wp-content/themes/pro/framework/dist/js/site/x.js](https://www.virustotal.com/gui/url/e6d251e33529aecf69dae78b805ab50bfbbf89cd9a41a0e7bb9b51f0b668a1db) *(Verdict: 0/95 malicious)*
  - [https://ycede.ac.uk/wp-content/plugins/contact-form-7/includes/swv/js/index.js](https://www.virustotal.com/gui/url/505da5b5abb6d02e348f804c00dfea541370447e529612b74b453d6c513b86ed) *(Verdict: 0/95 malicious)*
  - [https://ycede.ac.uk/ycede-and-brad-attain-launch-university-of-bradford-october-2022/](https://www.virustotal.com/gui/url/ed99988b1ab30d4045c39c8bf756d0bf16f17b108c813404a257291ac7ba3f7b) *(Verdict: 0/90 malicious)*
  - [https://ycede.ac.uk/tag/phd/](https://www.virustotal.com/gui/url/f092bbcb8efd218bbae1972e294de30bbbbcb39bdad9024c5e76f2b7c56141cd) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [88.202.183.160](https://www.virustotal.com/gui/ip-address/88.202.183.160) *(Date: 2023-07-09)*
  - [91.109.246.52](https://www.virustotal.com/gui/ip-address/91.109.246.52) *(Date: 2021-09-22)*
- **Subdomains**:
  - [ycede.ac.uk](https://www.virustotal.com/gui/domain/ycede.ac.uk)
  - [www.ycede.ac.uk](https://www.virustotal.com/gui/domain/www.ycede.ac.uk)
---
## Target (DOMAIN): [york.ac.uk](https://www.virustotal.com/gui/domain/york.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://york.ac.uk/](https://www.virustotal.com/gui/url/7f353881d6abb3b3a5399f153a874a2eaa13cd9f312ac2991c1072881158d6c0) *(Verdict: 0/92 malicious)*
  - [http://cs.york.ac.uk/](https://www.virustotal.com/gui/url/22f217c16d2058b5f76cc073fd7d8d6298dbfa49bf5e9bfcce34ef429bc1bd11) *(Verdict: 0/92 malicious)*
  - [http://york.ac.uk/](https://www.virustotal.com/gui/url/8075484122371af0b7965a76294eedc1d3c1153faa4a02283d571f5af941ab18) *(Verdict: 0/92 malicious)*
  - [https://discover.york.ac.uk/](https://www.virustotal.com/gui/url/c501bfc777a7629a9210a7804b7f166e899292b304484847b91245279292c0ea) *(Verdict: 0/92 malicious)*
  - [http://www.howtohyms.hosted.york.ac.uk/](https://www.virustotal.com/gui/url/4df1fd7bc36fb45f4899248f92edc33416f3a4f104cc992b021b40303c34ec27) *(Verdict: 0/92 malicious)*
  - [https://www.york.ac.uk/](https://www.virustotal.com/gui/url/3faa8f0ab13786a60eb4960722dd61b26faf73a7d1a6ef5135a35c0722484e9a) *(Verdict: 0/92 malicious)*
  - [https://www.crd.york.ac.uk/](https://www.virustotal.com/gui/url/73adefaa6460d9798a50d4468fba73ef1fff6a40230a980b165978525b2f866c) *(Verdict: 0/92 malicious)*
  - [http://features.york.ac.uk/](https://www.virustotal.com/gui/url/c0703a6e58a6f6aa087ca3b31fa318997ed9b3de8c5222e2f25ad37e80361b17) *(Verdict: 0/92 malicious)*
  - [https://york.ac.uk/maths/](https://www.virustotal.com/gui/url/0832c8cbeded43ef46dc075b0a961e6d05ff7484a9a1f76018dec8d0f0910e28) *(Verdict: 0/92 malicious)*
  - [https://support.york.ac.uk/](https://www.virustotal.com/gui/url/5d1eb6c266e81c5021f28d21218fd41f61d1a6d9c6fdaae422f5e2503297622e) *(Verdict: 0/92 malicious)*
  - [https://ukbrc.hosted.york.ac.uk/](https://www.virustotal.com/gui/url/426974b9dda2978f4816ea9264ed0c7f679e21d6c041efde60c46075279318b4) *(Verdict: 0/92 malicious)*
  - [https://citizen-science-uk.york.ac.uk/](https://www.virustotal.com/gui/url/9f518329f8da1555f1fc97bef9e3b8847d7d2ed2f795fd4fc4fb273d36498a78) *(Verdict: 0/92 malicious)*
  - [http://aspectus.york.ac.uk/](https://www.virustotal.com/gui/url/69f1f1c8cd27664198c78cd67ce8cd83548469b3727be19006521b21fdbeddd8) *(Verdict: 0/92 malicious)*
  - [http://mail.aveburypapers.hosted.york.ac.uk/](https://www.virustotal.com/gui/url/555df33d1dfab9508a6315116bb23237236b4bcc88fa8978b8938cf12706b3c2) *(Verdict: 0/92 malicious)*
  - [http://prospero.york.ac.uk/](https://www.virustotal.com/gui/url/52acdd2da7ac8de071c2d32ef19c71c0bd28c8165b88ecc8f90f2b89c0b9f556) *(Verdict: 0/92 malicious)*
- **Communicating Malicious Files**:
  - [drop/198383592b227681bcfeecd909e (003abab170ad...)](https://www.virustotal.com/gui/file/003abab170adc545d8ee9703e3bcdcc2d535a015c293c3cc8907df5aaba702f7) *(Verdict: 62/76 malicious)*
  - [C:\Windows\java.exe (00b5e99a6cd2...)](https://www.virustotal.com/gui/file/00b5e99a6cd231c738c041707027f5ee3fe820929dbbfb392c1c9ec251a4e699) *(Verdict: 62/76 malicious)*
  - [C:\Users\user\AppData\Local\Temp\jhrppfoe.exe (01458264848e...)](https://www.virustotal.com/gui/file/01458264848e023c9efe6ef7fadc0e1ab9ac9ff273b10f00c7ead7ba946f8328) *(Verdict: 44/74 malicious)*
  - [018da4d625c4 (018da4d625c4...)](https://www.virustotal.com/gui/file/018da4d625c47f767e8765c59626b522e7a2eec3788062651070b83e49c0a514) *(Verdict: Undetected)*
  - [Combined_Answers.pdf (0208af792162...)](https://www.virustotal.com/gui/file/0208af7921625f7a98d9fbf366d9b4e7bde391d747a21263d642a989c4e93ce3) *(Verdict: 0/75 malicious)*
  - [fbcf817ae28ceec02727a14ecf0e6a14.virus (026d2ba0f6fc...)](https://www.virustotal.com/gui/file/026d2ba0f6fca15b3adb464af157cbd3b4854a1203d7c5fe74c14fc8a9957ccb) *(Verdict: 54/72 malicious)*
  - [C:\Users\Virtual\AppData\Local\Temp\0323675d625f363237e07930487f5eeebac2af17b4514190cd2cf635e28e5860.exe (0323675d625f...)](https://www.virustotal.com/gui/file/0323675d625f363237e07930487f5eeebac2af17b4514190cd2cf635e28e5860) *(Verdict: 64/77 malicious)*
  - [9d1a55deacbb84ab3726206781e7cf5c.virus (0798431e285c...)](https://www.virustotal.com/gui/file/0798431e285cca889a66833e25672ac9f9ad93e5c7e5f84dc92f5f3a2c3e8670) *(Verdict: 67/76 malicious)*
  - [xc_loader_exe (0911771a9ab3...)](https://www.virustotal.com/gui/file/0911771a9ab3f90d7878075d32cfc325ba0164d2dfff816358066d7e473fbb75) *(Verdict: 4/72 malicious)*
  - [C:\Users\<USER>\AppData\Local\Temp\zcmszkdt.exe (09899314243f...)](https://www.virustotal.com/gui/file/09899314243f2ac36ee2fa8ce808379e25b1e363415f267ba357d1f7cccbbbbe) *(Verdict: 51/71 malicious)*
  - [xc_loader_exe (0b7f7668de1c...)](https://www.virustotal.com/gui/file/0b7f7668de1c91a001faa5fa0ff11c498757b2e3b5261160f83f2e49f2eec916) *(Verdict: 19/70 malicious)*
  - [xc_loader_exe (0c36d57c3a15...)](https://www.virustotal.com/gui/file/0c36d57c3a156ec20afaca35db7456e6fec1738794a4b554d8ca57c1fc1fb747) *(Verdict: 26/77 malicious)*
  - [xc_loader_exe (0c80a809005a...)](https://www.virustotal.com/gui/file/0c80a809005a13c20dacdd7a8fa13fc3ec97b7aeda2b7dad20087ccc94095bbf) *(Verdict: 3/70 malicious)*
  - [CRD42016033231.pdf (0d07ca9e2b12...)](https://www.virustotal.com/gui/file/0d07ca9e2b12b6e4400175f1b3d32f4989409874aff7181cdf332e9ab8505ee1) *(Verdict: 0/72 malicious)*
  - [E:\kEnRgRl\lMcKlC (0d709426e3ec...)](https://www.virustotal.com/gui/file/0d709426e3ecc8c4ca6375ab18543a1afe9c83217606d7c22ff312219a55a4dd) *(Verdict: 58/78 malicious)*
- **IP / Domain Resolutions**:
  - [2001:630:61:180::1:73](https://www.virustotal.com/gui/ip-address/2001:630:61:180::1:73) *(Date: 2024-03-20)*
  - [142.250.115.27](https://www.virustotal.com/gui/ip-address/142.250.115.27) *(Date: 2022-01-20)*
  - [172.253.113.27](https://www.virustotal.com/gui/ip-address/172.253.113.27) *(Date: 2022-01-20)*
  - [74.125.142.26](https://www.virustotal.com/gui/ip-address/74.125.142.26) *(Date: 2022-01-20)*
  - [142.250.115.26](https://www.virustotal.com/gui/ip-address/142.250.115.26) *(Date: 2022-01-06)*
  - [64.233.171.27](https://www.virustotal.com/gui/ip-address/64.233.171.27) *(Date: 2022-01-06)*
  - [172.253.113.26](https://www.virustotal.com/gui/ip-address/172.253.113.26) *(Date: 2021-11-18)*
  - [173.194.77.26](https://www.virustotal.com/gui/ip-address/173.194.77.26) *(Date: 2021-11-18)*
  - [74.125.195.26](https://www.virustotal.com/gui/ip-address/74.125.195.26) *(Date: 2021-11-18)*
  - [142.250.152.26](https://www.virustotal.com/gui/ip-address/142.250.152.26) *(Date: 2021-11-18)*
  - [64.233.171.26](https://www.virustotal.com/gui/ip-address/64.233.171.26) *(Date: 2021-11-18)*
  - [144.32.128.115](https://www.virustotal.com/gui/ip-address/144.32.128.115) *(Date: 2019-12-12)*
- **Subdomains**:
  - [langsenfm.york.ac.uk](https://www.virustotal.com/gui/domain/langsenfm.york.ac.uk)
  - [sits7talk0.york.ac.uk](https://www.virustotal.com/gui/domain/sits7talk0.york.ac.uk)
  - [sitsapp9.york.ac.uk](https://www.virustotal.com/gui/domain/sitsapp9.york.ac.uk)
  - [sitsapp12.york.ac.uk](https://www.virustotal.com/gui/domain/sitsapp12.york.ac.uk)
  - [sitsapp10.york.ac.uk](https://www.virustotal.com/gui/domain/sitsapp10.york.ac.uk)
  - [ystvweb1.york.ac.uk](https://www.virustotal.com/gui/domain/ystvweb1.york.ac.uk)
  - [comlap.york.ac.uk](https://www.virustotal.com/gui/domain/comlap.york.ac.uk)
  - [vpn0t-gptits.york.ac.uk](https://www.virustotal.com/gui/domain/vpn0t-gptits.york.ac.uk)
  - [vpn0t-gpt.york.ac.uk](https://www.virustotal.com/gui/domain/vpn0t-gpt.york.ac.uk)
  - [credit-project.york.ac.uk](https://www.virustotal.com/gui/domain/credit-project.york.ac.uk)
  - [warm.york.ac.uk](https://www.virustotal.com/gui/domain/warm.york.ac.uk)
  - [sitsfiveapp0.york.ac.uk](https://www.virustotal.com/gui/domain/sitsfiveapp0.york.ac.uk)
  - [sitstrainapp1.york.ac.uk](https://www.virustotal.com/gui/domain/sitstrainapp1.york.ac.uk)
  - [sitsfiveapp1.york.ac.uk](https://www.virustotal.com/gui/domain/sitsfiveapp1.york.ac.uk)
  - [sits7app1.york.ac.uk](https://www.virustotal.com/gui/domain/sits7app1.york.ac.uk)
---
## Target (DOMAIN): [youshare.ac.uk](https://www.virustotal.com/gui/domain/youshare.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://youshare.ac.uk/](https://www.virustotal.com/gui/url/b7ac98efe57a8261c9ff2d0dc914e179ad52008fe6940976c43a2cbb6495261c) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [144.32.125.197](https://www.virustotal.com/gui/ip-address/144.32.125.197) *(Date: 2019-11-29)*
- **Subdomains**:
  - [portal.youshare.ac.uk](https://www.virustotal.com/gui/domain/portal.youshare.ac.uk)
  - [www.youshare.ac.uk](https://www.virustotal.com/gui/domain/www.youshare.ac.uk)
---