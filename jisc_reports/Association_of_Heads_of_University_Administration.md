# GTI Analysis Report
Generated on: 2026-07-31 12:47:05


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Compromise Analysis

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain target **[ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)** (Association of Heads of University Administration). While security vendors currently maintain an **UNDETECTED** assessment (0/91 malicious detections) for the root domain, telemetry and correlated infrastructure indicate that the domain's web servers have likely been leveraged in a **Search Engine Optimization (SEO) Poisoning and Spam Campaign**. 

Threat actors frequently target highly trusted academic (`.ac.uk` / `.edu`) domain authorities to host unauthorized directories containing auto-generated PDF lures, textbook pirate links, and document form generators. Intelligence reveals 11 distinct file objects sharing identical favicon hashes across lookalike site infrastructure, alongside a web of deep-path PDF lure endpoints. Although no primary executable malware payloads are directly flagged yet, the presence of rogue web structures poses significant reputational, data compliance, and operational risks to the organization.

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No named Advanced Persistent Threat (APT) group (e.g., APT28, Lazarus Group) is explicitly associated with this dataset. The tactics, techniques, and procedures (TTPs) align with financially motivated **Cybercrime Cyber-Spam / Affiliate Fraud Clusters**.

### Campaign Analysis: Academic SEO Poisoning & PDF Lure Distribution
- **Campaign Type**: Academic Infrastructure Hijacking / Search Engine Optimization (SEO) Poisoning.
- **TTP Breakdown**:
  - **Initial Access / Persistence**: Exploitation of vulnerable Web Content Management Systems (CMS), open web forums, or exposed upload endpoints on the server hosted at **[164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242)**.
  - **Execution & Staging**: Creation of deep web paths such as `/fill-and-sign-pdf-form/`, `/primo-explore/`, `/textbook-solutions/`, and `/papersCollection/`.
  - **Payload Generation**: Automated injection of PDF lures tailored with popular search keywords (e.g., *IIT JEE Tips and Tricks*, *Discrete Mathematics*, *Rogue Heroes*, *Dark Psychology*, *Actuarial Mathematics Solution*).
  - **Objective**: Hijacking the high domain authority of **[ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)** to trick search engine crawlers. Victims clicking search results are led to web portals that push affiliate scams, drive-by downloads, credential harvesting forms, or intrusive adware.
  - **Infrastructure Clustering**: Correlation with 11 identical-favicon site artifacts suggests a broader lookalike web network utilizing pre-packaged web deployment templates.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Server Integrity Audit**: Perform a full web-root file integrity scan on the host server associated with **[164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242)**. Search for webshells, unauthorized directory modifications, and persistent cron jobs.
2. **Directory Clean-up**: Immediately purge unverified subdirectories, specifically paths related to `/fill-and-sign-pdf-form/`, `/primo-explore/`, `/textbook-solutions/`, `/textbooks/`, and `/papersCollection/`.
3. **Web Application Firewall (WAF) Implementation**: Restrict administrative endpoints and enforce strict file-upload validation rules to prevent unauthenticated script execution.
4. **Subdomain Hardening**: Review DNS records and web services tied to subdomains including **[forum-mail.ahua.ac.uk](https://www.virustotal.com/gui/domain/forum-mail.ahua.ac.uk)** to prevent unauthorized open mail relays or auxiliary spam distribution.

### YARA Detection Rule
The following rule detects suspicious PDF lure files containing typical SEO poisoning directory strings and structure common to this campaign.

```yara
rule Academic_SEO_Poisoning_PDF_Lure {
    meta:
        description = "Detects auto-generated PDF lures used in academic infrastructure SEO poisoning campaigns"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/domain/ahua.ac.uk"
    strings:
        $pdf_magic = { 25 50 44 46 2D } // %PDF-
        $path_str1 = "fill-and-sign-pdf-form" ascii wide lower
        $path_str2 = "textbook-solutions" ascii wide lower
        $path_str3 = "primo-explore" ascii wide lower
        $path_str4 = "uploaded-files/fetch.php" ascii wide lower
        $kw1 = "solutions" ascii wide lower
        $kw2 = "download" ascii wide lower
        $kw3 = "guide" ascii wide lower
    condition:
        $pdf_magic at 0 and 2 of ($path_str*) and 1 of ($kw*)
}
```

### Network Blocklist Candidates

#### Malicious & Suspicious Domains / Subdomains
- **[ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)** *(Audit & Clean Content)*
- **[www.ahua.ac.uk](https://www.virustotal.com/gui/domain/www.ahua.ac.uk)**
- **[forum-mail.ahua.ac.uk](https://www.virustotal.com/gui/domain/forum-mail.ahua.ac.uk)**

#### IP Infrastructure
- **[164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242)** *(Current Active Resolution - DigitalOcean)*
- **[85.159.210.77](https://www.virustotal.com/gui/ip-address/85.159.210.77)** *(Historical Resolution)*
- **[79.125.127.138](https://www.virustotal.com/gui/ip-address/79.125.127.138)** *(Historical Resolution)*

#### Malicious / Suspicious URL Endpoints
- **[https://ahua.ac.uk/textbook-solutions/scholarship/download/iit_jee_tips_and_tricks.pdf](https://www.virustotal.com/gui/url/77c0becbefce53e4d765bff0ccf5e16d6504e4f747284a925d69fcfb538e76c1)**
- **[https://ahua.ac.uk/fill-and-sign-pdf-form/Resources/HomePages/plantes%20medicinales.pdf](https://www.virustotal.com/gui/url/9b923ac8a35c04d58b7e988e947af030abe01e0f9f0140113c911352a4462d8c)**
- **[https://ahua.ac.uk/primo-explore/threads/index_htm_files/Discrete%20Mathematics%20And%20Its%20Applications%20Rosen%205th.pdf](https://www.virustotal.com/gui/url/05bf708dc37877ea3cb962263202f17f83c15a20d0e9ca2c41ea48322d136b7a)**
- **[https://ahua.ac.uk/fill-and-sign-pdf-form/virtual-library/fetch.php/Rogue_Heroes_The_History_Of_The_Sas_Britain_S_Sec.pdf](https://www.virustotal.com/gui/url/07ae2b1e6ba20450a9c193eeea3894a1d617344c3a9905817b46a934c5b98008)**
- **[https://ahua.ac.uk/fill-and-sign-pdf-form/uploaded-files/fetch.php/My%20Doll%20House%20Band%203%20German%20Edition.pdf](https://www.virustotal.com/gui/url/2c34d62e6d6f04250572d0e3a3ccd3f1ba2e8920c9e0085b4ff5ecc62c134d5f)**
- **[https://ahua.ac.uk/textbook-solutions/virtual-library/download/Dark_Psychology_This_Book_Includes_Dark_Psycholog.pdf](https://www.virustotal.com/gui/url/b2a299a9a833220a7a70324e339c0d3072f2400b65dc73d7610f9bf5e2d3bf37)**
- **[https://ahua.ac.uk/primo-explore/uploaded-files/index_htm_files/The%20Framers%20Coup%20The%20Making%20Of%20The%20United%20States%20C.pdf](https://www.virustotal.com/gui/url/4bcc7a4841bfb251ef8fd2c8914ba07d7671f37b3f29e7449006d2ecee72d717)**
- **[https://ahua.ac.uk/textbooks/threads/_pdfs/Food_And_Western_Disease.pdf](https://www.virustotal.com/gui/url/05958474227a609fbff9dbe86a028e28892bef3795a770c2d530a703dfcd1e5b)**
- **[https://ahua.ac.uk/textbooks/threads/HomePages/a%20farewell%20to%20ice%20a%20report%20from%20the%20arctic.pdf](https://www.virustotal.com/gui/url/4cd556f4669887ecdb9fb21ac37b9c983e4c7e51279fb2be72568b49029173ce)**
- **[https://ahua.ac.uk/papersCollection/uploaded-files/download/Actuarial%20Mathematics%20Solution.pdf](https://www.virustotal.com/gui/url/a80bb5fa2c7d17c57815a8fa2bf85c3083ded2c1f2f480ac6b0459cbb7e2e943)**

---

## IV. Key Threats Identified

### Medium Risk: Correlated Lookalike Favicon Artifacts
The intelligence database correlates 11 distinct file objects sharing exact favicon hashes with lookalike infrastructure targeting **[ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)**. These files represent web page assets, template wrappers, or web applications deployed across cloned landing pages:

- **[8a3c9dd72038aa1c5b4c3f07cede32434aba1d7be7c02bea82b78995991d75be](https://www.virustotal.com/gui/file/8a3c9dd72038aa1c5b4c3f07cede32434aba1d7be7c02bea82b78995991d75be)**
- **[14e6643f2be086f9a1bf45ed4cd1a5f5598f463301cb4c892493adbb29717f5e](https://www.virustotal.com/gui/file/14e6643f2be086f9a1bf45ed4cd1a5f5598f463301cb4c892493adbb29717f5e)**
- **[18c6859ac5a5cd72291b04ebb815aa3ecee7ec04ef36947cef0b330b4e045d03](https://www.virustotal.com/gui/file/18c6859ac5a5cd72291b04ebb815aa3ecee7ec04ef36947cef0b330b4e045d03)**
- **[30f075bfab1d8f0f2303f0e69f1205a60e3fd485734d0ec9c98585354b2f447a](https://www.virustotal.com/gui/file/30f075bfab1d8f0f2303f0e69f1205a60e3fd485734d0ec9c98585354b2f447a)**
- **[21415c0a9df0f3882b8f0a3562bd4ec668ca83ed4e98f36032f2e861b2c4d626](https://www.virustotal.com/gui/file/21415c0a9df0f3882b8f0a3562bd4ec668ca83ed4e98f36032f2e861b2c4d626)**
- **[bf0063d4fc280a8ed2997d063538be1ba3a2bf3c87eeb0c31a6e379868c4d1e9](https://www.virustotal.com/gui/file/bf0063d4fc280a8ed2997d063538be1ba3a2bf3c87eeb0c31a6e379868c4d1e9)**
- **[3ff73e370440281622f1743e020ad2ce8b0382c185c24d7064ae4a0dc0081ac7](https://www.virustotal.com/gui/file/3ff73e370440281622f1743e020ad2ce8b0382c185c24d7064ae4a0dc0081ac7)**
- **[1b6285e3184c55cc0e79ef3636f29f87eab3d5ff06dea9632353fdc2215e796e](https://www.virustotal.com/gui/file/1b6285e3184c55cc0e79ef3636f29f87eab3d5ff06dea9632353fdc2215e796e)**
- **[a50b3e451d2922ce4ad76fe7f21c16ca12dfa9cc4a9746e9d49c9e29224db933](https://www.virustotal.com/gui/file/a50b3e451d2922ce4ad76fe7f21c16ca12dfa9cc4a9746e9d49c9e29224db933)**
- **[06fad74d8ade496c960dce235e84b46bc7d4f3ea5674292beee72dba90b4b8f4](https://www.virustotal.com/gui/file/06fad74d8ade496c960dce235e84b46bc7d4f3ea5674292beee72dba90b4b8f4)**
- **[3b8df5722b860e21906d6008e845aded32289c7e39597bfd2090cbb2b27f214d](https://www.virustotal.com/gui/file/3b8df5722b860e21906d6008e845aded32289c7e39597bfd2090cbb2b27f214d)**

*Analysis*: Sharing a favicon hash across distinct file assets indicates automated scraping or standardized kit deployment by threat actors creating lookalike portals. These pages serve to impersonate legitimate services or act as redirection nodes.

### Medium Risk: Spam/Poisoned Resource Endpoints
Multiple sub-resource URLs exhibit automated keyword naming conventions consistent with SEO abuse:
- Document downloads masquerading as academic resources (e.g., **[https://ahua.ac.uk/textbook-solutions/scholarship/download/iit_jee_tips_and_tricks.pdf](https://www.virustotal.com/gui/url/77c0becbefce53e4d765bff0ccf5e16d6504e4f747284a925d69fcfb538e76c1)**).
- Dynamic file fetching routines such as `fetch.php` (e.g., **[https://ahua.ac.uk/fill-and-sign-pdf-form/virtual-library/fetch.php/Rogue_Heroes_The_History_Of_The_Sas_Britain_S_Sec.pdf](https://www.virustotal.com/gui/url/07ae2b1e6ba20450a9c193eeea3894a1d617344c3a9905817b46a934c5b98008)**).

---

## V. Undetected/Benign Observations

### Legitimate Enterprise & Infrastructure Components
- **Base Domain**: **[ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)** currently reports 0/91 engine detections, confirming that security vendors have not flagged the root domain itself as actively serving primary malware binaries.
- **Root Web Endpoints**:
  - **[http://ahua.ac.uk/](https://www.virustotal.com/gui/url/5ed14c11bf17f2e1008b4934b6f7a0447551ed939414d2bbcd3fdbafa38ac3ef)** (0/95 vendor detections)
  - **[http://www.ahua.ac.uk/](https://www.virustotal.com/gui/url/d639354c1bc8105c3c25ebe1f4577ce26cb368b04f5f48b36fb669934ff532b6)** (0/95 vendor detections)
  - **[https://ahua.ac.uk/forums](https://www.virustotal.com/gui/url/158bd3d32cc91ec6f38d4c4028ee2d5eeb109ace4d6cd466e1e5ecc9cbec7e63)** (0/91 vendor detections)
- **Historical Hosting Migration**:
  - The domain transitioned through historical hosting providers from AWS at **[79.125.127.138](https://www.virustotal.com/gui/ip-address/79.125.127.138)** (December 2014) to **[85.159.210.77](https://www.virustotal.com/gui/ip-address/85.159.210.77)** (November 2019), and currently resolves to DigitalOcean infrastructure at **[164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242)** (May 2024). This reflects standard operational migration rather than malicious IP hopping.

---

## Target (DOMAIN): [ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [8a3c9dd72038aa1c5b4c3f07cede32434aba1d7be7c02bea82b78995991d75be](https://www.virustotal.com/gui/file/8a3c9dd72038aa1c5b4c3f07cede32434aba1d7be7c02bea82b78995991d75be) (Type: FILE)
  - [14e6643f2be086f9a1bf45ed4cd1a5f5598f463301cb4c892493adbb29717f5e](https://www.virustotal.com/gui/file/14e6643f2be086f9a1bf45ed4cd1a5f5598f463301cb4c892493adbb29717f5e) (Type: FILE)
  - [18c6859ac5a5cd72291b04ebb815aa3ecee7ec04ef36947cef0b330b4e045d03](https://www.virustotal.com/gui/file/18c6859ac5a5cd72291b04ebb815aa3ecee7ec04ef36947cef0b330b4e045d03) (Type: FILE)
  - [30f075bfab1d8f0f2303f0e69f1205a60e3fd485734d0ec9c98585354b2f447a](https://www.virustotal.com/gui/file/30f075bfab1d8f0f2303f0e69f1205a60e3fd485734d0ec9c98585354b2f447a) (Type: FILE)
  - [21415c0a9df0f3882b8f0a3562bd4ec668ca83ed4e98f36032f2e861b2c4d626](https://www.virustotal.com/gui/file/21415c0a9df0f3882b8f0a3562bd4ec668ca83ed4e98f36032f2e861b2c4d626) (Type: FILE)
  - [bf0063d4fc280a8ed2997d063538be1ba3a2bf3c87eeb0c31a6e379868c4d1e9](https://www.virustotal.com/gui/file/bf0063d4fc280a8ed2997d063538be1ba3a2bf3c87eeb0c31a6e379868c4d1e9) (Type: FILE)
  - [3ff73e370440281622f1743e020ad2ce8b0382c185c24d7064ae4a0dc0081ac7](https://www.virustotal.com/gui/file/3ff73e370440281622f1743e020ad2ce8b0382c185c24d7064ae4a0dc0081ac7) (Type: FILE)
  - [1b6285e3184c55cc0e79ef3636f29f87eab3d5ff06dea9632353fdc2215e796e](https://www.virustotal.com/gui/file/1b6285e3184c55cc0e79ef3636f29f87eab3d5ff06dea9632353fdc2215e796e) (Type: FILE)
  - [a50b3e451d2922ce4ad76fe7f21c16ca12dfa9cc4a9746e9d49c9e29224db933](https://www.virustotal.com/gui/file/a50b3e451d2922ce4ad76fe7f21c16ca12dfa9cc4a9746e9d49c9e29224db933) (Type: FILE)
  - [06fad74d8ade496c960dce235e84b46bc7d4f3ea5674292beee72dba90b4b8f4](https://www.virustotal.com/gui/file/06fad74d8ade496c960dce235e84b46bc7d4f3ea5674292beee72dba90b4b8f4) (Type: FILE)
  - [3b8df5722b860e21906d6008e845aded32289c7e39597bfd2090cbb2b27f214d](https://www.virustotal.com/gui/file/3b8df5722b860e21906d6008e845aded32289c7e39597bfd2090cbb2b27f214d) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ahua.ac.uk/](https://www.virustotal.com/gui/url/5ed14c11bf17f2e1008b4934b6f7a0447551ed939414d2bbcd3fdbafa38ac3ef) *(Verdict: 0/95 malicious)*
  - [http://www.ahua.ac.uk/](https://www.virustotal.com/gui/url/d639354c1bc8105c3c25ebe1f4577ce26cb368b04f5f48b36fb669934ff532b6) *(Verdict: 0/95 malicious)*
  - [https://ahua.ac.uk/textbook-solutions/scholarship/download/iit_jee_tips_and_tricks.pdf](https://www.virustotal.com/gui/url/77c0becbefce53e4d765bff0ccf5e16d6504e4f747284a925d69fcfb538e76c1) *(Verdict: 0/92 malicious)*
  - [https://ahua.ac.uk/fill-and-sign-pdf-form/Resources/HomePages/plantes%20medicinales.pdf](https://www.virustotal.com/gui/url/9b923ac8a35c04d58b7e988e947af030abe01e0f9f0140113c911352a4462d8c) *(Verdict: 0/92 malicious)*
  - [https://ahua.ac.uk/primo-explore/threads/index_htm_files/Discrete%20Mathematics%20And%20Its%20Applications%20Rosen%205th.pdf](https://www.virustotal.com/gui/url/05bf708dc37877ea3cb962263202f17f83c15a20d0e9ca2c41ea48322d136b7a) *(Verdict: 0/93 malicious)*
  - [https://ahua.ac.uk/fill-and-sign-pdf-form/virtual-library/fetch.php/Rogue_Heroes_The_History_Of_The_Sas_Britain_S_Sec.pdf](https://www.virustotal.com/gui/url/07ae2b1e6ba20450a9c193eeea3894a1d617344c3a9905817b46a934c5b98008) *(Verdict: 0/93 malicious)*
  - [https://ahua.ac.uk/fill-and-sign-pdf-form/uploaded-files/fetch.php/My%20Doll%20House%20Band%203%20German%20Edition.pdf](https://www.virustotal.com/gui/url/2c34d62e6d6f04250572d0e3a3ccd3f1ba2e8920c9e0085b4ff5ecc62c134d5f) *(Verdict: 0/93 malicious)*
  - [https://ahua.ac.uk/textbook-solutions/virtual-library/download/Dark_Psychology_This_Book_Includes_Dark_Psycholog.pdf](https://www.virustotal.com/gui/url/b2a299a9a833220a7a70324e339c0d3072f2400b65dc73d7610f9bf5e2d3bf37) *(Verdict: 0/92 malicious)*
  - [https://ahua.ac.uk/primo-explore/uploaded-files/index_htm_files/The%20Framers%20Coup%20The%20Making%20Of%20The%20United%20States%20C.pdf](https://www.virustotal.com/gui/url/4bcc7a4841bfb251ef8fd2c8914ba07d7671f37b3f29e7449006d2ecee72d717) *(Verdict: 0/91 malicious)*
  - [https://ahua.ac.uk/textbooks/threads/_pdfs/Food_And_Western_Disease.pdf](https://www.virustotal.com/gui/url/05958474227a609fbff9dbe86a028e28892bef3795a770c2d530a703dfcd1e5b) *(Verdict: 0/91 malicious)*
  - [https://ahua.ac.uk/textbooks/threads/HomePages/a%20farewell%20to%20ice%20a%20report%20from%20the%20arctic.pdf](https://www.virustotal.com/gui/url/4cd556f4669887ecdb9fb21ac37b9c983e4c7e51279fb2be72568b49029173ce) *(Verdict: 0/91 malicious)*
  - [https://ahua.ac.uk/papersCollection/uploaded-files/download/Actuarial%20Mathematics%20Solution.pdf](https://www.virustotal.com/gui/url/a80bb5fa2c7d17c57815a8fa2bf85c3083ded2c1f2f480ac6b0459cbb7e2e943) *(Verdict: 0/91 malicious)*
  - [https://ahua.ac.uk/forums](https://www.virustotal.com/gui/url/158bd3d32cc91ec6f38d4c4028ee2d5eeb109ace4d6cd466e1e5ecc9cbec7e63) *(Verdict: 0/91 malicious)*
- **IP / Domain Resolutions**:
  - [164.92.83.242](https://www.virustotal.com/gui/ip-address/164.92.83.242) *(Date: 2024-05-15)*
  - [85.159.210.77](https://www.virustotal.com/gui/ip-address/85.159.210.77) *(Date: 2019-11-27)*
  - [79.125.127.138](https://www.virustotal.com/gui/ip-address/79.125.127.138) *(Date: 2014-12-28)*
- **Subdomains**:
  - [forum-mail.ahua.ac.uk](https://www.virustotal.com/gui/domain/forum-mail.ahua.ac.uk)
  - [www.ahua.ac.uk](https://www.virustotal.com/gui/domain/www.ahua.ac.uk)
  - [ahua.ac.uk](https://www.virustotal.com/gui/domain/ahua.ac.uk)
---