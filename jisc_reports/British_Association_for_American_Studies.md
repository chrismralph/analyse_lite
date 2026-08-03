# GTI Analysis Report
Generated on: 2026-07-31 12:55:14


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment for [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk)

---

## I. Executive Summary

This Executive Risk Report provides a threat intelligence evaluation of the domain **[baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk)** (associated with the British Association for American Studies). Based on telemetry gathered from VirusTotal and Google Threat Intelligence (GTI), the target domain maintains an overall **UNDETECTED** verdict with **0/91** security vendor flags and an assigned severity rating of **NONE**. 

Despite the benign primary domain verdict, threat intelligence correlation reveals potential operational risks and attack surface exposures:
1. **Low-Detection Malicious URL Indicator:** One specific endpoint under the main domain, `http://baas.ac.uk/wp-admin/maint/html/en`, was flagged as malicious (1/92 vendor engines). This indicates potential unauthorized administrative access, web shell presence, or phishing asset staging within the WordPress architecture.
2. **Favicon Correlation & Impersonation Cluster:** A total of **20 distinct file objects** share the exact favicon hash as [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk). Shared favicon hashes often signal brand impersonation, lookalike/phishing sites, or reused site template components across external infrastructure.
3. **Infrastructure Footprint & Dynamic Resolutions:** Historical resolution data shows shifting IP allocations across ten distinct IP addresses (e.g., `185.139.7.57`, `103.214.44.161`, and `78.157.192.94`), paired with fifteen exposed subdomains (`dev.baas.ac.uk`, `server.baas.ac.uk`, `outlook.baas.ac.uk`, `webmail.baas.ac.uk`). This highlights an expanded surface susceptible to targeted recon or web application compromise.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
No specific APT (Advanced Persistent Threat) group or organized cybercrime actor is explicitly linked to [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk) within the provided dataset. However, academic and non-profit organization infrastructure is routinely targeted by threat actors specializing in:
- **Opportunistic CMS Exploitation:** Automated threat bots scanning for vulnerable WordPress administrative endpoints (`/wp-admin/`) and integrated plugins (e.g., CiviCRM / Smarty templating engines).
- **Credential Harvesting & Brand Impersonation:** Threat groups leveraging site assets (favicons, CSS, logos) to host lookalike phishing pages targeting academic credentials.

### Campaign Analysis
While no named threat campaign was directly identified, the presence of **20 files sharing the target domain's favicon hash** indicates potential campaign-driven cloning or asset recycling. Threat actors frequently copy legitimate site resources to establish convincing landing pages during credential phishing or Social Engineering campaigns targeting educational and research sectors.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Audit WordPress Core & Administrative Endpoints:** Conduct a targeted file integrity check on the directory hosting `http://baas.ac.uk/wp-admin/maint/html/en` to rule out backdoor script injections, webshells, or unauthorized maintenance landing pages.
2. **Review CiviCRM Plugin Security:** Update and patch CiviCRM components (`wp-content/plugins/civicrm/`) and embedded vendor libraries (such as Smarty template filters) to prevent Remote Code Execution (RCE) or Local File Inclusion (LFI).
3. **Subdomain Surface Reduction:** Inspect exposed subdomains (`dev.baas.ac.uk`, `old.baas.ac.uk`, `server2.baas.ac.uk`). Decommission legacy hosting or restrict public access via IP whitelisting or SSO authentication.
4. **Deploy Web Application Firewall (WAF) Rules:** Implement strict WAF filtering to block unauthorized access to administrative paths and monitor requests pointing to maintenance paths.

### Draft YARA Rule
The following YARA rule is designed to detect suspicious WordPress maintenance page modifications or embedded scripts sharing indicators with the flagged endpoint.

```yara
rule Detect_Suspicious_WP_Maintenance_Artifact {
    meta:
        description = "Detects anomalous WordPress maintenance directory files or web shell artifacts linked to baas.ac.uk risk telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
    strings:
        $wp_maint = "wp-admin/maint/html" ascii wide
        $civicrm = "civicrm/packages/smarty" ascii wide
        $phish_pattern = "Briefly unavailable for scheduled maintenance" ascii wide
        $php_eval = /<\?php\s+eval\(base64_decode/ ascii wide
    condition:
        uint16(0) == 0x3F3C or uint16(0) == 0x213C or ($wp_maint and (any of ($civicrm, $phish_pattern, $php_eval)))
}
```

### Network Blocklist Candidates
Security operations teams should monitor or temporarily restrict outbound/inbound connections to suspicious IP resolutions and flagged URLs associated with infrastructure shifts:

#### Malicious URL Candidates
- `http://baas.ac.uk/wp-admin/maint/html/en`

#### Resolved IP Blocklist Candidates
- `185.139.7.57`
- `103.214.44.161`
- `78.157.192.94`
- `78.110.160.250`
- `103.214.44.7`
- `103.214.44.28`
- `185.151.30.156`
- `185.151.28.156`
- `217.199.187.71`
- `88.208.252.216`

---

## IV. Key Threats Identified

### Medium Risk: Flagged Admin Endpoint
- **URL:** `http://baas.ac.uk/wp-admin/maint/html/en`
- **Detection Verdict:** 1/92 Vendors Flagged as Malicious.
- **Analysis:** This endpoint resides inside the standard WordPress management path (`/wp-admin/maint/`). Security vendors flagging this path usually point to unauthorized maintenance page replacement, malicious redirect injections, or web shell staging.

### Low / Info Risk: Lookalike & Favicon Correlated File Objects
The following 20 file objects share the identical favicon hash with [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk). These files represent potential brand-cloning artifacts, harvested web components, or shared web templates:

- [7b08780108bc57541a1d7e08126da40a58d620d2b2a83be45553e01251a89681](https://www.virustotal.com/gui/file/7b08780108bc57541a1d7e08126da40a58d620d2b2a83be45553e01251a89681)
- [a44836b04e8cb39edb72b64b3d09bcf5d4dc1b0a0f1de0024ec04853d0bec48d](https://www.virustotal.com/gui/file/a44836b04e8cb39edb72b64b3d09bcf5d4dc1b0a0f1de0024ec04853d0bec48d)
- [15351b003f27af465a54cd9bd59821dc619a4c270a0a3c4c73746adb2798164a](https://www.virustotal.com/gui/file/15351b003f27af465a54cd9bd59821dc619a4c270a0a3c4c73746adb2798164a)
- [d6d9f9876cf7547c8ccdc88383f846042d523ca9e21187298b3c3abaadcc0469](https://www.virustotal.com/gui/file/d6d9f9876cf7547c8ccdc88383f846042d523ca9e21187298b3c3abaadcc0469)
- [758d1f178e73d61a45d54a21a34b0204d224f6c3eff6e51aab7834effbccb05f](https://www.virustotal.com/gui/file/758d1f178e73d61a45d54a21a34b0204d224f6c3eff6e51aab7834effbccb05f)
- [36e3f3a279f41caf51784171fa48c2bf261f8e85f6c462fd9d570ccf1b8b8cde](https://www.virustotal.com/gui/file/36e3f3a279f41caf51784171fa48c2bf261f8e85f6c462fd9d570ccf1b8b8cde)
- [fea1824e078213fa2523b2f5fb3b7e2351d316ceadca69344e675e25381708c7](https://www.virustotal.com/gui/file/fea1824e078213fa2523b2f5fb3b7e2351d316ceadca69344e675e25381708c7)
- [141edd17c18c35ad1d104e7812dec77bffa035dd7cf3ad502cce1308e2306e60](https://www.virustotal.com/gui/file/141edd17c18c35ad1d104e7812dec77bffa035dd7cf3ad502cce1308e2306e60)
- [083aaa5f2757a99fd08e93118c2dee659a1c3d236ab3c9280ffdb26541e1ee6d](https://www.virustotal.com/gui/file/083aaa5f2757a99fd08e93118c2dee659a1c3d236ab3c9280ffdb26541e1ee6d)
- [51511843daffe2351945fd59f938b10133fde910fcca549b6899623fa035888a](https://www.virustotal.com/gui/file/51511843daffe2351945fd59f938b10133fde910fcca549b6899623fa035888a)
- [2aa94ff67a7ac2e94275399fc368d9fd78d976feaa627b6b5693d4f4e42b36af](https://www.virustotal.com/gui/file/2aa94ff67a7ac2e94275399fc368d9fd78d976feaa627b6b5693d4f4e42b36af)
- [343f0f09fec8bb5c611329f60eb997a6f14b2821c50c60fc745c5ce32d494cbc](https://www.virustotal.com/gui/file/343f0f09fec8bb5c611329f60eb997a6f14b2821c50c60fc745c5ce32d494cbc)
- [29ee10375906b8713d348aecd7c5f6086de46b96077d5b6b68121b1c0f11c671](https://www.virustotal.com/gui/file/29ee10375906b8713d348aecd7c5f6086de46b96077d5b6b68121b1c0f11c671)
- [8685c9363ea2d0ecbe0bc07be29767cbcd2e3c196ca279dc59ae4b820b9b543e](https://www.virustotal.com/gui/file/8685c9363ea2d0ecbe0bc07be29767cbcd2e3c196ca279dc59ae4b820b9b543e)
- [0fed9b68453bf5a5f3f8a8e29bc3d952d8da27e0c28ed36d5bd47b743d7fe209](https://www.virustotal.com/gui/file/0fed9b68453bf5a5f3f8a8e29bc3d952d8da27e0c28ed36d5bd47b743d7fe209)
- [2f0eccc9e5b004913171a7981ab1a7ec8bc44cca84f638921ec374a1542a64c5](https://www.virustotal.com/gui/file/2f0eccc9e5b004913171a7981ab1a7ec8bc44cca84f638921ec374a1542a64c5)
- [01a8d19340fc144ec2fd4224eaab22d66a579f17aed085bc3c3055d61b1ce508](https://www.virustotal.com/gui/file/01a8d19340fc144ec2fd4224eaab22d66a579f17aed085bc3c3055d61b1ce508)
- [6ab481a55109c82606dc32953296c868b05b9c0e619a13b5f8cf6d18d17cf940](https://www.virustotal.com/gui/file/6ab481a55109c82606dc32953296c868b05b9c0e619a13b5f8cf6d18d17cf940)
- [7c8e5d5c5de53cb5de877971d8e520080cc0ee5679093374fe8908d146f41f10](https://www.virustotal.com/gui/file/7c8e5d5c5de53cb5de877971d8e520080cc0ee5679093374fe8908d146f41f10)
- [ae259c62769ea4280fa18beefe283301d3f4033139991fe269ff0917a0df727b](https://www.virustotal.com/gui/file/ae259c62769ea4280fa18beefe283301d3f4033139991fe269ff0917a0df727b)

---

## V. Undetected/Benign Observations

### Clean Web Infrastructure
The vast majority of tested endpoints and content paths associated with [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk) returned clean verdicts (0 malicious flags):
- **Legitimate Site Pages:** URLs such as `http://baas.ac.uk/`, `https://baas.ac.uk/`, historical archives, and academic award announcements (`muthfoundersaward2015`, US Foreign Policy articles, USSO publications) show no malicious behavior.
- **Academic Documents:** Media uploads like `3-The-Civil-Rights-Movement-Women-and-Gender-Independent-Task.docx` evaluated cleanly.
- **Functional CiviCRM Endpoints:** Mailing opt-out and redirect links under CiviCRM (`civicrm/mailing/optout`, `civicrm/mailing/url`) are standard CRM mechanisms without vendor flags.

### Subdomain Inventory
Fifteen subdomains were mapped during analysis. While benign in current telemetry, subdomains such as `dev.baas.ac.uk` (development instance) and `old.baas.ac.uk` (legacy platform) present inherent attack surface risks if left unpatched or unmonitored:
- `old.baas.ac.uk`
- `maillist.baas.ac.uk`
- `dev.baas.ac.uk`
- `usso.baas.ac.uk`
- `outlook.baas.ac.uk`
- `webmail.baas.ac.uk`
- `mail3.baas.ac.uk`
- `imap1.baas.ac.uk`
- `mx.baas.ac.uk`
- `server2.baas.ac.uk`
- `mx3.baas.ac.uk`
- `server.baas.ac.uk`
- `smtp1.baas.ac.uk`
- `mailx.baas.ac.uk`

**Conclusion:** The primary domain [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk) is currently safe and uncompromised at the top level. However, active monitoring of WordPress admin subdirectories and tightening public access to non-production subdomains is highly recommended to maintain strong operational security.

---

## Target (DOMAIN): [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [7b08780108bc57541a1d7e08126da40a58d620d2b2a83be45553e01251a89681](https://www.virustotal.com/gui/file/7b08780108bc57541a1d7e08126da40a58d620d2b2a83be45553e01251a89681) (Type: FILE)
  - [a44836b04e8cb39edb72b64b3d09bcf5d4dc1b0a0f1de0024ec04853d0bec48d](https://www.virustotal.com/gui/file/a44836b04e8cb39edb72b64b3d09bcf5d4dc1b0a0f1de0024ec04853d0bec48d) (Type: FILE)
  - [15351b003f27af465a54cd9bd59821dc619a4c270a0a3c4c73746adb2798164a](https://www.virustotal.com/gui/file/15351b003f27af465a54cd9bd59821dc619a4c270a0a3c4c73746adb2798164a) (Type: FILE)
  - [d6d9f9876cf7547c8ccdc88383f846042d523ca9e21187298b3c3abaadcc0469](https://www.virustotal.com/gui/file/d6d9f9876cf7547c8ccdc88383f846042d523ca9e21187298b3c3abaadcc0469) (Type: FILE)
  - [758d1f178e73d61a45d54a21a34b0204d224f6c3eff6e51aab7834effbccb05f](https://www.virustotal.com/gui/file/758d1f178e73d61a45d54a21a34b0204d224f6c3eff6e51aab7834effbccb05f) (Type: FILE)
  - [36e3f3a279f41caf51784171fa48c2bf261f8e85f6c462fd9d570ccf1b8b8cde](https://www.virustotal.com/gui/file/36e3f3a279f41caf51784171fa48c2bf261f8e85f6c462fd9d570ccf1b8b8cde) (Type: FILE)
  - [fea1824e078213fa2523b2f5fb3b7e2351d316ceadca69344e675e25381708c7](https://www.virustotal.com/gui/file/fea1824e078213fa2523b2f5fb3b7e2351d316ceadca69344e675e25381708c7) (Type: FILE)
  - [141edd17c18c35ad1d104e7812dec77bffa035dd7cf3ad502cce1308e2306e60](https://www.virustotal.com/gui/file/141edd17c18c35ad1d104e7812dec77bffa035dd7cf3ad502cce1308e2306e60) (Type: FILE)
  - [083aaa5f2757a99fd08e93118c2dee659a1c3d236ab3c9280ffdb26541e1ee6d](https://www.virustotal.com/gui/file/083aaa5f2757a99fd08e93118c2dee659a1c3d236ab3c9280ffdb26541e1ee6d) (Type: FILE)
  - [51511843daffe2351945fd59f938b10133fde910fcca549b6899623fa035888a](https://www.virustotal.com/gui/file/51511843daffe2351945fd59f938b10133fde910fcca549b6899623fa035888a) (Type: FILE)
  - [2aa94ff67a7ac2e94275399fc368d9fd78d976feaa627b6b5693d4f4e42b36af](https://www.virustotal.com/gui/file/2aa94ff67a7ac2e94275399fc368d9fd78d976feaa627b6b5693d4f4e42b36af) (Type: FILE)
  - [343f0f09fec8bb5c611329f60eb997a6f14b2821c50c60fc745c5ce32d494cbc](https://www.virustotal.com/gui/file/343f0f09fec8bb5c611329f60eb997a6f14b2821c50c60fc745c5ce32d494cbc) (Type: FILE)
  - [29ee10375906b8713d348aecd7c5f6086de46b96077d5b6b68121b1c0f11c671](https://www.virustotal.com/gui/file/29ee10375906b8713d348aecd7c5f6086de46b96077d5b6b68121b1c0f11c671) (Type: FILE)
  - [8685c9363ea2d0ecbe0bc07be29767cbcd2e3c196ca279dc59ae4b820b9b543e](https://www.virustotal.com/gui/file/8685c9363ea2d0ecbe0bc07be29767cbcd2e3c196ca279dc59ae4b820b9b543e) (Type: FILE)
  - [0fed9b68453bf5a5f3f8a8e29bc3d952d8da27e0c28ed36d5bd47b743d7fe209](https://www.virustotal.com/gui/file/0fed9b68453bf5a5f3f8a8e29bc3d952d8da27e0c28ed36d5bd47b743d7fe209) (Type: FILE)
  - [2f0eccc9e5b004913171a7981ab1a7ec8bc44cca84f638921ec374a1542a64c5](https://www.virustotal.com/gui/file/2f0eccc9e5b004913171a7981ab1a7ec8bc44cca84f638921ec374a1542a64c5) (Type: FILE)
  - [01a8d19340fc144ec2fd4224eaab22d66a579f17aed085bc3c3055d61b1ce508](https://www.virustotal.com/gui/file/01a8d19340fc144ec2fd4224eaab22d66a579f17aed085bc3c3055d61b1ce508) (Type: FILE)
  - [6ab481a55109c82606dc32953296c868b05b9c0e619a13b5f8cf6d18d17cf940](https://www.virustotal.com/gui/file/6ab481a55109c82606dc32953296c868b05b9c0e619a13b5f8cf6d18d17cf940) (Type: FILE)
  - [7c8e5d5c5de53cb5de877971d8e520080cc0ee5679093374fe8908d146f41f10](https://www.virustotal.com/gui/file/7c8e5d5c5de53cb5de877971d8e520080cc0ee5679093374fe8908d146f41f10) (Type: FILE)
  - [ae259c62769ea4280fa18beefe283301d3f4033139991fe269ff0917a0df727b](https://www.virustotal.com/gui/file/ae259c62769ea4280fa18beefe283301d3f4033139991fe269ff0917a0df727b) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://baas.ac.uk/wp-admin/maint/html/en](https://www.virustotal.com/gui/url/9e002ffb83cb12309773ae31faaa09037d8f35ac13c4968f6982c78fcfb45aca) *(Verdict: 1/92 malicious)*
  - [http://baas.ac.uk/](https://www.virustotal.com/gui/url/5a87110f611b9e0a0ecd47bcbd0d434c6100a97144c13c6ddfb28f21cad8ad5d) *(Verdict: 0/92 malicious)*
  - [https://baas.ac.uk/](https://www.virustotal.com/gui/url/88381545993b421e0616f8680fbc7b946db504ab1ca6efab1b93d5de4026eb0b) *(Verdict: 0/92 malicious)*
  - [http://baas.ac.uk/muthfoundersaward2015](https://www.virustotal.com/gui/url/d90241830087e715dd285d3ec9ec81837bac8f10147832a06d5dbb8f6b25c9c2) *(Verdict: 0/92 malicious)*
  - [https://baas.ac.uk/baas-archive/2020/07/the-open-door-era-united-states-foreign-policy-in-the-twentieth-century/](https://www.virustotal.com/gui/url/2e9b60ec159baffdacb3c9e82daeea17edc04bd04ce6e9c8ea6cbc96d1bc13d6) *(Verdict: 0/95 malicious)*
  - [https://baas.ac.uk/civicrm/?civiwp=CiviCRM&q=civicrm/mailing/optout&reset=1&jid=444&qid=213714&h=toyguexpmhfgvz7i](https://www.virustotal.com/gui/url/a45645830e1616876a67f1cbbdd4225985bef15856c0353bb4dddc852f47c163) *(Verdict: 0/97 malicious)*
  - [https://baas.ac.uk/civicrm/?civiwp=CiviCRM&q=civicrm/mailing/url&u=2853&qid=209851](https://www.virustotal.com/gui/url/93f6469bf3e6f64c358d78e62045856302e22a811b8b9d93cc27d5ba2d9a679d) *(Verdict: 0/97 malicious)*
  - [https://baas.ac.uk/wp-content/uploads/2024/03/3-The-Civil-Rights-Movement-Women-and-Gender-Independent-Task.docx](https://www.virustotal.com/gui/url/9ce112c7f459c3ab4b76ea25bc974552f0398bcb6b420991fce56c6a864403bf) *(Verdict: 0/98 malicious)*
  - [https://baas.ac.uk/baas-archive/2010/05/jay-kleinberg-women-in-american-society-1820-1920/](https://www.virustotal.com/gui/url/32b472cfcb346a3b0a530593ce4b10fc2f085ad0f76f0b3ab95cde6a9509645e) *(Verdict: 0/98 malicious)*
  - [https://baas.ac.uk/usso/champions-of-compassion-the-american-council-of-voluntary-agencies-for-foreign-service-and-cold-war-era-u-s-foreign-policy/](https://www.virustotal.com/gui/url/9f27c7721ea4927f8f70c620a50a42ff4467ba4ad0058b6cc8d9c81fd37de94c) *(Verdict: 0/98 malicious)*
  - [https://baas.ac.uk/wp-content/plugins/civicrm/civicrm/packages/smarty5/vendor/smarty/smarty/src/Filter/](https://www.virustotal.com/gui/url/7f8d8c5ebb38e5a070959c7079ceb668bbf91ee1c3fb92ff316c83b59d2ffeaf) *(Verdict: 0/97 malicious)*
  - [https://baas.ac.uk/wp-content/plugins/civicrm/includes/compatibility/](https://www.virustotal.com/gui/url/e4e09f0eff4ed403dd8a42571533c5790ce8ea3f0696b10a248c4edbd8ab94f2) *(Verdict: 0/97 malicious)*
  - [https://baas.ac.uk/news-and-events/2024/03/peoples-diplomacy-how-americans-and-chinese-transformed-us-china-relations-during-the-cold-war-by-kazushi-minami/](https://www.virustotal.com/gui/url/c6ce5c2bc0940f7ecc656d2dbfbdcf207af5e32d7412f476f7cc6dcea0a1a551) *(Verdict: 0/96 malicious)*
  - [https://baas.ac.uk/baas-archive/2010/05/ralph-willett-hard-boiled-detective-fiction/](https://www.virustotal.com/gui/url/67ef71646676c9cad5613e52ea3dffeaac7d58c1855142f6c32e63d2757c8d50) *(Verdict: 0/95 malicious)*
  - [https://baas.ac.uk/usso/the-water-cure-journal-and-herald-of-reform-understanding-hydropathy-in-antebellum-america/](https://www.virustotal.com/gui/url/895d6c05095bfa5430e34baf2bed6602fe8c61155a17a9d765f36321929fcecf) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [185.139.7.57](https://www.virustotal.com/gui/ip-address/185.139.7.57) *(Date: 2026-05-24)*
  - [103.214.44.161](https://www.virustotal.com/gui/ip-address/103.214.44.161) *(Date: 2026-05-13)*
  - [78.157.192.94](https://www.virustotal.com/gui/ip-address/78.157.192.94) *(Date: 2025-05-15)*
  - [78.110.160.250](https://www.virustotal.com/gui/ip-address/78.110.160.250) *(Date: 2024-02-01)*
  - [103.214.44.7](https://www.virustotal.com/gui/ip-address/103.214.44.7) *(Date: 2024-01-14)*
  - [103.214.44.28](https://www.virustotal.com/gui/ip-address/103.214.44.28) *(Date: 2022-08-30)*
  - [185.151.30.156](https://www.virustotal.com/gui/ip-address/185.151.30.156) *(Date: 2020-01-17)*
  - [185.151.28.156](https://www.virustotal.com/gui/ip-address/185.151.28.156) *(Date: 2019-11-17)*
  - [217.199.187.71](https://www.virustotal.com/gui/ip-address/217.199.187.71) *(Date: 2018-06-24)*
  - [88.208.252.216](https://www.virustotal.com/gui/ip-address/88.208.252.216) *(Date: 2013-10-22)*
- **Subdomains**:
  - [old.baas.ac.uk](https://www.virustotal.com/gui/domain/old.baas.ac.uk)
  - [maillist.baas.ac.uk](https://www.virustotal.com/gui/domain/maillist.baas.ac.uk)
  - [dev.baas.ac.uk](https://www.virustotal.com/gui/domain/dev.baas.ac.uk)
  - [usso.baas.ac.uk](https://www.virustotal.com/gui/domain/usso.baas.ac.uk)
  - [outlook.baas.ac.uk](https://www.virustotal.com/gui/domain/outlook.baas.ac.uk)
  - [baas.ac.uk](https://www.virustotal.com/gui/domain/baas.ac.uk)
  - [webmail.baas.ac.uk](https://www.virustotal.com/gui/domain/webmail.baas.ac.uk)
  - [mail3.baas.ac.uk](https://www.virustotal.com/gui/domain/mail3.baas.ac.uk)
  - [imap1.baas.ac.uk](https://www.virustotal.com/gui/domain/imap1.baas.ac.uk)
  - [mx.baas.ac.uk](https://www.virustotal.com/gui/domain/mx.baas.ac.uk)
  - [server2.baas.ac.uk](https://www.virustotal.com/gui/domain/server2.baas.ac.uk)
  - [mx3.baas.ac.uk](https://www.virustotal.com/gui/domain/mx3.baas.ac.uk)
  - [server.baas.ac.uk](https://www.virustotal.com/gui/domain/server.baas.ac.uk)
  - [smtp1.baas.ac.uk](https://www.virustotal.com/gui/domain/smtp1.baas.ac.uk)
  - [mailx.baas.ac.uk](https://www.virustotal.com/gui/domain/mailx.baas.ac.uk)
---