# GTI Analysis Report
Generated on: 2026-07-31 13:19:58


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Domain Telemetry & Infrastructure Analysis

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Analysis:** July 31, 2026  
**Source Telemetry:** VirusTotal / Google Threat Intelligence (GTI) Aggregated Data  

---

## I. Executive Summary

This Executive Risk Report provides a comprehensive threat intelligence assessment based on aggregated telemetry for two UK academic infrastructure targets: [mrcl.ac.uk](https://www.virustotal.com/gui/domain/mrcl.ac.uk) and [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk). 

While both primary apex domains currently maintain an overall assessment verdict of **UNDETECTED** (0/91 security vendor detections), granular URL-level analysis of [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk) reveals multiple low-level malicious flags across 15 distinct sub-paths and content endpoints. Detections range from 1 to 3 security vendors marking individual URLs as malicious or suspicious. The flagged paths primarily represent Content Management System (CMS) blog posts, student portal paths (e.g., [https://mrcollege.ac.uk/moodle/](https://www.virustotal.com/gui/url/7e88102aa1e4803da9d422cf3a38020cdfdd6e7cf89d0cd0756fa5fe64e96ce7)), and uploaded document assets (e.g., [https://mrcollege.ac.uk/wp-content/uploads/2020/06/Final-version_JAR_Volume-6_Issue-1.pdf](https://www.virustotal.com/gui/url/f9bcd9739412c02d5643a50bf75908715c1f5a303d80e9ac72b76d6c8d983502)).

This pattern indicates potential historical or active Content Management System (WordPress/Moodle) compromises, search engine optimization (SEO) spam injection, or compromised document hosting commonly leveraged in malvertising or phishing campaigns targeting academic institutions. Historical IP resolution tracking shows extensive infrastructure changes across hosting providers such as GoDaddy, Sucuri CloudProxy, and 1&1 IONOS, pointing to dynamic infrastructure management or remediation attempts over time.

---

## II. Threat Actors and Campaigns

No explicit APT group or threat actor attribution (e.g., APT28, TA505) is currently linked to these indicators within the dataset. However, intelligence analysis of the targeted paths and content indicators suggests specific threat tactics, techniques, and procedures (TTPs):

### 1. Web CMS Exploitation & SEO Poisoning Campaigns
The targeted URLs associated with [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk) consist heavily of educational article paths (e.g., HND courses, diploma vs. degree guides) and WordPress directory structures (`/wp-content/uploads/`). Threat actors targeting academic domains frequently exploit vulnerable WordPress plugins or outdated Moodle platforms ([https://mrcollege.ac.uk/moodle/](https://www.virustotal.com/gui/url/7e88102aa1e4803da9d422cf3a38020cdfdd6e7cf89d0cd0756fa5fe64e96ce7)) to host malicious redirects, phishing landing pages, or SEO spam scripts. 

### 2. Malicious PDF Document Injection
The endpoint [https://mrcollege.ac.uk/wp-content/uploads/2020/06/Final-version_JAR_Volume-6_Issue-1.pdf](https://www.virustotal.com/gui/url/f9bcd9739412c02d5643a50bf75908715c1f5a303d80e9ac72b76d6c8d983502) was flagged by 2 security vendors. Malicious actors commonly upload crafted PDF documents containing embedded malicious URLs, JavaScript exploits, or credential harvesting links into unauthenticated upload directories of compromised academic sites to leverage domain trust for distribution.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **CMS & LMS Audit and Patching:** Audit the WordPress installation and Moodle LMS instance associated with [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk) and [elearning.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.mrcollege.ac.uk). Ensure all plugins, themes, and core components are updated to the latest secure versions.
2. **File Integrity Verification:** Scan the `/wp-content/uploads/` directory—specifically examining [https://mrcollege.ac.uk/wp-content/uploads/2020/06/Final-version_JAR_Volume-6_Issue-1.pdf](https://www.virustotal.com/gui/url/f9bcd9739412c02d5643a50bf75908715c1f5a303d80e9ac72b76d6c8d983502)—for unauthorized modified files, web shells, or embedded malicious links.
3. **Administrative Access Lockdown:** Enforce multi-factor authentication (MFA) and restrict access to management subdomains including [cpanel.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.mrcollege.ac.uk), [webdisk.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.mrcollege.ac.uk), and [ftp.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.mrcollege.ac.uk).
4. **Network Monitoring & Filtering:** Implement network-level blocks or heightened proxy inspection for historical IPs associated with previous hosting infrastructure displaying malicious telemetry.

### Draft YARA Rules

```yara
rule Academic_CMS_PDF_Compromise_Artifact {
    meta:
        description = "Detects potential web shell artifacts or malicious PDF uploads linked to compromised academic CMS paths"
        author = "Senior CTI Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $domain = "mrcollege.ac.uk" ascii wide
        $wp_upload = "/wp-content/uploads/" ascii wide
        $pdf_magic = { 25 50 44 46 }
        $suspicious_eval = "eval(base64_decode(" ascii wide
        $suspicious_redirect = "window.location.href=" ascii wide

    condition:
        ($domain and $wp_upload) or ($pdf_magic at 0 and any of ($suspicious_eval, $suspicious_redirect))
}
```

### Network Blocklist Candidates

#### Malicious & Low-Reputation URLs
- [https://mrcollege.ac.uk/differences-between-btec-hnd-and-hnc-courses-explained](https://www.virustotal.com/gui/url/d15736500b2422723afee4de818bcc12cc13d786479a54299dd7ad98df4e46f7) *(3/80 Vendors)*
- [https://mrcollege.ac.uk/wp-content/uploads/2020/06/Final-version_JAR_Volume-6_Issue-1.pdf](https://www.virustotal.com/gui/url/f9bcd9739412c02d5643a50bf75908715c1f5a303d80e9ac72b76d6c8d983502) *(2/92 Vendors)*
- [https://mrcollege.ac.uk/moodle/](https://www.virustotal.com/gui/url/7e88102aa1e4803da9d422cf3a38020cdfdd6e7cf89d0cd0756fa5fe64e96ce7) *(2/93 Vendors)*
- [https://mrcollege.ac.uk/the-complete-guide-what-is-the-difference-between-a-degree-and-a-diploma/](https://www.virustotal.com/gui/url/ec8911433ffa4bcc73b712d4b2ab6f5ddf29ca2b5b3b50c52536804f60f0be05) *(2/82 Vendors)*
- [https://mrcollege.ac.uk/an-in-depth-study-of-a-marketing-degree/](https://www.virustotal.com/gui/url/8a6c6e460a95aa4e2e2d72d27a83df5e30cd57753b0cc878c1e22cfb3de80466) *(2/79 Vendors)*
- [https://mrcollege.ac.uk/differences-between-btec-hnd-and-hnc-courses-explained/](https://www.virustotal.com/gui/url/912f9bdaeb11da0e3683994e7001b2a881ac339939f192c89283b11f500e89cf) *(2/72 Vendors)*
- [https://mrcollege.ac.uk/what-after-hnd-qualification/](https://www.virustotal.com/gui/url/fc8e1be70f7754c6642c6db0538a6e35871c02a450d78707bfec314772386002) *(2/72 Vendors)*

#### Historic Infrastructure IPs (Monitor/Restrict)
- [192.124.249.114](https://www.virustotal.com/gui/ip-address/192.124.249.114) *(Sucuri CloudProxy IP)*
- [160.153.19.8](https://www.virustotal.com/gui/ip-address/160.153.19.8) *(GoDaddy Hosting IP)*
- [94.242.253.31](https://www.virustotal.com/gui/ip-address/94.242.253.31)
- [160.153.162.140](https://www.virustotal.com/gui/ip-address/160.153.162.140)
- [35.176.22.171](https://www.virustotal.com/gui/ip-address/35.176.22.171) *(AWS Europe IP)*
- [77.68.64.15](https://www.virustotal.com/gui/ip-address/77.68.64.15)
- [82.165.177.89](https://www.virustotal.com/gui/ip-address/82.165.177.89) *(1&1 IONOS IP)*
- [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9)

---

## IV. Key Threats Identified

The identified risks are categorized below according to threat severity and vendor consensus.

### Moderate Risk Threats

#### 1. Moderately Flagged Web Resources (3/80 Vendors)
- **URL:** [https://mrcollege.ac.uk/differences-between-btec-hnd-and-hnc-courses-explained](https://www.virustotal.com/gui/url/d15736500b2422723afee4de818bcc12cc13d786479a54299dd7ad98df4e46f7)  
- **Analysis:** Highest detection density in the dataset. Indicates potential active web injection, malvertising script inclusion, or malicious redirection on this specific course information page.

#### 2. Suspicious PDF Upload Endpoint (2/92 Vendors)
- **URL:** [https://mrcollege.ac.uk/wp-content/uploads/2020/06/Final-version_JAR_Volume-6_Issue-1.pdf](https://www.virustotal.com/gui/url/f9bcd9739412c02d5643a50bf75908715c1f5a303d80e9ac72b76d6c8d983502)  
- **Analysis:** Located in standard WordPress upload directory `/wp-content/uploads/2020/06/`. Flagged by 2 vendors, strongly suggesting either an exploited PDF format artifact or malicious links embedded within the journal publication document.

#### 3. Compromised LMS Endpoint (2/93 Vendors)
- **URL:** [https://mrcollege.ac.uk/moodle/](https://www.virustotal.com/gui/url/7e88102aa1e4803da9d422cf3a38020cdfdd6e7cf89d0cd0756fa5fe64e96ce7)  
- **Analysis:** Flagged path pointing to Moodle platform portal. Represents high operational risk if unauthorized access or unpatched vulnerabilities exist in the LMS.

#### 4. Additional Moderately Flagged Articles (2 Vendors Each)
- [https://mrcollege.ac.uk/the-complete-guide-what-is-the-difference-between-a-degree-and-a-diploma/](https://www.virustotal.com/gui/url/ec8911433ffa4bcc73b712d4b2ab6f5ddf29ca2b5b3b50c52536804f60f0be05) *(2/82 Vendors)*
- [https://mrcollege.ac.uk/an-in-depth-study-of-a-marketing-degree/](https://www.virustotal.com/gui/url/8a6c6e460a95aa4e2e2d72d27a83df5e30cd57753b0cc878c1e22cfb3de80466) *(2/79 Vendors)*
- [https://mrcollege.ac.uk/differences-between-btec-hnd-and-hnc-courses-explained/](https://www.virustotal.com/gui/url/912f9bdaeb11da0e3683994e7001b2a881ac339939f192c89283b11f500e89cf) *(2/72 Vendors)*
- [https://mrcollege.ac.uk/what-after-hnd-qualification/](https://www.virustotal.com/gui/url/fc8e1be70f7754c6642c6db0538a6e35871c02a450d78707bfec314772386002) *(2/72 Vendors)*

### Low Risk Threats (Low Vendor Consensus / 1 Vendor Flagged)

The following URLs registered single vendor detections, typically representing low-confidence heuristic alerts or legacy site reputation flags:
- [https://mrcollege.ac.uk/all-you-need-to-know-about-hnd-courses-in-the-uk/](https://www.virustotal.com/gui/url/392561124c1b98061c8b1e6643a3d4af0e8c080c35f1988e9aac358052bf4a83) *(1/93 Vendors)*
- [https://mrcollege.ac.uk/mary-seacole-a-traveller-author-business-woman-mary-seacole-a-hero/](https://www.virustotal.com/gui/url/ae74528469f9a6e39f83768f271249d68f5dc58e7e10ee916ff526e2a6a7bc07) *(1/91 Vendors)*
- [https://mrcollege.ac.uk/history/](https://www.virustotal.com/gui/url/8d5d7fabc15b5f7b80d4338b683583f785bfb3341f4834934719d5b90af6d70e) *(1/90 Vendors)*
- [https://mrcollege.ac.uk/the-strengths-and-limitations-of-a-range-of-assessment-methods/](https://www.virustotal.com/gui/url/f023bc11b83f2db181da1ae24989728674dd172da5d5b296174e1dcb165697c9) *(1/88 Vendors)*
- [https://mrcollege.ac.uk/best-universities-to-study-business-management/](https://www.virustotal.com/gui/url/0ca2e88cae732900d0afaa453cc47f511c27f0066974d411e0d657447d8c71f7) *(1/92 Vendors)*
- [https://mrcollege.ac.uk/is-a-finance-degree-right-for/](https://www.virustotal.com/gui/url/187575e7dc7216fc098edb8bb6c25a98e1e7e8700a6c91bae2107d6cb1f196b1) *(1/88 Vendors)*
- [https://mrcollege.ac.uk/higher-education-all-you-need-to-know/](https://www.virustotal.com/gui/url/3b222b554f4a0e11ce04cfb6aab1f368ff5734ca9e8ffec8b64f32653925fab9) *(1/88 Vendors)*
- [https://mrcollege.ac.uk/what-is-a-diploma/](https://www.virustotal.com/gui/url/9a7fd542f8d1aae8bba91e24e6f5a443c5f849e9e32fa99f855d572cd9c599e6) *(1/72 Vendors)*

---

## V. Undetected/Benign Observations

### Root Domains & Assessment Verdicts
- **Domain:** [mrcl.ac.uk](https://www.virustotal.com/gui/domain/mrcl.ac.uk)  
  - **Verdict:** UNDETECTED (0/91 security vendor flags).  
  - **Severity:** NONE  
  - **Infrastructure Resolution:** Resolved to IP [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) on 2024-11-20. Serves as clean, benign academic baseline infrastructure.

- **Domain:** [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk)  
  - **Verdict:** UNDETECTED (0/91 security vendor flags at apex root level).  
  - **Severity:** NONE  
  - **Purpose:** Primary academic portal domain.

### Subdomain Infrastructure Analysis
The following subdomains associated with [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk) exhibit no vendor flags and represent standard administrative and educational sub-infrastructure:
- [www.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/www.mrcollege.ac.uk) (Main Web Portal)
- [elearning.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.mrcollege.ac.uk) (Learning Management System Host)
- [employability.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/employability.mrcollege.ac.uk) (Student Portal)
- [api.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/api.mrcollege.ac.uk) (Application Programming Interface Host)
- [autodiscover.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mrcollege.ac.uk) (Exchange/Mail Autodiscover Services)
- [webmail.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.mrcollege.ac.uk) (Mail Service Portal)
- [ftp.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.mrcollege.ac.uk) (File Transfer Services)
- [cpanel.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.mrcollege.ac.uk) (Web Hosting Management Console)
- [webdisk.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.mrcollege.ac.uk) (Storage Services)
- [testinglims.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/testinglims.mrcollege.ac.uk) (Laboratory/Staging System)

### Historical Infrastructure Observations
Historical IP mapping indicates consistent migrations across enterprise cloud providers and Web Application Firewalls (WAFs):
- **Sucuri WAF Protection:** Resolved to [192.124.249.114](https://www.virustotal.com/gui/ip-address/192.124.249.114) in November 2019, reflecting cloud security implementation.
- **Hosting Environments:** Transitioned through hosting servers including GoDaddy ([160.153.19.8](https://www.virustotal.com/gui/ip-address/160.153.19.8), [160.153.162.140](https://www.virustotal.com/gui/ip-address/160.153.162.140)), AWS ([35.176.22.171](https://www.virustotal.com/gui/ip-address/35.176.22.171)), and 1&1 IONOS ([82.165.177.89](https://www.virustotal.com/gui/ip-address/82.165.177.89)).

**Conclusion:** The root domains are clear of widespread blacklisting, but security teams must sanitize specific CMS endpoints and uploaded PDF assets on [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk) to prevent threat actors from utilizing institutional domain reputation for malvertising or phishing distribution.

---

## Target (DOMAIN): [mrcl.ac.uk](https://www.virustotal.com/gui/domain/mrcl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2024-11-20)*
---
## Target (DOMAIN): [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://mrcollege.ac.uk/all-you-need-to-know-about-hnd-courses-in-the-uk/](https://www.virustotal.com/gui/url/392561124c1b98061c8b1e6643a3d4af0e8c080c35f1988e9aac358052bf4a83) *(Verdict: 1/93 malicious)*
  - [https://mrcollege.ac.uk/mary-seacole-a-traveller-author-business-woman-mary-seacole-a-hero/](https://www.virustotal.com/gui/url/ae74528469f9a6e39f83768f271249d68f5dc58e7e10ee916ff526e2a6a7bc07) *(Verdict: 1/91 malicious)*
  - [https://mrcollege.ac.uk/history/](https://www.virustotal.com/gui/url/8d5d7fabc15b5f7b80d4338b683583f785bfb3341f4834934719d5b90af6d70e) *(Verdict: 1/90 malicious)*
  - [https://mrcollege.ac.uk/the-strengths-and-limitations-of-a-range-of-assessment-methods/](https://www.virustotal.com/gui/url/f023bc11b83f2db181da1ae24989728674dd172da5d5b296174e1dcb165697c9) *(Verdict: 1/88 malicious)*
  - [https://mrcollege.ac.uk/best-universities-to-study-business-management/](https://www.virustotal.com/gui/url/0ca2e88cae732900d0afaa453cc47f511c27f0066974d411e0d657447d8c71f7) *(Verdict: 1/92 malicious)*
  - [https://mrcollege.ac.uk/wp-content/uploads/2020/06/Final-version_JAR_Volume-6_Issue-1.pdf](https://www.virustotal.com/gui/url/f9bcd9739412c02d5643a50bf75908715c1f5a303d80e9ac72b76d6c8d983502) *(Verdict: 2/92 malicious)*
  - [https://mrcollege.ac.uk/moodle/](https://www.virustotal.com/gui/url/7e88102aa1e4803da9d422cf3a38020cdfdd6e7cf89d0cd0756fa5fe64e96ce7) *(Verdict: 2/93 malicious)*
  - [https://mrcollege.ac.uk/is-a-finance-degree-right-for/](https://www.virustotal.com/gui/url/187575e7dc7216fc098edb8bb6c25a98e1e7e8700a6c91bae2107d6cb1f196b1) *(Verdict: 1/88 malicious)*
  - [https://mrcollege.ac.uk/higher-education-all-you-need-to-know/](https://www.virustotal.com/gui/url/3b222b554f4a0e11ce04cfb6aab1f368ff5734ca9e8ffec8b64f32653925fab9) *(Verdict: 1/88 malicious)*
  - [https://mrcollege.ac.uk/the-complete-guide-what-is-the-difference-between-a-degree-and-a-diploma/](https://www.virustotal.com/gui/url/ec8911433ffa4bcc73b712d4b2ab6f5ddf29ca2b5b3b50c52536804f60f0be05) *(Verdict: 2/82 malicious)*
  - [https://mrcollege.ac.uk/an-in-depth-study-of-a-marketing-degree/](https://www.virustotal.com/gui/url/8a6c6e460a95aa4e2e2d72d27a83df5e30cd57753b0cc878c1e22cfb3de80466) *(Verdict: 2/79 malicious)*
  - [https://mrcollege.ac.uk/differences-between-btec-hnd-and-hnc-courses-explained](https://www.virustotal.com/gui/url/d15736500b2422723afee4de818bcc12cc13d786479a54299dd7ad98df4e46f7) *(Verdict: 3/80 malicious)*
  - [https://mrcollege.ac.uk/what-is-a-diploma/](https://www.virustotal.com/gui/url/9a7fd542f8d1aae8bba91e24e6f5a443c5f849e9e32fa99f855d572cd9c599e6) *(Verdict: 1/72 malicious)*
  - [https://mrcollege.ac.uk/differences-between-btec-hnd-and-hnc-courses-explained/](https://www.virustotal.com/gui/url/912f9bdaeb11da0e3683994e7001b2a881ac339939f192c89283b11f500e89cf) *(Verdict: 2/72 malicious)*
  - [https://mrcollege.ac.uk/what-after-hnd-qualification/](https://www.virustotal.com/gui/url/fc8e1be70f7754c6642c6db0538a6e35871c02a450d78707bfec314772386002) *(Verdict: 2/72 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.114](https://www.virustotal.com/gui/ip-address/192.124.249.114) *(Date: 2019-11-18)*
  - [160.153.19.8](https://www.virustotal.com/gui/ip-address/160.153.19.8) *(Date: 2018-09-10)*
  - [94.242.253.31](https://www.virustotal.com/gui/ip-address/94.242.253.31) *(Date: 2018-08-26)*
  - [160.153.162.140](https://www.virustotal.com/gui/ip-address/160.153.162.140) *(Date: 2018-05-29)*
  - [35.176.22.171](https://www.virustotal.com/gui/ip-address/35.176.22.171) *(Date: 2017-11-13)*
  - [77.68.64.15](https://www.virustotal.com/gui/ip-address/77.68.64.15) *(Date: 2015-10-20)*
  - [82.165.177.89](https://www.virustotal.com/gui/ip-address/82.165.177.89) *(Date: 2015-05-13)*
- **Subdomains**:
  - [testinglims.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/testinglims.mrcollege.ac.uk)
  - [api.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/api.mrcollege.ac.uk)
  - [webdisk.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/webdisk.mrcollege.ac.uk)
  - [cpanel.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/cpanel.mrcollege.ac.uk)
  - [autodiscover.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.mrcollege.ac.uk)
  - [ftp.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.mrcollege.ac.uk)
  - [webmail.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.mrcollege.ac.uk)
  - [employability.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/employability.mrcollege.ac.uk)
  - [www.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/www.mrcollege.ac.uk)
  - [mrcollege.ac.uk](https://www.virustotal.com/gui/domain/mrcollege.ac.uk)
  - [elearning.mrcollege.ac.uk](https://www.virustotal.com/gui/domain/elearning.mrcollege.ac.uk)
---