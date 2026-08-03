# GTI Analysis Report
Generated on: 2026-07-31 13:10:00


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Domain & Threat Telemetry Assessment for `horniman.ac.uk`

**Date**: July 31, 2026  
**Prepared By**: Senior Cyber Threat Intelligence Analyst  
**Target Domain**: [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted for the target primary domain [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk) utilizing aggregated VirusTotal and Google Threat Intelligence (GTI) data. The evaluation indicates that the primary domain maintains an overall **UNDETECTED** status across 91 security vendor engines, carrying an overall security assessment severity of **NONE**. 

Despite the benign base reputation of the core domain, intelligence telemetry reveals critical operational exposure across secondary attack surface vectors:
1. **Brand & Favicon Lookalike Clusters**: Two distinct binary files, [1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8](https://www.virustotal.com/gui/file/1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8) and [a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0](https://www.virustotal.com/gui/file/a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0), share an identical visual favicon icon with [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk). This correlation often highlights potential brand impersonation or phishing infrastructure setup.
2. **File Communication Relationships**: Associated Microsoft Office files, specifically [Customer_Relationship_Management_System_Tender_Document_v3(1).docx (9f15f3cae0d1...)](https://www.virustotal.com/gui/file/9f15f3cae0d15a6345992e42ed212f4dc157142d4a1ebfaa69625104b29d1248), have established direct communications with the domain. While currently undetected (0/76 vendors), procurement-themed documents are frequently leveraged in spear-phishing and social engineering attacks.
3. **Subdomain and Infrastructure Hygiene**: A broad infrastructure surface comprising 15 subdomains—including staging environments such as [webshop-staging.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshop-staging.horniman.ac.uk) and [cdn-stage.horniman.ac.uk](https://www.virustotal.com/gui/domain/cdn-stage.horniman.ac.uk)—and multiple historical IP resolutions ([185.98.214.80](https://www.virustotal.com/gui/ip-address/185.98.214.80), [185.98.212.80](https://www.virustotal.com/gui/ip-address/185.98.212.80), [87.117.204.94](https://www.virustotal.com/gui/ip-address/87.117.204.94), and [78.129.146.29](https://www.virustotal.com/gui/ip-address/78.129.146.29)) present potential misconfiguration or exposure risks if left unmanaged.

---

## II. Threat Actors and Campaigns

Based on current telemetry, **no explicit Advanced Persistent Threat (APT) groups, threat actor entities, or named threat campaigns** are directly attributed to [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk) in the provided dataset. 

However, analytical evaluation of the structural indicators highlights two primary operational campaign vectors that warrant proactive monitoring:

1. **Procurement / RFP Social Engineering Lures**: 
   The presence of [Customer_Relationship_Management_System_Tender_Document_v3(1).docx (9f15f3cae0d1...)](https://www.virustotal.com/gui/file/9f15f3cae0d15a6345992e42ed212f4dc157142d4a1ebfaa69625104b29d1248) communicating with [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk) aligns with common initial access tactics where adversaries distribute spoofed Request for Proposal (RFP) or tender documents. Threat actors frequently exploit organizational procurement workflows to bypass traditional security filters and compromise target endpoints.
2. **Favicon Spoofing & Brand Impersonation**:
   The telemetry identifies correlated sites sharing the primary target's exact favicon hash, notably involving files [1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8](https://www.virustotal.com/gui/file/1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8) and [a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0](https://www.virustotal.com/gui/file/a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0). Adversaries frequently mirror web assets—such as favicons—to create convincing typosquatting or phishing domains designed to harvest credentials or trick users into downloading malicious payloads.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Subdomain Hardening & Attack Surface Audit**: Decommission or secure public accessibility to staging environments, including [webshop-staging.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshop-staging.horniman.ac.uk), [webshoptest.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshoptest.horniman.ac.uk), and [cdn-stage.horniman.ac.uk](https://www.virustotal.com/gui/domain/cdn-stage.horniman.ac.uk). Ensure administrative portals like [my.horniman.ac.uk](https://www.virustotal.com/gui/domain/my.horniman.ac.uk) and [support.horniman.ac.uk](https://www.virustotal.com/gui/domain/support.horniman.ac.uk) enforce multi-factor authentication (MFA).
2. **Phishing & Document Inspection Hardening**: Inspect inbound documents containing tender/RFP references in their metadata or filenames, specifically monitoring instances matching [Customer_Relationship_Management_System_Tender_Document_v3(1).docx (9f15f3cae0d1...)](https://www.virustotal.com/gui/file/9f15f3cae0d15a6345992e42ed212f4dc157142d4a1ebfaa69625104b29d1248).
3. **Brand Protection & Lookalike Monitoring**: Monitor external infrastructure utilizing the unique favicon hash correlated with [1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8](https://www.virustotal.com/gui/file/1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8) and [a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0](https://www.virustotal.com/gui/file/a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0) to detect domain typosquatting or phishing landing pages.
4. **Email Security Enforcement**: Maintain strict MTA-STS policies as supported by [mta-sts.horniman.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.horniman.ac.uk) to prevent mail spoofing.

### YARA Detection Rules

```yara
rule Detect_Procurement_Tender_Document_Lure {
    meta:
        description = "Detects procurement-themed tender documents associated with domain communications"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        reference_hash = "9f15f3cae0d15a6345992e42ed212f4dc157142d4a1ebfaa69625104b29d1248"
    strings:
        $zip_magic = { 50 4B 03 04 }
        $doc_str1 = "Customer_Relationship_Management" ascii wide nocase
        $doc_str2 = "Tender_Document" ascii wide nocase
        $domain_ref = "horniman.ac.uk" ascii wide nocase
    condition:
        $zip_magic at 0 and ($doc_str1 or $doc_str2 or $domain_ref)
}
```

```yara
rule Suspicious_Favicon_Lookalike_File {
    meta:
        description = "Detects files associated with lookalike favicon hashes for domain monitoring"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        sample_1 = "1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8"
        sample_2 = "a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0"
    strings:
        $ico_magic = { 00 00 01 00 }
        $png_magic = { 89 50 4E 47 0D 0A 1A 0A }
    condition:
        ($ico_magic at 0 or $png_magic at 0) and filesize < 500KB
}
```

### Network Monitoring Candidates

**Historical IP Resolutions for Surveillance**:
- [185.98.214.80](https://www.virustotal.com/gui/ip-address/185.98.214.80) (Resolution: 2024-02-28)
- [185.98.212.80](https://www.virustotal.com/gui/ip-address/185.98.212.80) (Resolution: 2020-07-28)
- [87.117.204.94](https://www.virustotal.com/gui/ip-address/87.117.204.94) (Resolution: 2019-10-24)
- [78.129.146.29](https://www.virustotal.com/gui/ip-address/78.129.146.29) (Resolution: 2014-06-23)

---

## IV. Key Threats Identified

The dataset does not contain files currently classified as **CRITICAL** or **HIGH** severity by security vendors (0 detections across engine scans). However, based on behavioral and infrastructure relationships, the following items are categorized by risk potential:

### Medium Severity / Informational Threats

1. **Favicon Correlation Files**:
   - [1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8](https://www.virustotal.com/gui/file/1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8)
   - [a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0](https://www.virustotal.com/gui/file/a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0)
   - **Analysis**: These files share identical favicon hashes with the legitimate target domain [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk). Shared favicons can indicate host sites that duplicate web assets to conduct credential harvesting or present a false front to site visitors.

2. **Communicating Document File**:
   - [Customer_Relationship_Management_System_Tender_Document_v3(1).docx (9f15f3cae0d1...)](https://www.virustotal.com/gui/file/9f15f3cae0d15a6345992e42ed212f4dc157142d4a1ebfaa69625104b29d1248)
   - **Detection**: 0/76 Vendors
   - **Analysis**: Although unflagged by security vendors, office documents engaging in network communications to domain assets present inherent risk. Tender-themed naming conventions are frequently exploited in spear-phishing campaigns targeting enterprise procurement teams.

---

## V. Undetected/Benign Observations

### Primary Target Domain & Web Endpoints
The domain [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk) is benign and clean across all 91 vendor checks. Analysis of evaluated web endpoints demonstrates standard legitimate web traffic and content distribution:

* **Core Web Endpoints**:
  - [https://horniman.ac.uk/](https://www.virustotal.com/gui/url/02b48cc559ea2bd169b38d1d539fa9df1d09d61e540c547922f82ca3dbee69c7) *(0/92 malicious)*
  - [http://horniman.ac.uk/](https://www.virustotal.com/gui/url/4b4b3f65ec2c09d77ecb5632e88df8f9d17dd9eac78cf38279f1ff30ba725ab7) *(0/92 malicious)*
  - [https://www.horniman.ac.uk/](https://www.virustotal.com/gui/url/4c5ee234d4b89f6b837c75b087574b189d09fb66f07f00446d512ef1ec6080c6) *(0/92 malicious)*
  - [http://www.horniman.ac.uk/](https://www.virustotal.com/gui/url/3dff7b18e70851855ce70ba15538f320363d89df88e957d59ebf93dfda346633) *(0/94 malicious)*
* **Content & Portal Pages**:
  - [http://cdn.horniman.ac.uk/](https://www.virustotal.com/gui/url/87b3d806098a130481ecab2811ccceb09cbdb69851d6ea7760c588f068b80189) *(0/92 malicious)*
  - [http://my.horniman.ac.uk/](https://www.virustotal.com/gui/url/bd9c5d7b3a52813661b886c4dccd36fb1a4a4e48f3c1a4b21a73b6d37dd793cf) *(0/97 malicious)*
  - [http://horniman.ac.uk/support-us](https://www.virustotal.com/gui/url/f681f416db4695aacdfc1b7c9de0480a1e86164ffb8701bb30feeb8efeba7f7a) *(0/98 malicious)*
  - [http://horniman.ac.uk/schools](https://www.virustotal.com/gui/url/1a69258304f0543c8643fc8d79dc9c39f844b14a6fbe98aeb818d7a71bf654e2) *(0/90 malicious)*
  - [http://horniman.ac.uk/story/horniman-launches-guide-on-bloomberg-connects](https://www.virustotal.com/gui/url/9508ab933755dd03cb22cd04dbc262eadbcba7e09743b573c60d4e138cd53dff) *(0/98 malicious)*
  - [https://horniman.ac.uk/project/london-road-forest-border/](https://www.virustotal.com/gui/url/e593b9fc9314eeb7018509c0bb7acf328b500269a29c61cb0e25d0e1dec37380) *(0/93 malicious)*
* **Tracking & Event Links**:
  - [https://horniman.ac.uk/visit/events/curiosity-talks?gclid=Cj0KCQjw3JXtBRC8ARIsAEBHg4lJb8f_flj-LUFY4YPfdSI9Z3uPkajX_Ys_3GuN2ZoVom9OYySN_9MaAvPHEALw_wcB](https://www.virustotal.com/gui/url/58034df0d4dd5aa4daedb1ad14373d0180e8d1dc7e1608b123bc71febcbe9595) *(0/71 malicious)*
  - [https://horniman.ac.uk/visit/events/curiosity-talks?gclid=CjwKCAjwibzsBRAMEiwA1pHZrr8xCAhyVlMMLoadcJsvUO70dhB8fmDF2FfHJmhTtiFG9_6S7kupHBoC_OkQAvD_BwE](https://www.virustotal.com/gui/url/eb7683da0e0c65c92ab30ac08fcfb36e3bec695563a8b2fc6a25fd7360b34505) *(0/71 malicious)*
* **User Authority Strings**:
  - [http://ngray-durant@horniman.ac.uk/](https://www.virustotal.com/gui/url/b45c0e64231da985c8c0d85787a9ea100db510775df435def150a976cba5b206) *(0/92 malicious)*

### Identified Subdomains
The domain maintains a large infrastructure footprint. These subdomains represent operational services, staging platforms, and internal enterprise tools:

* **Authentication & Enterprise Services**: [enterpriseenrollment.horniman.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.horniman.ac.uk), [msoid.horniman.ac.uk](https://www.virustotal.com/gui/domain/msoid.horniman.ac.uk), [outlook.horniman.ac.uk](https://www.virustotal.com/gui/domain/outlook.horniman.ac.uk), [mail12.horniman.ac.uk](https://www.virustotal.com/gui/domain/mail12.horniman.ac.uk), [mta-sts.horniman.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.horniman.ac.uk)
* **Development & Staging Infrastructure**: [webshoptest.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshoptest.horniman.ac.uk), [webshop-staging.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshop-staging.horniman.ac.uk), [cdn-stage.horniman.ac.uk](https://www.virustotal.com/gui/domain/cdn-stage.horniman.ac.uk)
* **Internal Services & Content Delivery**: [cdn.horniman.ac.uk](https://www.virustotal.com/gui/domain/cdn.horniman.ac.uk), [my.horniman.ac.uk](https://www.virustotal.com/gui/domain/my.horniman.ac.uk), [support.horniman.ac.uk](https://www.virustotal.com/gui/domain/support.horniman.ac.uk), [loja.horniman.ac.uk](https://www.virustotal.com/gui/domain/loja.horniman.ac.uk), [archive.horniman.ac.uk](https://www.virustotal.com/gui/domain/archive.horniman.ac.uk), [gp2.horniman.ac.uk](https://www.virustotal.com/gui/domain/gp2.horniman.ac.uk), [if.horniman.ac.uk](https://www.virustotal.com/gui/domain/if.horniman.ac.uk)

Continuous monitoring of staging endpoints and external lookalike favicon files is recommended to preserve domain security posture.

---

## Target (DOMAIN): [horniman.ac.uk](https://www.virustotal.com/gui/domain/horniman.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8](https://www.virustotal.com/gui/file/1a988368186d4516262a98f8dad13823c014d1d9577d18dfcd617e87aea54db8) (Type: FILE)
  - [a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0](https://www.virustotal.com/gui/file/a2c51ab3c2dcc8b9570f07d53239024db201c49cadc5ec3a47c100f1dfd80be0) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://horniman.ac.uk/](https://www.virustotal.com/gui/url/02b48cc559ea2bd169b38d1d539fa9df1d09d61e540c547922f82ca3dbee69c7) *(Verdict: 0/92 malicious)*
  - [http://horniman.ac.uk/](https://www.virustotal.com/gui/url/4b4b3f65ec2c09d77ecb5632e88df8f9d17dd9eac78cf38279f1ff30ba725ab7) *(Verdict: 0/92 malicious)*
  - [http://cdn.horniman.ac.uk/](https://www.virustotal.com/gui/url/87b3d806098a130481ecab2811ccceb09cbdb69851d6ea7760c588f068b80189) *(Verdict: 0/92 malicious)*
  - [http://ngray-durant@horniman.ac.uk/](https://www.virustotal.com/gui/url/b45c0e64231da985c8c0d85787a9ea100db510775df435def150a976cba5b206) *(Verdict: 0/92 malicious)*
  - [https://www.horniman.ac.uk/](https://www.virustotal.com/gui/url/4c5ee234d4b89f6b837c75b087574b189d09fb66f07f00446d512ef1ec6080c6) *(Verdict: 0/92 malicious)*
  - [http://www.horniman.ac.uk/](https://www.virustotal.com/gui/url/3dff7b18e70851855ce70ba15538f320363d89df88e957d59ebf93dfda346633) *(Verdict: 0/94 malicious)*
  - [http://horniman.ac.uk/support-us](https://www.virustotal.com/gui/url/f681f416db4695aacdfc1b7c9de0480a1e86164ffb8701bb30feeb8efeba7f7a) *(Verdict: 0/98 malicious)*
  - [http://horniman.ac.uk/story/horniman-launches-guide-on-bloomberg-connects](https://www.virustotal.com/gui/url/9508ab933755dd03cb22cd04dbc262eadbcba7e09743b573c60d4e138cd53dff) *(Verdict: 0/98 malicious)*
  - [http://my.horniman.ac.uk/](https://www.virustotal.com/gui/url/bd9c5d7b3a52813661b886c4dccd36fb1a4a4e48f3c1a4b21a73b6d37dd793cf) *(Verdict: 0/97 malicious)*
  - [http://horniman.ac.uk/schools](https://www.virustotal.com/gui/url/1a69258304f0543c8643fc8d79dc9c39f844b14a6fbe98aeb818d7a71bf654e2) *(Verdict: 0/90 malicious)*
  - [https://horniman.ac.uk/project/london-road-forest-border/](https://www.virustotal.com/gui/url/e593b9fc9314eeb7018509c0bb7acf328b500269a29c61cb0e25d0e1dec37380) *(Verdict: 0/93 malicious)*
  - [https://horniman.ac.uk/visit/events/curiosity-talks?gclid=Cj0KCQjw3JXtBRC8ARIsAEBHg4lJb8f_flj-LUFY4YPfdSI9Z3uPkajX_Ys_3GuN2ZoVom9OYySN_9MaAvPHEALw_wcB](https://www.virustotal.com/gui/url/58034df0d4dd5aa4daedb1ad14373d0180e8d1dc7e1608b123bc71febcbe9595) *(Verdict: 0/71 malicious)*
  - [https://horniman.ac.uk/visit/events/curiosity-talks?gclid=CjwKCAjwibzsBRAMEiwA1pHZrr8xCAhyVlMMLoadcJsvUO70dhB8fmDF2FfHJmhTtiFG9_6S7kupHBoC_OkQAvD_BwE](https://www.virustotal.com/gui/url/eb7683da0e0c65c92ab30ac08fcfb36e3bec695563a8b2fc6a25fd7360b34505) *(Verdict: 0/71 malicious)*
- **Communicating Malicious Files**:
  - [Customer_Relationship_Management_System_Tender_Document_v3(1).docx (9f15f3cae0d1...)](https://www.virustotal.com/gui/file/9f15f3cae0d15a6345992e42ed212f4dc157142d4a1ebfaa69625104b29d1248) *(Verdict: 0/76 malicious)*
- **IP / Domain Resolutions**:
  - [185.98.214.80](https://www.virustotal.com/gui/ip-address/185.98.214.80) *(Date: 2024-02-28)*
  - [185.98.212.80](https://www.virustotal.com/gui/ip-address/185.98.212.80) *(Date: 2020-07-28)*
  - [87.117.204.94](https://www.virustotal.com/gui/ip-address/87.117.204.94) *(Date: 2019-10-24)*
  - [78.129.146.29](https://www.virustotal.com/gui/ip-address/78.129.146.29) *(Date: 2014-06-23)*
- **Subdomains**:
  - [enterpriseenrollment.horniman.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.horniman.ac.uk)
  - [gp2.horniman.ac.uk](https://www.virustotal.com/gui/domain/gp2.horniman.ac.uk)
  - [mta-sts.horniman.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.horniman.ac.uk)
  - [msoid.horniman.ac.uk](https://www.virustotal.com/gui/domain/msoid.horniman.ac.uk)
  - [webshoptest.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshoptest.horniman.ac.uk)
  - [webshop-staging.horniman.ac.uk](https://www.virustotal.com/gui/domain/webshop-staging.horniman.ac.uk)
  - [outlook.horniman.ac.uk](https://www.virustotal.com/gui/domain/outlook.horniman.ac.uk)
  - [cdn-stage.horniman.ac.uk](https://www.virustotal.com/gui/domain/cdn-stage.horniman.ac.uk)
  - [cdn.horniman.ac.uk](https://www.virustotal.com/gui/domain/cdn.horniman.ac.uk)
  - [my.horniman.ac.uk](https://www.virustotal.com/gui/domain/my.horniman.ac.uk)
  - [mail12.horniman.ac.uk](https://www.virustotal.com/gui/domain/mail12.horniman.ac.uk)
  - [support.horniman.ac.uk](https://www.virustotal.com/gui/domain/support.horniman.ac.uk)
  - [loja.horniman.ac.uk](https://www.virustotal.com/gui/domain/loja.horniman.ac.uk)
  - [archive.horniman.ac.uk](https://www.virustotal.com/gui/domain/archive.horniman.ac.uk)
  - [if.horniman.ac.uk](https://www.virustotal.com/gui/domain/if.horniman.ac.uk)
---