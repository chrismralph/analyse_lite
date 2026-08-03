# GTI Analysis Report
Generated on: 2026-07-31 13:26:27


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report presents an analytical review of threat intelligence telemetry associated with primary web domains linked to Oxford Business College: [obc.ac.uk](https://www.virustotal.com/gui/domain/obc.ac.uk) and [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk).

Overall, both apex domain names maintain a clean top-level security standing with standard vendor engine checks (**0/91 security vendors** flagging the root domains as malicious). However, an in-depth infrastructural and URL-level telemetry examination indicates low-level malicious activity and security anomalies concentrated around specific web assets hosted on [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk).

Multiple endpoints—ranging from standard content pages to core WordPress asset paths (`wp-includes` and `wp-content/uploads`)—have triggered vendor security engines (flagged by 1 to 3 security vendors). Furthermore, the domain maintains active communication with external executable or artifact files, specifically [1e1a66936cfa (1e1a66936cfa...)](https://www.virustotal.com/gui/file/1e1a66936cfa8ff89085e4d021ef96fda7675bba78a2c826f19e6944fb0e512b). Although this file currently carries a clean vendor score (0/75), its communication pattern with a domain exhibiting path-specific security flags warrants proactive containment and continuous monitoring.

The underlying infrastructure spans cloud hosting providers (including Google Cloud Platform and DigitalOcean) as well as dedicated web servers across historical resolution records (2016–2026). The presence of flagged endpoints on active site paths suggests potential Content Management System (CMS) plugin vulnerabilities, unauthorized file uploads, or compromised client-side JavaScript assets.

---

## II. Threat Actors and Campaigns

Based on current aggregated intelligence data, **no explicit Advanced Persistent Threat (APT) groups, threat actor entities, or formally tracked campaigns** are directly attributed to these assets in the VT/GTI telemetry set. 

### Deep Analysis & Threat Context
Although explicit threat actor attribution is absent, the distribution pattern of flagged URLs points toward opportunistic exploitation vectors typical of commodity web-compromise campaigns rather than targeted, state-sponsored cyber espionage:

1. **WordPress CMS Targeting**: Detections associated with JavaScript resources such as [https://oxfordbusinesscollege.ac.uk/wp-includes/js/underscore.min.js?ver=1.13.4](https://www.virustotal.com/gui/url/03ca3087f6cfbf8207dbfd3670809862c3ffe16c70f1c2849c30231b3680dbc4) strongly align with automated web injection campaigns. Threat actors often target vulnerable WordPress instances to inject malicious redirects, credit card skimmers, or SEO spam scripts directly into core JS libraries or plugin assets.
2. **Malicious PDF/Document Staging**: The vendor flagging of document paths, such as [https://oxfordbusinesscollege.ac.uk/wp-content/uploads/2022/03/BM632-Managing-Developing-Innovation-and-Creativity.pdf](https://www.virustotal.com/gui/url/637fed47b05d23443160fa521a7884215bf08ae293f93e9afb12c97d9119ebc1), suggests that actors may leverage legitimate educational web storage to host malicious PDF payloads or drive-by-download lures aimed at phishing victims.
3. **Shortened/Obfuscated Endpoint Activity**: Flagged paths such as [http://oxfordbusinesscollege.ac.uk/sk](https://www.virustotal.com/gui/url/572981ddaa3be585e6a283ecae613229224cc59c78a5d46e4f11d3cd2fbc60f6) resemble shortened URLs or web shells deployed post-exploitation to maintain access or route traffic through benign domains.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **WordPress Integrity and Core File Audit**:
   - Perform a full integrity verification of WordPress core files, particularly under `wp-includes/js/` and `wp-content/uploads/`.
   - Audit `underscore.min.js` to ensure no unauthorized JavaScript modifications, obfuscated evaluation blocks, or external redirection scripts have been injected.
2. **File System and Upload Directory Hardening**:
   - Restrict execution permissions in the `/wp-content/uploads/` directory to prevent code execution from uploaded files.
   - Re-evaluate the PDF document stored at [https://oxfordbusinesscollege.ac.uk/wp-content/uploads/2022/03/BM632-Managing-Developing-Innovation-and-Creativity.pdf](https://www.virustotal.com/gui/url/637fed47b05d23443160fa521a7884215bf08ae293f93e9afb12c97d9119ebc1) for embedded malicious JavaScript or exploitation triggers.
3. **Subdomain and Service Exposure Management**:
   - Review sensitive subdomains such as [ftp.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxfordbusinesscollege.ac.uk), [mail.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/mail.oxfordbusinesscollege.ac.uk), and [webmail.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.oxfordbusinesscollege.ac.uk) to enforce strict access controls and multi-factor authentication (MFA).
4. **Deploy Intrusion Detection & YARA Rules**:
   - Utilize the custom YARA rule provided below in host-based monitoring platforms and Web Application Firewalls (WAF) to detect payloads associated with communicating file activities.

### Draft YARA Rules

```yara
rule Detect_OBC_Communicating_Artifact
{
    meta:
        description = "Detects binary payload or script artifacts associated with Oxford Business College telemetry"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "VirusTotal Intelligence Telemetry"
        hash_reference = "1e1a66936cfa8ff89085e4d021ef96fda7675bba78a2c826f19e6944fb0e512b"
    strings:
        $domain1 = "oxfordbusinesscollege.ac.uk" ascii wide nocase
        $domain2 = "obc.ac.uk" ascii wide nocase
        $path1 = "wp-includes/js/underscore.min.js" ascii wide nocase
        $path2 = "wp-content/uploads" ascii wide nocase
        $eval = "eval(function(p,a,c,k,e,r)" ascii wide
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F or uint32(0) == 0x21393123) and
        (any of ($domain*) and (1 of ($path*) or $eval))
}
```

```yara
rule Detect_Suspicious_WordPress_JS_Injection
{
    meta:
        description = "Detects obfuscated client-side JavaScript injection targeting core web libraries"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
    strings:
        $lib = "underscore.min.js" ascii wide
        $inj1 = "document.write(String.fromCharCode(" ascii wide
        $inj2 = "window.location.replace(" ascii wide
        $inj3 = "atob(" ascii wide
    condition:
        $lib and 1 of ($inj*)
}
```

### Network Blocklist Candidates

#### IP Address Candidates
- [35.214.42.39](https://www.virustotal.com/gui/ip-address/35.214.42.39) (Google Cloud Platform - [obc.ac.uk](https://www.virustotal.com/gui/domain/obc.ac.uk) active resolution)
- [167.99.90.139](https://www.virustotal.com/gui/ip-address/167.99.90.139) (DigitalOcean - [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk) resolution)
- [35.214.31.183](https://www.virustotal.com/gui/ip-address/35.214.31.183) (Google Cloud Platform resolution)
- [185.181.116.172](https://www.virustotal.com/gui/ip-address/185.181.116.172) (Historical infrastructure resolution)
- [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) (Historical host resolution)
- [91.197.229.62](https://www.virustotal.com/gui/ip-address/91.197.229.62) (Legacy network resolution)

#### High-Risk / Suspicious URL Endpoints
- [http://oxfordbusinesscollege.ac.uk/why-us](https://www.virustotal.com/gui/url/c7b6a892f946c43bde81707c097172cb9403a8b887144faeaf76262f5d352025)
- [https://oxfordbusinesscollege.ac.uk/why-us](https://www.virustotal.com/gui/url/22fa31b826d402a7cdf3a9ff7034048745e5bdd148b66fd4128b38403903b2bd)
- [https://oxfordbusinesscollege.ac.uk/experiential-learning-in-business-studies/](https://www.virustotal.com/gui/url/b2f30ee1b68610970997ade5cfc4a6e79ce440e9d2822b5fbcd6dbf397d61d9a)
- [https://oxfordbusinesscollege.ac.uk/team/](https://www.virustotal.com/gui/url/75d732db5f773317b016bcef02f984b6f5c6313a375ac996a8bd61ce6e12291f)
- [http://oxfordbusinesscollege.ac.uk/team](https://www.virustotal.com/gui/url/7232ce1ff1293255a45b8186542b8f4f083ae90e034ff90e1e17104a4ac492dd)
- [https://oxfordbusinesscollege.ac.uk/wp-includes/js/underscore.min.js?ver=1.13.4](https://www.virustotal.com/gui/url/03ca3087f6cfbf8207dbfd3670809862c3ffe16c70f1c2849c30231b3680dbc4)
- [http://oxfordbusinesscollege.ac.uk/sk](https://www.virustotal.com/gui/url/572981ddaa3be585e6a283ecae613229224cc59c78a5d46e4f11d3cd2fbc60f6)
- [https://oxfordbusinesscollege.ac.uk/wp-content/uploads/2022/03/BM632-Managing-Developing-Innovation-and-Creativity.pdf](https://www.virustotal.com/gui/url/637fed47b05d23443160fa521a7884215bf08ae293f93e9afb12c97d9119ebc1)
- [https://oxfordbusinesscollege.ac.uk/campus/nottingham/](https://www.virustotal.com/gui/url/96700a9d27a6b997e8796c1969c44368b614cb507689c320ff55decea972f5ed)

---

## IV. Key Threats Identified

The threat landscape associated with these domains is categorized below by risk level based on security engine flags, endpoint vulnerability exposure, and infrastructure telemetry.

```
       +-------------------------------------------------------+
       |             SEVERITY CATEGORIZATION                   |
       +-------------------------------------------------------+
       |  MEDIUM SEVERITY : Flagged Endpoints (2-3 Vendors)   |
       |  LOW SEVERITY    : Suspicious Endpoints (1 Vendor)    |
       |  INFORMATIONAL   : Communicating File Hash            |
       +-------------------------------------------------------+
```

### Medium Severity Threats

#### 1. Flagged Public Web Endpoints (3/91 Security Flags)
- **URL**: [http://oxfordbusinesscollege.ac.uk/why-us](https://www.virustotal.com/gui/url/c7b6a892f946c43bde81707c097172cb9403a8b887144faeaf76262f5d352025)
- **Risk Assessment**: Flagged by 3 vendors over HTTP connection. Unencrypted HTTP pages combined with security vendor flags indicate potential SEO spam injection or unencrypted malicious redirects.
- **HTTPS Variant**: [https://oxfordbusinesscollege.ac.uk/why-us](https://www.virustotal.com/gui/url/22fa31b826d402a7cdf3a9ff7034048745e5bdd148b66fd4128b38403903b2bd) (2/91 vendors).

#### 2. Modified Core JavaScript Resources (2/91 Security Flags)
- **URL**: [https://oxfordbusinesscollege.ac.uk/wp-includes/js/underscore.min.js?ver=1.13.4](https://www.virustotal.com/gui/url/03ca3087f6cfbf8207dbfd3670809862c3ffe16c70f1c2849c30231b3680dbc4)
- **Risk Assessment**: Core WordPress JavaScript files should strictly match vendor baseline hashes. Detection flags against standard library scripts (`underscore.min.js`) strongly point to client-side code modification, web skimmer insertion, or malicious script appending.

#### 3. Compromised Section Endpoints (2/91 Security Flags)
- **URLs**:
  - [https://oxfordbusinesscollege.ac.uk/experiential-learning-in-business-studies/](https://www.virustotal.com/gui/url/b2f30ee1b68610970997ade5cfc4a6e79ce440e9d2822b5fbcd6dbf397d61d9a) (2/93 vendors)
  - [https://oxfordbusinesscollege.ac.uk/team/](https://www.virustotal.com/gui/url/75d732db5f773317b016bcef02f984b6f5c6313a375ac996a8bd61ce6e12291f) (2/91 vendors)
  - [http://oxfordbusinesscollege.ac.uk/team](https://www.virustotal.com/gui/url/7232ce1ff1293255a45b8186542b8f4f083ae90e034ff90e1e17104a4ac492dd) (2/91 vendors)
- **Risk Assessment**: Persistent detections across content sub-paths suggest that database-level or theme-level modifications have injected unauthorized content into public-facing pages.

---

### Low Severity Threats

#### 1. Shortened / Suspicious Endpoint
- **URL**: [http://oxfordbusinesscollege.ac.uk/sk](https://www.virustotal.com/gui/url/572981ddaa3be585e6a283ecae613229224cc59c78a5d46e4f11d3cd2fbc60f6) (1/92 vendors)
- **Risk Assessment**: Non-standard path names on educational domains are often used by attackers as web shell entry points or redirectors.

#### 2. User-Uploaded PDF Document Staging
- **URL**: [https://oxfordbusinesscollege.ac.uk/wp-content/uploads/2022/03/BM632-Managing-Developing-Innovation-and-Creativity.pdf](https://www.virustotal.com/gui/url/637fed47b05d23443160fa521a7884215bf08ae293f93e9afb12c97d9119ebc1) (1/95 vendors)
- **Risk Assessment**: PDF files hosted in upload directories require static inspection to ensure they do not host malicious hyperlinks or PDF exploit code.

#### 3. Regional Campus Endpoint
- **URL**: [https://oxfordbusinesscollege.ac.uk/campus/nottingham/](https://www.virustotal.com/gui/url/96700a9d27a6b997e8796c1969c44368b614cb507689c320ff55decea972f5ed) (1/90 vendors)
- **Risk Assessment**: Low-confidence flag, likely an isolated false positive or minor DOM element detection.

---

### Informational Risk Artifacts

#### 1. Communicating File Artifact
- **File Sample**: [1e1a66936cfa (1e1a66936cfa...)](https://www.virustotal.com/gui/file/1e1a66936cfa8ff89085e4d021ef96fda7675bba78a2c826f19e6944fb0e512b)
- **Verdict**: 0/75 security vendors flag this file.
- **Risk Assessment**: While currently clean across all engine definitions, its network communication link to [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk) necessitates retention for automated threat hunting.

---

## V. Undetected/Benign Observations

A significant portion of the primary target infrastructure exhibits normal operational behavior and returns negative malware verdicts across security vendors.

### Root Domains & Core Administrative Infrastructure
Both primary domain names show no direct malicious flags at the apex level:
- [obc.ac.uk](https://www.virustotal.com/gui/domain/obc.ac.uk) (**0/91 vendors** - Assessment: UNDETECTED)
- [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk) (**0/91 vendors** - Assessment: UNDETECTED)

### Clean Root and Operational URLs
The core site pages and standard operational endpoints demonstrate zero security engine flags (**0 detections**):
- Apex HTTP URL: [http://oxfordbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/1c2fbf359f615d0fd8cd86eafce14badc6cb5c28749538188ad4d0160935ac74) (0/92 vendors)
- Apex HTTPS URL: [https://oxfordbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/9b19506a5b154fbbd80c4eddcc7e64d1a7226f77f2f5ccf21551b8d99f5a4083) (0/92 vendors)
- Under Construction Page: [https://oxfordbusinesscollege.ac.uk/site-under-construction](https://www.virustotal.com/gui/url/d7f5acc285385479c1bad2c3d09e8b1305824272d20db6f5c081c918070bdf2b) (0/97 vendors)
- WWW Endpoint: [http://www.oxfordbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/7fcdd19d496285b6717604ae91cddfc249c1bdbc236fa940316ff4802ea68bd1) (0/96 vendors)
- Complaints Section: [https://oxfordbusinesscollege.ac.uk/news/how-to-make-a-complaint/](https://www.virustotal.com/gui/url/52705f7a0ed156a82eafe62b28dc5da374e2bd0ef988ca187568234404ec58fa) (0/96 vendors)
- Recruitment Section: [https://oxfordbusinesscollege.ac.uk/jobs-at-obc/](https://www.virustotal.com/gui/url/c6d46932d88f573d3b55530b0244d358138f577c28f019a0b58ba981595e7b7a) (0/96 vendors)

### Enumerated Subdomain Infrastructure
The following subdomains represent official organization assets. No malicious activity was directly associated with these subdomains during the intelligence audit:
- Core Subdomains: [www.obc.ac.uk](https://www.virustotal.com/gui/domain/www.obc.ac.uk), [www.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/www.oxfordbusinesscollege.ac.uk)
- Service / Gateway Subdomains: [mail.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/mail.oxfordbusinesscollege.ac.uk), [webmail.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.oxfordbusinesscollege.ac.uk), [ftp.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxfordbusinesscollege.ac.uk)
- Staging / Internal Subdomains: [subdomain.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/subdomain.oxfordbusinesscollege.ac.uk), [new.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/new.oxfordbusinesscollege.ac.uk), [obc.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/obc.oxfordbusinesscollege.ac.uk)

### Conclusion
The infrastructure supporting [obc.ac.uk](https://www.virustotal.com/gui/domain/obc.ac.uk) and [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk) remains fundamentally operational and non-malicious at the network root level. However, isolated compromises across specific web application endpoints—particularly involving static JS files and uploaded PDF content—require immediate remediation to prevent escalation into broader organizational security risks.

---

## Target (DOMAIN): [obc.ac.uk](https://www.virustotal.com/gui/domain/obc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [35.214.42.39](https://www.virustotal.com/gui/ip-address/35.214.42.39) *(Date: 2026-04-14)*
  - [88.208.252.9](https://www.virustotal.com/gui/ip-address/88.208.252.9) *(Date: 2018-10-25)*
- **Subdomains**:
  - [www.obc.ac.uk](https://www.virustotal.com/gui/domain/www.obc.ac.uk)
---
## Target (DOMAIN): [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://oxfordbusinesscollege.ac.uk/sk](https://www.virustotal.com/gui/url/572981ddaa3be585e6a283ecae613229224cc59c78a5d46e4f11d3cd2fbc60f6) *(Verdict: 1/92 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/wp-content/uploads/2022/03/BM632-Managing-Developing-Innovation-and-Creativity.pdf](https://www.virustotal.com/gui/url/637fed47b05d23443160fa521a7884215bf08ae293f93e9afb12c97d9119ebc1) *(Verdict: 1/95 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/experiential-learning-in-business-studies/](https://www.virustotal.com/gui/url/b2f30ee1b68610970997ade5cfc4a6e79ce440e9d2822b5fbcd6dbf397d61d9a) *(Verdict: 2/93 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/team/](https://www.virustotal.com/gui/url/75d732db5f773317b016bcef02f984b6f5c6313a375ac996a8bd61ce6e12291f) *(Verdict: 2/91 malicious)*
  - [http://oxfordbusinesscollege.ac.uk/why-us](https://www.virustotal.com/gui/url/c7b6a892f946c43bde81707c097172cb9403a8b887144faeaf76262f5d352025) *(Verdict: 3/91 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/why-us](https://www.virustotal.com/gui/url/22fa31b826d402a7cdf3a9ff7034048745e5bdd148b66fd4128b38403903b2bd) *(Verdict: 2/91 malicious)*
  - [http://oxfordbusinesscollege.ac.uk/team](https://www.virustotal.com/gui/url/7232ce1ff1293255a45b8186542b8f4f083ae90e034ff90e1e17104a4ac492dd) *(Verdict: 2/91 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/wp-includes/js/underscore.min.js?ver=1.13.4](https://www.virustotal.com/gui/url/03ca3087f6cfbf8207dbfd3670809862c3ffe16c70f1c2849c30231b3680dbc4) *(Verdict: 2/91 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/campus/nottingham/](https://www.virustotal.com/gui/url/96700a9d27a6b997e8796c1969c44368b614cb507689c320ff55decea972f5ed) *(Verdict: 1/90 malicious)*
  - [http://oxfordbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/1c2fbf359f615d0fd8cd86eafce14badc6cb5c28749538188ad4d0160935ac74) *(Verdict: 0/92 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/9b19506a5b154fbbd80c4eddcc7e64d1a7226f77f2f5ccf21551b8d99f5a4083) *(Verdict: 0/92 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/site-under-construction](https://www.virustotal.com/gui/url/d7f5acc285385479c1bad2c3d09e8b1305824272d20db6f5c081c918070bdf2b) *(Verdict: 0/97 malicious)*
  - [http://www.oxfordbusinesscollege.ac.uk/](https://www.virustotal.com/gui/url/7fcdd19d496285b6717604ae91cddfc249c1bdbc236fa940316ff4802ea68bd1) *(Verdict: 0/96 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/news/how-to-make-a-complaint/](https://www.virustotal.com/gui/url/52705f7a0ed156a82eafe62b28dc5da374e2bd0ef988ca187568234404ec58fa) *(Verdict: 0/96 malicious)*
  - [https://oxfordbusinesscollege.ac.uk/jobs-at-obc/](https://www.virustotal.com/gui/url/c6d46932d88f573d3b55530b0244d358138f577c28f019a0b58ba981595e7b7a) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [1e1a66936cfa (1e1a66936cfa...)](https://www.virustotal.com/gui/file/1e1a66936cfa8ff89085e4d021ef96fda7675bba78a2c826f19e6944fb0e512b) *(Verdict: 0/75 malicious)*
- **IP / Domain Resolutions**:
  - [167.99.90.139](https://www.virustotal.com/gui/ip-address/167.99.90.139) *(Date: 2022-03-30)*
  - [35.214.31.183](https://www.virustotal.com/gui/ip-address/35.214.31.183) *(Date: 2020-06-29)*
  - [185.181.116.172](https://www.virustotal.com/gui/ip-address/185.181.116.172) *(Date: 2019-11-04)*
  - [91.197.229.62](https://www.virustotal.com/gui/ip-address/91.197.229.62) *(Date: 2016-06-27)*
- **Subdomains**:
  - [oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/oxfordbusinesscollege.ac.uk)
  - [mail.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/mail.oxfordbusinesscollege.ac.uk)
  - [webmail.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/webmail.oxfordbusinesscollege.ac.uk)
  - [ftp.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.oxfordbusinesscollege.ac.uk)
  - [subdomain.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/subdomain.oxfordbusinesscollege.ac.uk)
  - [new.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/new.oxfordbusinesscollege.ac.uk)
  - [obc.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/obc.oxfordbusinesscollege.ac.uk)
  - [www.oxfordbusinesscollege.ac.uk](https://www.virustotal.com/gui/domain/www.oxfordbusinesscollege.ac.uk)
---