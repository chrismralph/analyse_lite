# GTI Analysis Report
Generated on: 2026-07-31 12:59:36


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Academic Infrastructure Threat Intelligence Review

**Target Sector:** Higher & Further Education (UK Academic Domain Namespace `.ac.uk`)  
**Data Source:** Google Threat Intelligence / VirusTotal Aggregated Telemetry  
**Assessment Date:** July 31, 2026  

---

## I. Executive Summary

This report provides a comprehensive cyber risk evaluation based on aggregated threat intelligence covering ten primary domains within the United Kingdom academic infrastructure domain space (`.ac.uk`), specifically focusing on Scottish higher and further education organizations (including the College Development Network and associated administrative platforms).

Across all ten target domains evaluated—[cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk), [collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/collegedevelopmentnetwork.ac.uk), [pldfscotland.ac.uk](https://www.virustotal.com/gui/domain/pldfscotland.ac.uk), [resourceshare.ac.uk](https://www.virustotal.com/gui/domain/resourceshare.ac.uk), [sci.ac.uk](https://www.virustotal.com/gui/domain/sci.ac.uk), [scotcol.ac.uk](https://www.virustotal.com/gui/domain/scotcol.ac.uk), [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk), [scottishcollegegovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishcollegegovernance.ac.uk), [sfeu.ac.uk](https://www.virustotal.com/gui/domain/sfeu.ac.uk), and [ssmh.ac.uk](https://www.virustotal.com/gui/domain/ssmh.ac.uk)—**0 out of 91 security vendors** reported malicious indicators. All associated URLs and IP resolution nodes maintain a status of **UNDETECTED** with a threat severity rating of **NONE**.

Key findings reveal a highly centralized, multi-tenant hosting structure shared across legacy and current Scottish educational domains. While no active malicious campaigns or compromised payloads were detected in this dataset, the convergence of historical and active DNS resolutions across specific shared IP blocks ([159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70), [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116), [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57), and [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78)) highlights the importance of persistent monitoring to prevent subdomain hijacking, stale DNS record exploitation, or credential harvesting targeting academic portals.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Based on the current intelligence dataset, **no specific Advanced Persistent Threat (APT) groups, threat actor entities, or cybercrime syndicates** have been linked to the queried domain structures or IP resolutions.

### Campaign Analysis
No active malicious campaigns (e.g., spear-phishing, credential harvesting, malware distribution, or command-and-control operations) were observed operating through or impersonating these domains. 

### Infrastructure Relationship & Cluster Analysis
Although no active malicious activity was detected, infrastructure clustering reveals strong organizational administrative coupling across several domains:
* **Cluster 1 (DigitalOcean / Modern Cloud Hosting):** [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk) and [collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/collegedevelopmentnetwork.ac.uk) share dynamic resolutions to IP [159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70) (active 2023), as well as historical hosting at [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116) and [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57).
* **Cluster 2 (Legacy Educational Hosting Pool):** [pldfscotland.ac.uk](https://www.virustotal.com/gui/domain/pldfscotland.ac.uk), [scotcol.ac.uk](https://www.virustotal.com/gui/domain/scotcol.ac.uk), [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk), [scottishcollegegovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishcollegegovernance.ac.uk), and [ssmh.ac.uk](https://www.virustotal.com/gui/domain/ssmh.ac.uk) historically shared resolution to IP [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) (ranging from 2016 to 2019).

This clustering confirms legitimate shared infrastructure management by the College Development Network (CDN) and affiliated Scottish educational administrative bodies rather than shared malicious C2 infrastructure.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps

1. **DNS Audit & Subdomain Hygiene (High Priority):** Perform a complete DNS audit across legacy domains such as [sfeu.ac.uk](https://www.virustotal.com/gui/domain/sfeu.ac.uk), [ssmh.ac.uk](https://www.virustotal.com/gui/domain/ssmh.ac.uk), and [scotcol.ac.uk](https://www.virustotal.com/gui/domain/scotcol.ac.uk). Ensure unused CNAME or A records pointing to cloud providers (e.g., DigitalOcean or AWS IPs like [159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70) or [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116)) are decommissioned to prevent Subdomain Takeover (STO).
2. **Mail Server Security (Medium Priority):** Audit MX and SPF/DKIM/DMARC records for mail-handling subdomains including [mail.scotcol.ac.uk](https://www.virustotal.com/gui/domain/mail.scotcol.ac.uk), [mail.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/mail.scotlandscolleges.ac.uk), [autodiscover.cdn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cdn.ac.uk), [autodiscover.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegedevelopmentnetwork.ac.uk), and [autodiscover.sci.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sci.ac.uk) to prevent spoofing.
3. **Continuous Threat Monitoring (Low Priority):** Implement telemetry rules to monitor inbound and outbound connections to academic service endpoints like [learnonline.cdn.ac.uk](https://www.virustotal.com/gui/domain/learnonline.cdn.ac.uk) and [cloud.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/cloud.collegedevelopmentnetwork.ac.uk).

### YARA Rule (Proactive Hunting Syntax)

Because no malicious binaries were contained in the intelligence dataset, the following detection rule is structured to hunt for fraudulent or phishing web pages attempting to spoof these specific College Development Network and Scottish academic portals:

```yara
rule Phish_UK_Academic_CollegeDevelopmentNetwork_Impersonation {
    meta:
        description = "Detects credential harvesting pages or malicious documents spoofing Scottish College Development Network portals"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"
        reference = "Internal Assessment - AC.UK Infrastructure Analysis"

    strings:
        $domain1 = "collegedevelopmentnetwork.ac.uk" ascii wide nocase
        $domain2 = "cdn.ac.uk" ascii wide nocase
        $domain3 = "scottishcollegegovernance.ac.uk" ascii wide nocase
        $phish_term1 = "Single Sign-On" ascii wide nocase
        $phish_term2 = "Enterprise Enrollment" ascii wide nocase
        $phish_term3 = "LearnOnline Login" ascii wide nocase
        $login_form = "<form" ascii wide nocase

    condition:
        uint16(0) == 0x543C or uint16(0) == 0x683C or uint16(0) == 0x213C  // HTML tags (<HTML, <html, <!DO)
        and (any of ($domain*))
        and (2 of ($phish_term*))
        and $login_form
}
```

### Network Blocklist Candidates

> **Note:** Because 0 security vendors flagged the domains and IP addresses in this dataset as malicious, **hard blocking is NOT recommended** at present to avoid service disruption to legitimate educational portals. However, the IPs below should be added to **Watchlist / Telemetry Logging** due to their infrastructure roles:

* **Infrastructure IP Watchlist:**
  * [159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70) (DigitalOcean Hosting Node for [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk) & [collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/collegedevelopmentnetwork.ac.uk))
  * [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116) (AWS Infrastructure Node)
  * [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57) (Historical Hosting Node)
  * [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) (Historical Multi-Domain Shared Host)
  * [185.94.185.76](https://www.virustotal.com/gui/ip-address/185.94.185.76) (Host for [resourceshare.ac.uk](https://www.virustotal.com/gui/domain/resourceshare.ac.uk))

---

## IV. Key Threats Identified

A breakdown of findings categorized by severity level:

### Critical Severity
* *No threats identified.*

### High Severity
* *No threats identified.*

### Medium Severity
* *No threats identified.*

### Low Severity / Informational Findings
* **Stale Infrastructure / Legacy Domain Exposure:**
  Domains including [sfeu.ac.uk](https://www.virustotal.com/gui/domain/sfeu.ac.uk), [ssmh.ac.uk](https://www.virustotal.com/gui/domain/ssmh.ac.uk), and [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk) appear to represent legacy institutional names or rebranded organizational entities (e.g., Scottish Further Education Unit). Unmaintained legacy domains without active Web Application Firewalls (WAF) or strict DNS controls pose long-term risks if DNS records expire or hosting nodes are recycled.

---

## V. Undetected/Benign Observations

All ten evaluated domain structures and their associated sub-components are categorized as benign and undetected. Below is an detailed analysis of the benign usage, subdomains, and associated endpoints for each domain target:

### 1. Target: [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Primary short domain for the College Development Network.
* **Associated Benign URLs:**
  * [http://www.cdn.ac.uk/](https://www.virustotal.com/gui/url/67f5b9692a4f830030735362ecd8ab22e79f8f8eb30caff6efd62c98517ac614) (0/92)
  * [https://www.cdn.ac.uk/](https://www.virustotal.com/gui/url/9d8416f2da589a4b4382e23a367df746fbf71a75d8d57d3a1517b7718790d2a0) (0/92)
  * [https://learnonline.cdn.ac.uk/](https://www.virustotal.com/gui/url/2b49480b4ca740347c6328c5c255784ecc9ffa5c9836678fce6cf4f43860edc6) (0/92)
  * [http://cdn.ac.uk/](https://www.virustotal.com/gui/url/756d3dc3287bdd5a0fe7caf370be44f77b971b88b997c536f1466b38c3edcce5) (0/92)
  * [https://cdn.ac.uk/](https://www.virustotal.com/gui/url/c66e13f0cd8056646cd4eb47bcef936032dff804cba1de0abbee20d222a7cae6) (0/92)
* **Subdomains Identified:** [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk), [learnonline.cdn.ac.uk](https://www.virustotal.com/gui/domain/learnonline.cdn.ac.uk), [virtual.cdn.ac.uk](https://www.virustotal.com/gui/domain/virtual.cdn.ac.uk), [enterpriseenrollment.cdn.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cdn.ac.uk), [autodiscover.cdn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cdn.ac.uk), [sip.cdn.ac.uk](https://www.virustotal.com/gui/domain/sip.cdn.ac.uk), [getintogovernance.cdn.ac.uk](https://www.virustotal.com/gui/domain/getintogovernance.cdn.ac.uk), [events.cdn.ac.uk](https://www.virustotal.com/gui/domain/events.cdn.ac.uk), [www.cdn.ac.uk](https://www.virustotal.com/gui/domain/www.cdn.ac.uk).
* **IP Resolutions:** [159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70), [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116), [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57).

### 2. Target: [collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/collegedevelopmentnetwork.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Fully Qualified Domain Name for the official College Development Network organization in Scotland.
* **Associated Benign URLs:**
  * [http://www.collegedevelopmentnetwork.ac.uk/](https://www.virustotal.com/gui/url/e86d8a9bcc85ef34ce07350c811019e21a6aebcf22d63800cf85387a1920338f) (0/92)
  * [https://www.collegedevelopmentnetwork.ac.uk/](https://www.virustotal.com/gui/url/1581f38b3730c260ed987b87d077bd2ce44a43cd8e05c62690b532978851734b) (0/97)
* **Subdomains Identified:** [cloud.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/cloud.collegedevelopmentnetwork.ac.uk), [webserver.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/webserver.collegedevelopmentnetwork.ac.uk), [enterpriseenrollment.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.collegedevelopmentnetwork.ac.uk), [autodiscover.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegedevelopmentnetwork.ac.uk), [sip.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/sip.collegedevelopmentnetwork.ac.uk), [events.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/events.collegedevelopmentnetwork.ac.uk), [professionallearning.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/professionallearning.collegedevelopmentnetwork.ac.uk), [www.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/www.collegedevelopmentnetwork.ac.uk).
* **IP Resolutions:** Matches IP history of [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk) ([159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70), [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116), [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57)).

### 3. Target: [pldfscotland.ac.uk](https://www.virustotal.com/gui/domain/pldfscotland.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Professional Learning and Development Forum Scotland portal.
* **Associated Benign URLs:**
  * [https://pldfscotland.ac.uk/publications/coshh-review-sheet-example-4/](https://www.virustotal.com/gui/url/8ac8f924cd8792c6498c6a0d06f87843c446b17cc18be6844b79222bd38face0) (0/90)
  * [https://pldfscotland.ac.uk/safeguarding-developments/](https://www.virustotal.com/gui/url/b0a26d8f8b402a438b64cd14c0103e8b06730a516f103b523b032a3e6f8da072) (0/90)
* **Subdomains Identified:** [www.pldfscotland.ac.uk](https://www.virustotal.com/gui/domain/www.pldfscotland.ac.uk).
* **IP Resolutions:** [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116), [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57), [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78).

### 4. Target: [resourceshare.ac.uk](https://www.virustotal.com/gui/domain/resourceshare.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Academic content and resource sharing repository.
* **Subdomains Identified:** [content.resourceshare.ac.uk](https://www.virustotal.com/gui/domain/content.resourceshare.ac.uk), [www.resourceshare.ac.uk](https://www.virustotal.com/gui/domain/www.resourceshare.ac.uk).
* **IP Resolution:** [185.94.185.76](https://www.virustotal.com/gui/ip-address/185.94.185.76).

### 5. Target: [sci.ac.uk](https://www.virustotal.com/gui/domain/sci.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Educational infrastructure domain endpoint.
* **Subdomains Identified:** [www.sci.ac.uk](https://www.virustotal.com/gui/domain/www.sci.ac.uk), [autodiscover.sci.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sci.ac.uk).

### 6. Target: [scotcol.ac.uk](https://www.virustotal.com/gui/domain/scotcol.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Legacy Scottish Colleges network infrastructure.
* **Subdomains Identified:** [secure.scotcol.ac.uk](https://www.virustotal.com/gui/domain/secure.scotcol.ac.uk), [vmas.scotcol.ac.uk](https://www.virustotal.com/gui/domain/vmas.scotcol.ac.uk), [ts2.scotcol.ac.uk](https://www.virustotal.com/gui/domain/ts2.scotcol.ac.uk), [autodiscover.scotcol.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.scotcol.ac.uk), [vc3.scotcol.ac.uk](https://www.virustotal.com/gui/domain/vc3.scotcol.ac.uk), [webmail.scotcol.ac.uk](https://www.virustotal.com/gui/domain/webmail.scotcol.ac.uk), [vc1.scotcol.ac.uk](https://www.virustotal.com/gui/domain/vc1.scotcol.ac.uk), [ns01.scotcol.ac.uk](https://www.virustotal.com/gui/domain/ns01.scotcol.ac.uk), [blogs.scotcol.ac.uk](https://www.virustotal.com/gui/domain/blogs.scotcol.ac.uk), [e.scotcol.ac.uk](https://www.virustotal.com/gui/domain/e.scotcol.ac.uk), [mail.scotcol.ac.uk](https://www.virustotal.com/gui/domain/mail.scotcol.ac.uk), [remote.scotcol.ac.uk](https://www.virustotal.com/gui/domain/remote.scotcol.ac.uk), [www.scotcol.ac.uk](https://www.virustotal.com/gui/domain/www.scotcol.ac.uk).
* **IP Resolution:** [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78).

### 7. Target: [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Institutional domain for Scotland's Colleges.
* **Associated Benign URLs:**
  * [http://scotlandscolleges.ac.uk/](https://www.virustotal.com/gui/url/129c23fac8785d92e42252eb738eff008ee99d64cf99d2e68ad3805e82f145fd) (0/92)
  * [https://scotlandscolleges.ac.uk/](https://www.virustotal.com/gui/url/7bf8a956ac420638279ae384c9acddd6f782f016f0a0023fa3f9346869611560) (0/92)
* **Subdomains Identified:** [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk), [mail.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/mail.scotlandscolleges.ac.uk), [events.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/events.scotlandscolleges.ac.uk), [www.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/www.scotlandscolleges.ac.uk).
* **IP Resolution:** [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78).

### 8. Target: [scottishcollegegovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishcollegegovernance.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Governance and educational standards publication platform.
* **Associated Benign URLs:**
  * [https://scottishcollegegovernance.ac.uk/publications/professional-standards-lecturers-scotlands-colleges-2/](https://www.virustotal.com/gui/url/b0ca8af90a1561a3355467e3df8d0778586dc185250fab4a82866961c23bd546) (0/96)
  * [https://scottishcollegegovernance.ac.uk/publications/good-college-education-scotland-sfc/](https://www.virustotal.com/gui/url/dd7b746d92c75ba827ea39514525938689ae82c81392b1b79adfb8ba42c40294) (0/90)
  * [https://scottishcollegegovernance.ac.uk/tackling-racism-scotlands-colleges-universities/](https://www.virustotal.com/gui/url/9dbf474fb3b87b1c42ea07a17e1df1b313171c5bbd17c7f7f540846c4bcf9a49) (0/90)
  * [https://scottishcollegegovernance.ac.uk/publications/bios-2/](https://www.virustotal.com/gui/url/cff67580bf6b4efe8069f7bbfb9e7494c1d2e986b3b859be06de12f02fa59b5a) (0/89)
* **Subdomains Identified:** [www.scottishcollegegovernance.ac.uk](https://www.virustotal.com/gui/domain/www.scottishcollegegovernance.ac.uk).
* **IP Resolutions:** [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116), [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57), [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78).

### 9. Target: [sfeu.ac.uk](https://www.virustotal.com/gui/domain/sfeu.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Scottish Further Education Unit legacy portal.
* **Associated Benign URLs:**
  * [http://www.sfeu.ac.uk/](https://www.virustotal.com/gui/url/843b9b2bf3193907b7cf28ffbb36feba9540f28e42fd85227e8f90852782ed7d) (0/97)
* **Subdomains Identified:** [www.sfeu.ac.uk](https://www.virustotal.com/gui/domain/www.sfeu.ac.uk).

### 10. Target: [ssmh.ac.uk](https://www.virustotal.com/gui/domain/ssmh.ac.uk)
* **Verdict:** 0/91 Vendors Malicious (UNDETECTED)
* **Function:** Academic sector domain infrastructure.
* **Subdomains Identified:** [www.ssmh.ac.uk](https://www.virustotal.com/gui/domain/www.ssmh.ac.uk).
* **IP Resolution:** [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78).

---

## Target (DOMAIN): [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.cdn.ac.uk/](https://www.virustotal.com/gui/url/67f5b9692a4f830030735362ecd8ab22e79f8f8eb30caff6efd62c98517ac614) *(Verdict: 0/92 malicious)*
  - [https://www.cdn.ac.uk/](https://www.virustotal.com/gui/url/9d8416f2da589a4b4382e23a367df746fbf71a75d8d57d3a1517b7718790d2a0) *(Verdict: 0/92 malicious)*
  - [https://learnonline.cdn.ac.uk/](https://www.virustotal.com/gui/url/2b49480b4ca740347c6328c5c255784ecc9ffa5c9836678fce6cf4f43860edc6) *(Verdict: 0/92 malicious)*
  - [http://cdn.ac.uk/](https://www.virustotal.com/gui/url/756d3dc3287bdd5a0fe7caf370be44f77b971b88b997c536f1466b38c3edcce5) *(Verdict: 0/92 malicious)*
  - [https://cdn.ac.uk/](https://www.virustotal.com/gui/url/c66e13f0cd8056646cd4eb47bcef936032dff804cba1de0abbee20d222a7cae6) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70) *(Date: 2023-10-19)*
  - [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116) *(Date: 2019-12-06)*
  - [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57) *(Date: 2019-01-26)*
- **Subdomains**:
  - [cdn.ac.uk](https://www.virustotal.com/gui/domain/cdn.ac.uk)
  - [learnonline.cdn.ac.uk](https://www.virustotal.com/gui/domain/learnonline.cdn.ac.uk)
  - [virtual.cdn.ac.uk](https://www.virustotal.com/gui/domain/virtual.cdn.ac.uk)
  - [enterpriseenrollment.cdn.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.cdn.ac.uk)
  - [autodiscover.cdn.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.cdn.ac.uk)
  - [sip.cdn.ac.uk](https://www.virustotal.com/gui/domain/sip.cdn.ac.uk)
  - [getintogovernance.cdn.ac.uk](https://www.virustotal.com/gui/domain/getintogovernance.cdn.ac.uk)
  - [events.cdn.ac.uk](https://www.virustotal.com/gui/domain/events.cdn.ac.uk)
  - [www.cdn.ac.uk](https://www.virustotal.com/gui/domain/www.cdn.ac.uk)
---
## Target (DOMAIN): [collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/collegedevelopmentnetwork.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.collegedevelopmentnetwork.ac.uk/](https://www.virustotal.com/gui/url/e86d8a9bcc85ef34ce07350c811019e21a6aebcf22d63800cf85387a1920338f) *(Verdict: 0/92 malicious)*
  - [https://www.collegedevelopmentnetwork.ac.uk/](https://www.virustotal.com/gui/url/1581f38b3730c260ed987b87d077bd2ce44a43cd8e05c62690b532978851734b) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [159.65.55.70](https://www.virustotal.com/gui/ip-address/159.65.55.70) *(Date: 2023-08-16)*
  - [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116) *(Date: 2019-11-06)*
  - [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57) *(Date: 2019-01-21)*
- **Subdomains**:
  - [cloud.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/cloud.collegedevelopmentnetwork.ac.uk)
  - [webserver.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/webserver.collegedevelopmentnetwork.ac.uk)
  - [enterpriseenrollment.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.collegedevelopmentnetwork.ac.uk)
  - [autodiscover.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.collegedevelopmentnetwork.ac.uk)
  - [sip.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/sip.collegedevelopmentnetwork.ac.uk)
  - [events.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/events.collegedevelopmentnetwork.ac.uk)
  - [professionallearning.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/professionallearning.collegedevelopmentnetwork.ac.uk)
  - [www.collegedevelopmentnetwork.ac.uk](https://www.virustotal.com/gui/domain/www.collegedevelopmentnetwork.ac.uk)
---
## Target (DOMAIN): [pldfscotland.ac.uk](https://www.virustotal.com/gui/domain/pldfscotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://pldfscotland.ac.uk/publications/coshh-review-sheet-example-4/](https://www.virustotal.com/gui/url/8ac8f924cd8792c6498c6a0d06f87843c446b17cc18be6844b79222bd38face0) *(Verdict: 0/90 malicious)*
  - [https://pldfscotland.ac.uk/safeguarding-developments/](https://www.virustotal.com/gui/url/b0a26d8f8b402a438b64cd14c0103e8b06730a516f103b523b032a3e6f8da072) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116) *(Date: 2019-03-18)*
  - [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57) *(Date: 2018-07-25)*
  - [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) *(Date: 2017-04-07)*
- **Subdomains**:
  - [www.pldfscotland.ac.uk](https://www.virustotal.com/gui/domain/www.pldfscotland.ac.uk)
---
## Target (DOMAIN): [resourceshare.ac.uk](https://www.virustotal.com/gui/domain/resourceshare.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [185.94.185.76](https://www.virustotal.com/gui/ip-address/185.94.185.76) *(Date: 2019-11-18)*
- **Subdomains**:
  - [content.resourceshare.ac.uk](https://www.virustotal.com/gui/domain/content.resourceshare.ac.uk)
  - [www.resourceshare.ac.uk](https://www.virustotal.com/gui/domain/www.resourceshare.ac.uk)
---
## Target (DOMAIN): [sci.ac.uk](https://www.virustotal.com/gui/domain/sci.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.sci.ac.uk](https://www.virustotal.com/gui/domain/www.sci.ac.uk)
  - [autodiscover.sci.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.sci.ac.uk)
---
## Target (DOMAIN): [scotcol.ac.uk](https://www.virustotal.com/gui/domain/scotcol.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) *(Date: 2019-11-04)*
- **Subdomains**:
  - [secure.scotcol.ac.uk](https://www.virustotal.com/gui/domain/secure.scotcol.ac.uk)
  - [vmas.scotcol.ac.uk](https://www.virustotal.com/gui/domain/vmas.scotcol.ac.uk)
  - [ts2.scotcol.ac.uk](https://www.virustotal.com/gui/domain/ts2.scotcol.ac.uk)
  - [autodiscover.scotcol.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.scotcol.ac.uk)
  - [vc3.scotcol.ac.uk](https://www.virustotal.com/gui/domain/vc3.scotcol.ac.uk)
  - [webmail.scotcol.ac.uk](https://www.virustotal.com/gui/domain/webmail.scotcol.ac.uk)
  - [vc1.scotcol.ac.uk](https://www.virustotal.com/gui/domain/vc1.scotcol.ac.uk)
  - [ns01.scotcol.ac.uk](https://www.virustotal.com/gui/domain/ns01.scotcol.ac.uk)
  - [blogs.scotcol.ac.uk](https://www.virustotal.com/gui/domain/blogs.scotcol.ac.uk)
  - [e.scotcol.ac.uk](https://www.virustotal.com/gui/domain/e.scotcol.ac.uk)
  - [mail.scotcol.ac.uk](https://www.virustotal.com/gui/domain/mail.scotcol.ac.uk)
  - [remote.scotcol.ac.uk](https://www.virustotal.com/gui/domain/remote.scotcol.ac.uk)
  - [www.scotcol.ac.uk](https://www.virustotal.com/gui/domain/www.scotcol.ac.uk)
---
## Target (DOMAIN): [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://scotlandscolleges.ac.uk/](https://www.virustotal.com/gui/url/129c23fac8785d92e42252eb738eff008ee99d64cf99d2e68ad3805e82f145fd) *(Verdict: 0/92 malicious)*
  - [https://scotlandscolleges.ac.uk/](https://www.virustotal.com/gui/url/7bf8a956ac420638279ae384c9acddd6f782f016f0a0023fa3f9346869611560) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) *(Date: 2019-10-28)*
- **Subdomains**:
  - [scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/scotlandscolleges.ac.uk)
  - [mail.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/mail.scotlandscolleges.ac.uk)
  - [events.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/events.scotlandscolleges.ac.uk)
  - [www.scotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/www.scotlandscolleges.ac.uk)
---
## Target (DOMAIN): [scottishcollegegovernance.ac.uk](https://www.virustotal.com/gui/domain/scottishcollegegovernance.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://scottishcollegegovernance.ac.uk/publications/professional-standards-lecturers-scotlands-colleges-2/](https://www.virustotal.com/gui/url/b0ca8af90a1561a3355467e3df8d0778586dc185250fab4a82866961c23bd546) *(Verdict: 0/96 malicious)*
  - [https://scottishcollegegovernance.ac.uk/publications/good-college-education-scotland-sfc/](https://www.virustotal.com/gui/url/dd7b746d92c75ba827ea39514525938689ae82c81392b1b79adfb8ba42c40294) *(Verdict: 0/90 malicious)*
  - [https://scottishcollegegovernance.ac.uk/tackling-racism-scotlands-colleges-universities/](https://www.virustotal.com/gui/url/9dbf474fb3b87b1c42ea07a17e1df1b313171c5bbd17c7f7f540846c4bcf9a49) *(Verdict: 0/90 malicious)*
  - [https://scottishcollegegovernance.ac.uk/publications/bios-2/](https://www.virustotal.com/gui/url/cff67580bf6b4efe8069f7bbfb9e7494c1d2e986b3b859be06de12f02fa59b5a) *(Verdict: 0/89 malicious)*
- **IP / Domain Resolutions**:
  - [3.8.76.116](https://www.virustotal.com/gui/ip-address/3.8.76.116) *(Date: 2019-02-07)*
  - [188.166.144.57](https://www.virustotal.com/gui/ip-address/188.166.144.57) *(Date: 2018-05-11)*
  - [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) *(Date: 2016-08-28)*
- **Subdomains**:
  - [www.scottishcollegegovernance.ac.uk](https://www.virustotal.com/gui/domain/www.scottishcollegegovernance.ac.uk)
---
## Target (DOMAIN): [sfeu.ac.uk](https://www.virustotal.com/gui/domain/sfeu.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://www.sfeu.ac.uk/](https://www.virustotal.com/gui/url/843b9b2bf3193907b7cf28ffbb36feba9540f28e42fd85227e8f90852782ed7d) *(Verdict: 0/97 malicious)*
- **Subdomains**:
  - [www.sfeu.ac.uk](https://www.virustotal.com/gui/domain/www.sfeu.ac.uk)
---
## Target (DOMAIN): [ssmh.ac.uk](https://www.virustotal.com/gui/domain/ssmh.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [37.128.190.78](https://www.virustotal.com/gui/ip-address/37.128.190.78) *(Date: 2019-09-27)*
- **Subdomains**:
  - [www.ssmh.ac.uk](https://www.virustotal.com/gui/domain/www.ssmh.ac.uk)
---