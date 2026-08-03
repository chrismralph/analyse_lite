# GTI Analysis Report
Generated on: 2026-07-31 12:50:06


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Institutional Domain Infrastructure & Threat Assessment

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Data Sources:** VirusTotal / GTI Telemetry Aggregation  

---

## I. Executive Summary

A comprehensive threat intelligence evaluation was performed on six core domain assets associated with Barking & Dagenham College and its affiliated higher education and technical institute infrastructures: [barking-coll.ac.uk](https://www.virustotal.com/gui/domain/barking-coll.ac.uk), [barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingcollege.ac.uk), [barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingdagenhamcollege.ac.uk), [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk), [eastlondoniot.ac.uk](https://www.virustotal.com/gui/domain/eastlondoniot.ac.uk), and [eliot.ac.uk](https://www.virustotal.com/gui/domain/eliot.ac.uk).

Overall, the primary domain assets demonstrate a benign baseline, with all six parent domains returning a **0/91 (UNDETECTED)** verdict from security vendors and an overall severity score of **NONE**. However, granular deep-dive analysis of associated subdomains, communicating URL resources, and network artifacts reveals critical exposure vectors and localized security alerts:

1. **Localized Suspicious Detection:** The URL [http://barkingdagenhamcollege.ac.uk/en](https://www.virustotal.com/gui/url/d9b8cfe836c1eeeff2102a20485ab65b9bcf75b3acd11d201f8faae17188a0fb) was flagged as malicious by 1 out of 70 security vendors.
2. **Communicating File Artifact:** File artifact [27d89d8a5ce9 (27d89d8a5ce9...)](https://www.virustotal.com/gui/file/27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667) was identified actively communicating with [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk). While currently unflagged (0/71 vendor verdict), its direct network relationship warrants strict monitoring and endpoint verification.
3. **High-Value Attack Surface Exposure:** Broad subdomain mapping across [barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingdagenhamcollege.ac.uk), [barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingcollege.ac.uk), and [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk) exposed exposed enterprise infrastructure, including Multi-Factor Authentication self-service portals ([ssprmfa.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.barkingdagenhamcollege.ac.uk)), Identity Providers ([idp.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingdagenhamcollege.ac.uk), [idp.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingcollege.ac.uk)), Remote Desktop Gateways ([rdg.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/rdg.barkingdagenhamcollege.ac.uk)), and VPN gateways ([vpn.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.barkingdagenhamcollege.ac.uk), [vpn.bdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bdc.ac.uk)).

---

## II. Threat Actors and Campaigns

### Threat Actor Attribution
No explicit Advanced Persistent Threat (APT) groups or cybercrime threat actors were attributed within the current VirusTotal/GTI telemetry set. 

### Campaign Context & Threat Landscape Analysis
Although no active named campaign was flagged in the dataset, higher education institutions in the UK are high-priority targets for threat actors seeking access to research data, personal identifiable information (PII), and institutional credentials. The exposure of key single-sign-on (SSO) and authentication infrastructure presents specific risk scenarios:

* **Credential Harvesting & Adversary-in-the-Middle (AiTM) Phishing:** Endpoints such as [ssprmfa.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.barkingdagenhamcollege.ac.uk), [idp.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingcollege.ac.uk), and [idp.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingdagenhamcollege.ac.uk) are prime spoofing targets for credential harvesting campaigns targeting staff and students.
* **Initial Access Operations via Remote Access Services:** Exposed remote gateways such as [rdg.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/rdg.barkingdagenhamcollege.ac.uk), [vpn.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.barkingdagenhamcollege.ac.uk), and [vpn.bdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bdc.ac.uk) are routinely targeted by threat actors performing password spraying, brute-forcing, and exploitation of unpatched SSL-VPN/RDG vulnerabilities to establish initial foothold.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Investigate Flagged Web Endpoint:** Audit the web server content and code hosting [http://barkingdagenhamcollege.ac.uk/en](https://www.virustotal.com/gui/url/d9b8cfe836c1eeeff2102a20485ab65b9bcf75b3acd11d201f8faae17188a0fb) to rule out unauthorized script insertion, malicious redirects, or compromised third-party plugins. If determined to be a false positive, submit a re-categorization request to the detecting security vendor.
2. **Endpoint File Analysis & Hunting:** Deploy hunt queries for communicating file [27d89d8a5ce9 (27d89d8a5ce9...)](https://www.virustotal.com/gui/file/27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667) across all enterprise Endpoint Detection and Response (EDR) platforms.
3. **Hardening Remote Access Endpoints:** Restrict access to [rdg.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/rdg.barkingdagenhamcollege.ac.uk), [vpn.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.barkingdagenhamcollege.ac.uk), and [vpn.bdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bdc.ac.uk) using strict conditional access policies, IP whitelisting where applicable, and mandatory MFA.
4. **MFA & Self-Service Portal Auditing:** Verify rate-limiting and anti-bot protections on [ssprmfa.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.barkingdagenhamcollege.ac.uk) to prevent automated MFA exhaustion or identity manipulation attacks.

### Draft YARA Rule

```yara
rule Detect_Communicating_File_27d89d8a5ce9 {
    meta:
        description = "Detects file artifact communicating with college domain infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        reference = "https://www.virustotal.com/gui/file/27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667"
        hash = "27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667"
    strings:
        $domain1 = "bdc.ac.uk" ascii wide
        $domain2 = "barkingdagenhamcollege.ac.uk" ascii wide
        $url1 = "http://barkingdagenhamcollege.ac.uk/en" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($domain*, $url*)
}
```

### Network Blocklist & Monitoring Candidates

#### High Priority Watchlist / URL Candidates
* [http://barkingdagenhamcollege.ac.uk/en](https://www.virustotal.com/gui/url/d9b8cfe836c1eeeff2102a20485ab65b9bcf75b3acd11d201f8faae17188a0fb) *(1/70 Security Vendor Flagged)*
* [a021ca5843b4de9a7ded0972a3fc58949defd9dc59461798fe7c2768acfe1963](https://www.virustotal.com/gui/url/a021ca5843b4de9a7ded0972a3fc58949defd9dc59461798fe7c2768acfe1963) *(Associated URL String)*

#### File Hash Watchlist
* [27d89d8a5ce9 (27d89d8a5ce9...)](https://www.virustotal.com/gui/file/27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667) *(Communicating File)*

#### Network Infrastructure Resolution IPs (For SIEM Log Correlation)
* [192.124.249.11](https://www.virustotal.com/gui/ip-address/192.124.249.11)
* [109.233.118.164](https://www.virustotal.com/gui/ip-address/109.233.118.164)
* [46.32.242.239](https://www.virustotal.com/gui/ip-address/46.32.242.239)
* [109.233.114.239](https://www.virustotal.com/gui/ip-address/109.233.114.239)
* [109.233.113.164](https://www.virustotal.com/gui/ip-address/109.233.113.164)
* [192.124.249.111](https://www.virustotal.com/gui/ip-address/192.124.249.111)
* [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145)
* [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144)
* [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145)
* [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144)

---

## IV. Key Threats Identified

### Categorized Analysis of Malicious and Suspicious Artifacts

#### Low Severity / Suspicious Findings

##### 1. Flagged Web URL Endpoint
* **URL Target:** [http://barkingdagenhamcollege.ac.uk/en](https://www.virustotal.com/gui/url/d9b8cfe836c1eeeff2102a20485ab65b9bcf75b3acd11d201f8faae17188a0fb)
* **Detection Severity:** Low (1/70 Security Vendor Detection)
* **Technical Assessment:** The URL represents an English language landing page under the primary college domain [barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingdagenhamcollege.ac.uk). A single security vendor flagging this resource typically indicates either a localized heuristic false positive, an unverified user submission, or a transient malicious script injected into an underlying web component. Immediate web application scanning is recommended.

##### 2. Communicating File Artifact
* **File SHA-256 Hash:** [27d89d8a5ce9 (27d89d8a5ce9...)](https://www.virustotal.com/gui/file/27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667)
* **Detection Severity:** Informational / Suspicious (0/71 Security Vendor Detection)
* **Technical Assessment:** This file was captured in sandbox environments communicating directly with [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk). Although vendor verdicts currently stand at 0/71, any binary interacting with organizational domains should be analyzed to confirm whether it is an internal administrative utility, installer, or an unauthorized executable attempting network phone-home actions.

##### 3. Associated URL Entry
* **URL Hash Record:** [a021ca5843b4de9a7ded0972a3fc58949defd9dc59461798fe7c2768acfe1963](https://www.virustotal.com/gui/url/a021ca5843b4de9a7ded0972a3fc58949defd9dc59461798fe7c2768acfe1963)
* **Detection Severity:** Informational (Undetected)
* **Technical Assessment:** Listed under associated URL relationships for [barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingdagenhamcollege.ac.uk). Serves as an unflagged tracking URL/hash record requiring ongoing monitoring.

---

## V. Undetected/Benign Observations

### Evaluation of Primary Domains

All evaluated target domains were returned with a overall clean health assessment from security vendors:

* [barking-coll.ac.uk](https://www.virustotal.com/gui/domain/barking-coll.ac.uk) *(0/91 Vendors; Undetected)*
* [barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingcollege.ac.uk) *(0/91 Vendors; Undetected)*
* [barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingdagenhamcollege.ac.uk) *(0/91 Vendors; Undetected)*
* [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk) *(0/91 Vendors; Undetected)*
* [eastlondoniot.ac.uk](https://www.virustotal.com/gui/domain/eastlondoniot.ac.uk) *(0/91 Vendors; Undetected)*
* [eliot.ac.uk](https://www.virustotal.com/gui/domain/eliot.ac.uk) *(0/91 Vendors; Undetected)*

### Infrastructure Mapping and Subdomain Roles

The identified subdomains reflect active educational, identity management, and remote learning infrastructure:

#### Identity & Authentication Services
* [idp.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingcollege.ac.uk) & [idp.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingdagenhamcollege.ac.uk): SAML/OAuth Identity Provider endpoints for central user authentication.
* [ssprmfa.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.barkingdagenhamcollege.ac.uk): Self-Service Password Reset & Multi-Factor Authentication enrollment system.

#### Learning Management & Student Portals
* [vle.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.barkingcollege.ac.uk) & [vle.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.barkingdagenhamcollege.ac.uk): Virtual Learning Environment (VLE) software.
* [digitallearning.bdc.ac.uk](https://www.virustotal.com/gui/domain/digitallearning.bdc.ac.uk) & [dl.bdc.ac.uk](https://www.virustotal.com/gui/domain/dl.bdc.ac.uk): Digital learning hubs.
* [timetable.bdc.ac.uk](https://www.virustotal.com/gui/domain/timetable.bdc.ac.uk) & [stt.bdc.ac.uk](https://www.virustotal.com/gui/domain/stt.bdc.ac.uk): Student timetable scheduling portals.

#### Operational & Remote Access Infrastructure
* [vpn.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.barkingdagenhamcollege.ac.uk) & [vpn.bdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bdc.ac.uk): Enterprise VPN ingress points.
* [rdg.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/rdg.barkingdagenhamcollege.ac.uk): Remote Desktop Gateway for secure administrative remote access.
* [gw.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.barkingcollege.ac.uk) & [gw.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.barkingdagenhamcollege.ac.uk): Network gateways.
* [mail.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.barkingcollege.ac.uk) & [mail.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.barkingdagenhamcollege.ac.uk): Institutional mail exchange servers.

#### Administrative & Secondary Subdomains
* [staff.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/staff.barkingdagenhamcollege.ac.uk), [onboarding.bdc.ac.uk](https://www.virustotal.com/gui/domain/onboarding.bdc.ac.uk), [jobs.bdc.ac.uk](https://www.virustotal.com/gui/domain/jobs.bdc.ac.uk), [careers.bdc.ac.uk](https://www.virustotal.com/gui/domain/careers.bdc.ac.uk), [enrolments.bdc.ac.uk](https://www.virustotal.com/gui/domain/enrolments.bdc.ac.uk), [espirals.bdc.ac.uk](https://www.virustotal.com/gui/domain/espirals.bdc.ac.uk), [support.bdc.ac.uk](https://www.virustotal.com/gui/domain/support.bdc.ac.uk), [nac.bdc.ac.uk](https://www.virustotal.com/gui/domain/nac.bdc.ac.uk), [para.bdc.ac.uk](https://www.virustotal.com/gui/domain/para.bdc.ac.uk), [legacy.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/legacy.barkingcollege.ac.uk), [ssl.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/ssl.barkingcollege.ac.uk), [secure.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/secure.barkingcollege.ac.uk), [ns1.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.barkingcollege.ac.uk), [ns1.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.barkingdagenhamcollege.ac.uk), [ns2.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.barkingdagenhamcollege.ac.uk), [ftp.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.barkingdagenhamcollege.ac.uk), [sip.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.barkingdagenhamcollege.ac.uk), [test.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/test.barkingdagenhamcollege.ac.uk), [test.bdc.ac.uk](https://www.virustotal.com/gui/domain/test.bdc.ac.uk), [new.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/new.barkingdagenhamcollege.ac.uk), [eliot.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/eliot.barkingdagenhamcollege.ac.uk), [www.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/www.barkingcollege.ac.uk), [www.eastlondoniot.ac.uk](https://www.virustotal.com/gui/domain/www.eastlondoniot.ac.uk), and [www.eliot.ac.uk](https://www.virustotal.com/gui/domain/www.eliot.ac.uk).

### Verified Undetected Web Resources

All associated URLs examined returned 0 vendor detections (with the exception of the single vendor flag on [http://barkingdagenhamcollege.ac.uk/en](https://www.virustotal.com/gui/url/d9b8cfe836c1eeeff2102a20485ab65b9bcf75b3acd11d201f8faae17188a0fb)):

* [http://barking-coll.ac.uk/](https://www.virustotal.com/gui/url/5d7540708d1101ff9f097a86d9293afdd0189ec79f814d6d2ccf5f1550c0414d) *(0/92)*
* [http://idp.barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/c9e5ac495e571e8f7f274f7e0100302fd8a58a55867b16bc1591294c31fa497b) *(0/92)*
* [https://vle.barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/b41013d51c8779e1c107b96b8364d8471f39eb8d24efee8f4a7957267909d95a) *(0/92)*
* [https://barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/9aa7bc17925574d2fc929319f0e22ebda4cfaafee13d613221bd78618c5556e4) *(0/92)*
* [http://vle.barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/cd24db06453ba431633c77d6040e8d29155a26a26ff3802f00d13bc2a08febeb) *(0/92)*
* [http://barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/1c5ec5e4696e5ceba9abe771b03020786c59a29d142ed3c9f64f624d7c3edb68) *(0/92)*
* [http://idp.barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/a0c7ca4093b17046c37ac1dc1354293766794de0e7a27729cf25f1d0ad78e7d4) *(0/92)*
* [https://barkingdagenhamcollege.ac.uk/find/courses/0000012321](https://www.virustotal.com/gui/url/a5bbc3f7d3282c721afc141ecff1b8f8af047d8c045f616e62a91d473c6dc4bc) *(0/91)*
* [https://barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/cd97ec591d0f989fe5414103f77ace7ecb59619a0efa0cdef700e15e14fdaf66) *(0/93)*
* [http://barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/8e8116dc6b42bd75577d3888dafe69b9382757209f64e078600045e43dc7067d) *(0/93)*
* [https://barkingdagenhamcollege.ac.uk/why/alumni&quot;,null,null,null,null,[null,null,null,null,null,null,[null,null,null,&quot;/search/about-this-result](https://www.virustotal.com/gui/url/bac36682f005da47f7588b3c3a5e78b315d238392c72911bf98a18c510f24334) *(0/98)*
* [https://barkingdagenhamcollege.ac.uk/about/working-for-us](https://www.virustotal.com/gui/url/50ff33f9fbd544d5594f41057a22d4f44ed8b8ead808dab1e82f031b683aea48) *(0/97)*
* [https://idp.barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/813f8aa01dac356a1237a6f8e527ec4ff3688f39724d95307e63eaa5769c7a1c) *(0/95)*
* [https://barkingdagenhamcollege.ac.uk/why/fantastic-facilities/learning-resource-centre](https://www.virustotal.com/gui/url/b6be4cfc1713cc60a37909ffa9d164740933b57385d3502f9deaddc4930131c2) *(0/96)*
* [https://barkingdagenhamcollege.ac.uk/find/courses/0000011143](https://www.virustotal.com/gui/url/d69064c095f3486368611535ba1909ed24f6e5adca702e73b299a685a1ae0431) *(0/96)*
* [https://barkingdagenhamcollege.ac.uk/why/your-student-welcome](https://www.virustotal.com/gui/url/3893e90d3cf753739691c6e021bd0b011486946d2726dd3bb04eb0a2e9f5f637) *(0/96)*
* [https://barkingdagenhamcollege.ac.uk/parents/parent-portal](https://www.virustotal.com/gui/url/e73c56da6d96e5b3a2da89120a5f2ccf49a81ce1ba314c6f3d2d3fca3e7fda28) *(0/94)*
* [https://barkingdagenhamcollege.ac.uk/contact/get-in-touch](https://www.virustotal.com/gui/url/2536a23ab503fa1844c487e8da6a080110818a9f661fa41e0aa4497e478a3785) *(0/90)*
* [https://barkingdagenhamcollege.ac.uk/schools/stem-experience-days](https://www.virustotal.com/gui/url/eabdf4c0babca68151f62989faee0fa80b8d4733591e7ff8f99c8dbbc829d950) *(0/90)*
* [https://timetable.bdc.ac.uk/](https://www.virustotal.com/gui/url/ee4905f130a07979329574b9814e4f4ea20977292b29c7dcb29fcc54e456b324) *(0/92)*
* [https://stt.bdc.ac.uk/](https://www.virustotal.com/gui/url/beb539813a1e08128ce41969a3cfc22208ad8d9a6a45b828c97eaa250ae54259) *(0/92)*
* [http://para.bdc.ac.uk/](https://www.virustotal.com/gui/url/b84b71d178acf378c3076a0bc75b0e3c424060914668f6b46acfc2ebec84e09e) *(0/92)*
* [http://bdc.ac.uk/](https://www.virustotal.com/gui/url/ff1ac4b2ca7a7ea33ce13c916163ef4b337c13c45f93eb51eac07d3e556b3fbe) *(0/95)*
* [https://etracker.bdc.ac.uk/](https://www.virustotal.com/gui/url/c4a685eed568d940f16edee442efe21b543f047c202a292fa572df2d89be6986) *(0/94)*
* [http://timetable.bdc.ac.uk/](https://www.virustotal.com/gui/url/b5984a00671d7ff065762f7f99a76e16cf58c1a245da8711ef27c2aa7458bcb8) *(0/93)*
* [https://siteinspection.bdc.ac.uk/](https://www.virustotal.com/gui/url/f415757c370d5eafa99e95424d78320b42492040454dcda879fc6f25e08027c2) *(0/98)*
* [https://stakeholders.bdc.ac.uk/](https://www.virustotal.com/gui/url/4bd593eabee31c295a1779afc703a399b2a1d23263eb11875d9d34db5b1a8cec) *(0/98)*
* [https://jobs.bdc.ac.uk/](https://www.virustotal.com/gui/url/4ae1a21cc3b8b530d716c19914402b9c3769e42ec1ecd28aaa7d847b71adf008) *(0/97)*
* [https://bdc.ac.uk/](https://www.virustotal.com/gui/url/b530b582922366eb50b8a5248f72e253e56ed3558ac22c0dbaa1065a0a711ea4) *(0/96)*
* [http://eastlondoniot.ac.uk/](https://www.virustotal.com/gui/url/314890054e6b8ef63f6941976332aec1f9873703cf523f36a7f15a1a948d2326) *(0/92)*
* [https://eastlondoniot.ac.uk/](https://www.virustotal.com/gui/url/4929d37fc7d9cddcbe8ba7dc703ceda9ab6c588a7a172b43fc86537b04194cc0) *(0/93)*
* [https://eastlondoniot.ac.uk/about/our-campuses/barking-learning-centre](https://www.virustotal.com/gui/url/3e1feeb010cf744bf44c580712b945344aa20b65aa9daf57c20f643ac358c283) *(0/97)*
* [https://eastlondoniot.ac.uk/about/our-campuses/rush-green-campus](https://www.virustotal.com/gui/url/fe02263024339cd1f010347911350cc390410cf2e5d383676df8aca4886546e0) *(0/90)*
* [http://eliot.ac.uk/](https://www.virustotal.com/gui/url/437bb5720326d784b0d1be5013626c87682353db77cacd775bee65d5db1bb6d6) *(0/83)*

### Conclusion
The target domain infrastructure shows no evidence of active compromise or systemic malicious hostings. The primary security focus should remain on verifying localized URL detections, auditing exposed authentication/VPN subdomains against credential access, and monitoring communicating file behavior.

---

## Target (DOMAIN): [barking-coll.ac.uk](https://www.virustotal.com/gui/domain/barking-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://barking-coll.ac.uk/](https://www.virustotal.com/gui/url/5d7540708d1101ff9f097a86d9293afdd0189ec79f814d6d2ccf5f1550c0414d) *(Verdict: 0/92 malicious)*
---
## Target (DOMAIN): [barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://idp.barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/c9e5ac495e571e8f7f274f7e0100302fd8a58a55867b16bc1591294c31fa497b) *(Verdict: 0/92 malicious)*
  - [https://vle.barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/b41013d51c8779e1c107b96b8364d8471f39eb8d24efee8f4a7957267909d95a) *(Verdict: 0/92 malicious)*
  - [https://barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/9aa7bc17925574d2fc929319f0e22ebda4cfaafee13d613221bd78618c5556e4) *(Verdict: 0/92 malicious)*
  - [http://vle.barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/cd24db06453ba431633c77d6040e8d29155a26a26ff3802f00d13bc2a08febeb) *(Verdict: 0/92 malicious)*
  - [http://barkingcollege.ac.uk/](https://www.virustotal.com/gui/url/1c5ec5e4696e5ceba9abe771b03020786c59a29d142ed3c9f64f624d7c3edb68) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [109.233.118.164](https://www.virustotal.com/gui/ip-address/109.233.118.164) *(Date: 2019-10-22)*
  - [46.32.242.239](https://www.virustotal.com/gui/ip-address/46.32.242.239) *(Date: 2016-04-23)*
  - [109.233.114.239](https://www.virustotal.com/gui/ip-address/109.233.114.239) *(Date: 2014-10-02)*
- **Subdomains**:
  - [barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingcollege.ac.uk)
  - [legacy.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/legacy.barkingcollege.ac.uk)
  - [ssl.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/ssl.barkingcollege.ac.uk)
  - [idp.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingcollege.ac.uk)
  - [gw.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.barkingcollege.ac.uk)
  - [secure.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/secure.barkingcollege.ac.uk)
  - [ns1.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.barkingcollege.ac.uk)
  - [mail.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.barkingcollege.ac.uk)
  - [vle.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.barkingcollege.ac.uk)
  - [www.barkingcollege.ac.uk](https://www.virustotal.com/gui/domain/www.barkingcollege.ac.uk)
---
## Target (DOMAIN): [barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/barkingdagenhamcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://barkingdagenhamcollege.ac.uk/en](https://www.virustotal.com/gui/url/d9b8cfe836c1eeeff2102a20485ab65b9bcf75b3acd11d201f8faae17188a0fb) *(Verdict: 1/70 malicious)*
  - [http://idp.barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/a0c7ca4093b17046c37ac1dc1354293766794de0e7a27729cf25f1d0ad78e7d4) *(Verdict: 0/92 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/find/courses/0000012321](https://www.virustotal.com/gui/url/a5bbc3f7d3282c721afc141ecff1b8f8af047d8c045f616e62a91d473c6dc4bc) *(Verdict: 0/91 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/cd97ec591d0f989fe5414103f77ace7ecb59619a0efa0cdef700e15e14fdaf66) *(Verdict: 0/93 malicious)*
  - [http://barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/8e8116dc6b42bd75577d3888dafe69b9382757209f64e078600045e43dc7067d) *(Verdict: 0/93 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/why/alumni&quot;,null,null,null,null,[null,null,null,null,null,null,[null,null,null,&quot;/search/about-this-result](https://www.virustotal.com/gui/url/bac36682f005da47f7588b3c3a5e78b315d238392c72911bf98a18c510f24334) *(Verdict: 0/98 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/about/working-for-us](https://www.virustotal.com/gui/url/50ff33f9fbd544d5594f41057a22d4f44ed8b8ead808dab1e82f031b683aea48) *(Verdict: 0/97 malicious)*
  - [https://idp.barkingdagenhamcollege.ac.uk/](https://www.virustotal.com/gui/url/813f8aa01dac356a1237a6f8e527ec4ff3688f39724d95307e63eaa5769c7a1c) *(Verdict: 0/95 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/why/fantastic-facilities/learning-resource-centre](https://www.virustotal.com/gui/url/b6be4cfc1713cc60a37909ffa9d164740933b57385d3502f9deaddc4930131c2) *(Verdict: 0/96 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/find/courses/0000011143](https://www.virustotal.com/gui/url/d69064c095f3486368611535ba1909ed24f6e5adca702e73b299a685a1ae0431) *(Verdict: 0/96 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/why/your-student-welcome](https://www.virustotal.com/gui/url/3893e90d3cf753739691c6e021bd0b011486946d2726dd3bb04eb0a2e9f5f637) *(Verdict: 0/96 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/parents/parent-portal](https://www.virustotal.com/gui/url/e73c56da6d96e5b3a2da89120a5f2ccf49a81ce1ba314c6f3d2d3fca3e7fda28) *(Verdict: 0/94 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/contact/get-in-touch](https://www.virustotal.com/gui/url/2536a23ab503fa1844c487e8da6a080110818a9f661fa41e0aa4497e478a3785) *(Verdict: 0/90 malicious)*
  - [https://barkingdagenhamcollege.ac.uk/schools/stem-experience-days](https://www.virustotal.com/gui/url/eabdf4c0babca68151f62989faee0fa80b8d4733591e7ff8f99c8dbbc829d950) *(Verdict: 0/90 malicious)*
  - [a021ca5843b4de9a7ded0972a3fc58949defd9dc59461798fe7c2768acfe1963](https://www.virustotal.com/gui/url/a021ca5843b4de9a7ded0972a3fc58949defd9dc59461798fe7c2768acfe1963) *(Verdict: Undetected)*
- **IP / Domain Resolutions**:
  - [192.124.249.11](https://www.virustotal.com/gui/ip-address/192.124.249.11) *(Date: 2019-12-12)*
  - [109.233.118.164](https://www.virustotal.com/gui/ip-address/109.233.118.164) *(Date: 2019-08-27)*
  - [46.32.242.239](https://www.virustotal.com/gui/ip-address/46.32.242.239) *(Date: 2016-04-23)*
  - [109.233.113.164](https://www.virustotal.com/gui/ip-address/109.233.113.164) *(Date: 2015-06-26)*
- **Subdomains**:
  - [ssprmfa.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ssprmfa.barkingdagenhamcollege.ac.uk)
  - [eliot.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/eliot.barkingdagenhamcollege.ac.uk)
  - [sip.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/sip.barkingdagenhamcollege.ac.uk)
  - [gw.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/gw.barkingdagenhamcollege.ac.uk)
  - [vpn.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vpn.barkingdagenhamcollege.ac.uk)
  - [test.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/test.barkingdagenhamcollege.ac.uk)
  - [ns2.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ns2.barkingdagenhamcollege.ac.uk)
  - [ns1.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ns1.barkingdagenhamcollege.ac.uk)
  - [ftp.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/ftp.barkingdagenhamcollege.ac.uk)
  - [mail.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/mail.barkingdagenhamcollege.ac.uk)
  - [new.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/new.barkingdagenhamcollege.ac.uk)
  - [rdg.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/rdg.barkingdagenhamcollege.ac.uk)
  - [staff.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/staff.barkingdagenhamcollege.ac.uk)
  - [idp.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/idp.barkingdagenhamcollege.ac.uk)
  - [vle.barkingdagenhamcollege.ac.uk](https://www.virustotal.com/gui/domain/vle.barkingdagenhamcollege.ac.uk)
---
## Target (DOMAIN): [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://timetable.bdc.ac.uk/](https://www.virustotal.com/gui/url/ee4905f130a07979329574b9814e4f4ea20977292b29c7dcb29fcc54e456b324) *(Verdict: 0/92 malicious)*
  - [https://stt.bdc.ac.uk/](https://www.virustotal.com/gui/url/beb539813a1e08128ce41969a3cfc22208ad8d9a6a45b828c97eaa250ae54259) *(Verdict: 0/92 malicious)*
  - [http://para.bdc.ac.uk/](https://www.virustotal.com/gui/url/b84b71d178acf378c3076a0bc75b0e3c424060914668f6b46acfc2ebec84e09e) *(Verdict: 0/92 malicious)*
  - [http://bdc.ac.uk/](https://www.virustotal.com/gui/url/ff1ac4b2ca7a7ea33ce13c916163ef4b337c13c45f93eb51eac07d3e556b3fbe) *(Verdict: 0/95 malicious)*
  - [https://etracker.bdc.ac.uk/](https://www.virustotal.com/gui/url/c4a685eed568d940f16edee442efe21b543f047c202a292fa572df2d89be6986) *(Verdict: 0/94 malicious)*
  - [http://timetable.bdc.ac.uk/](https://www.virustotal.com/gui/url/b5984a00671d7ff065762f7f99a76e16cf58c1a245da8711ef27c2aa7458bcb8) *(Verdict: 0/93 malicious)*
  - [https://siteinspection.bdc.ac.uk/](https://www.virustotal.com/gui/url/f415757c370d5eafa99e95424d78320b42492040454dcda879fc6f25e08027c2) *(Verdict: 0/98 malicious)*
  - [https://stakeholders.bdc.ac.uk/](https://www.virustotal.com/gui/url/4bd593eabee31c295a1779afc703a399b2a1d23263eb11875d9d34db5b1a8cec) *(Verdict: 0/98 malicious)*
  - [https://jobs.bdc.ac.uk/](https://www.virustotal.com/gui/url/4ae1a21cc3b8b530d716c19914402b9c3769e42ec1ecd28aaa7d847b71adf008) *(Verdict: 0/97 malicious)*
  - [https://bdc.ac.uk/](https://www.virustotal.com/gui/url/b530b582922366eb50b8a5248f72e253e56ed3558ac22c0dbaa1065a0a711ea4) *(Verdict: 0/96 malicious)*
- **Communicating Malicious Files**:
  - [27d89d8a5ce9 (27d89d8a5ce9...)](https://www.virustotal.com/gui/file/27d89d8a5ce9aa43e45ee879fd65c47c526a37df82017d6743e0392b235c9667) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.11](https://www.virustotal.com/gui/ip-address/192.124.249.11) *(Date: 2019-10-04)*
  - [109.233.118.164](https://www.virustotal.com/gui/ip-address/109.233.118.164) *(Date: 2019-08-15)*
  - [46.32.242.239](https://www.virustotal.com/gui/ip-address/46.32.242.239) *(Date: 2016-04-18)*
- **Subdomains**:
  - [nac.bdc.ac.uk](https://www.virustotal.com/gui/domain/nac.bdc.ac.uk)
  - [para.bdc.ac.uk](https://www.virustotal.com/gui/domain/para.bdc.ac.uk)
  - [dl.bdc.ac.uk](https://www.virustotal.com/gui/domain/dl.bdc.ac.uk)
  - [timetable.bdc.ac.uk](https://www.virustotal.com/gui/domain/timetable.bdc.ac.uk)
  - [stt.bdc.ac.uk](https://www.virustotal.com/gui/domain/stt.bdc.ac.uk)
  - [careers.bdc.ac.uk](https://www.virustotal.com/gui/domain/careers.bdc.ac.uk)
  - [onboarding.bdc.ac.uk](https://www.virustotal.com/gui/domain/onboarding.bdc.ac.uk)
  - [jobs.bdc.ac.uk](https://www.virustotal.com/gui/domain/jobs.bdc.ac.uk)
  - [support.bdc.ac.uk](https://www.virustotal.com/gui/domain/support.bdc.ac.uk)
  - [digitallearning.bdc.ac.uk](https://www.virustotal.com/gui/domain/digitallearning.bdc.ac.uk)
  - [bdc.ac.uk](https://www.virustotal.com/gui/domain/bdc.ac.uk)
  - [espirals.bdc.ac.uk](https://www.virustotal.com/gui/domain/espirals.bdc.ac.uk)
  - [test.bdc.ac.uk](https://www.virustotal.com/gui/domain/test.bdc.ac.uk)
  - [enrolments.bdc.ac.uk](https://www.virustotal.com/gui/domain/enrolments.bdc.ac.uk)
  - [vpn.bdc.ac.uk](https://www.virustotal.com/gui/domain/vpn.bdc.ac.uk)
---
## Target (DOMAIN): [eastlondoniot.ac.uk](https://www.virustotal.com/gui/domain/eastlondoniot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eastlondoniot.ac.uk/](https://www.virustotal.com/gui/url/314890054e6b8ef63f6941976332aec1f9873703cf523f36a7f15a1a948d2326) *(Verdict: 0/92 malicious)*
  - [https://eastlondoniot.ac.uk/](https://www.virustotal.com/gui/url/4929d37fc7d9cddcbe8ba7dc703ceda9ab6c588a7a172b43fc86537b04194cc0) *(Verdict: 0/93 malicious)*
  - [https://eastlondoniot.ac.uk/about/our-campuses/barking-learning-centre](https://www.virustotal.com/gui/url/3e1feeb010cf744bf44c580712b945344aa20b65aa9daf57c20f643ac358c283) *(Verdict: 0/97 malicious)*
  - [https://eastlondoniot.ac.uk/about/our-campuses/rush-green-campus](https://www.virustotal.com/gui/url/fe02263024339cd1f010347911350cc390410cf2e5d383676df8aca4886546e0) *(Verdict: 0/90 malicious)*
- **IP / Domain Resolutions**:
  - [192.124.249.111](https://www.virustotal.com/gui/ip-address/192.124.249.111) *(Date: 2023-08-02)*
- **Subdomains**:
  - [eastlondoniot.ac.uk](https://www.virustotal.com/gui/domain/eastlondoniot.ac.uk)
  - [www.eastlondoniot.ac.uk](https://www.virustotal.com/gui/domain/www.eastlondoniot.ac.uk)
---
## Target (DOMAIN): [eliot.ac.uk](https://www.virustotal.com/gui/domain/eliot.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://eliot.ac.uk/](https://www.virustotal.com/gui/url/437bb5720326d784b0d1be5013626c87682353db77cacd775bee65d5db1bb6d6) *(Verdict: 0/83 malicious)*
- **IP / Domain Resolutions**:
  - [198.49.23.145](https://www.virustotal.com/gui/ip-address/198.49.23.145) *(Date: 2020-07-13)*
  - [198.185.159.144](https://www.virustotal.com/gui/ip-address/198.185.159.144) *(Date: 2020-07-13)*
  - [198.185.159.145](https://www.virustotal.com/gui/ip-address/198.185.159.145) *(Date: 2020-07-13)*
  - [198.49.23.144](https://www.virustotal.com/gui/ip-address/198.49.23.144) *(Date: 2020-07-13)*
- **Subdomains**:
  - [www.eliot.ac.uk](https://www.virustotal.com/gui/domain/www.eliot.ac.uk)
---