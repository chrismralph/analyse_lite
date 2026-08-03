# GTI Analysis Report
Generated on: 2026-07-31 13:22:34


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Regional Educational Infrastructure Analysis

## I. Executive Summary

This Executive Risk Report provides a strategic assessment of the external attack surface and threat landscape surrounding nine interconnected Scottish educational domain targets associated with New College Lanarkshire and its legacy regional campuses. The analysis evaluates aggregated threat telemetry collected from VirusTotal and Google Threat Intelligence (GTI).

Overall, the analyzed domain portfolio displays an exceptionally clean security posture. Eight of the nine primary domain infrastructure targets ([coatbridge.ac.uk](https://www.virustotal.com/gui/domain/coatbridge.ac.uk), [lanarkshirebusinessschool.ac.uk](https://www.virustotal.com/gui/domain/lanarkshirebusinessschool.ac.uk), [lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/lanarkshirefederation.ac.uk), [lanarkshireist.ac.uk](https://www.virustotal.com/gui/domain/lanarkshireist.ac.uk), [motherwell.ac.uk](https://www.virustotal.com/gui/domain/motherwell.ac.uk), [mwell.ac.uk](https://www.virustotal.com/gui/domain/mwell.ac.uk), [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk), and [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk)) yielded an explicit **UNDETECTED** verdict with **NONE** severity ratings across up to 91 security vendors.

A single minor anomaly was detected: the root HTTP endpoint [http://cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/a319111f630da3bf1b981169c8b3ded9437f6bea7b35713226fa40021f5acdc4), associated with [cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk), was flagged by 1 out of 67 scanning engines as malicious. This low-ratio detection (1/67) is assessed to be a low-confidence false positive or a flag triggered by unencrypted HTTP redirect behaviors rather than an active malicious compromise.

Infrastructure convergence is evident across these targets: legacy regional domains ([cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk), [motherwell.ac.uk](https://www.virustotal.com/gui/domain/motherwell.ac.uk), [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk), [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk)) share core IP infrastructure (e.g., [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3) and Azure cloud infrastructure [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103)). Key organizational operational domains, including learning management systems (Moodle), email exchanges, and administrative scheduling platforms, remain uncompromised.

---

## II. Threat Actors and Campaigns

Based on current VirusTotal and GTI telemetry, **no explicit Threat Actors or structured APT Campaigns** have been associated with these domains or associated IP resolutions.

### Structural Risk Analysis
While no advanced persistent threats are actively targeting or deploying malware through these specific endpoints, educational infrastructure consolidation presents inherent attack surface risks:
* **Legacy Domain Vulnerability**: Dormant or legacy domains such as [coatbridge.ac.uk](https://www.virustotal.com/gui/domain/coatbridge.ac.uk), [cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk), and [motherwell.ac.uk](https://www.virustotal.com/gui/domain/motherwell.ac.uk) retain active DNS subdomains ([sharepoint.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.coatbridge.ac.uk), [intranet.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/intranet.cumbernauld.ac.uk), [mclearnet.motherwell.ac.uk](https://www.virustotal.com/gui/domain/mclearnet.motherwell.ac.uk)). Threat actors frequently exploit lingering CNAME records or unmonitored subdomains on legacy academic infrastructure for subdomain takeovers, credential harvesting, or spear-phishing campaigns.
* **Shared Cloud Infrastructure Exposure**: Core operations rely on shared IP allocations, such as [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) and [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79). Multi-tenant hosting environments require strict access control and web application firewall (WAF) policies to prevent cross-tenant exposure.

---

## III. Actionable Summary

### Prioritized Remediation Steps

1. **Verify Flagged Endpoint**: Re-evaluate the web server serving [http://cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/a319111f630da3bf1b981169c8b3ded9437f6bea7b35713226fa40021f5acdc4). Ensure auto-redirects to secure HTTPS endpoints are operational, and submit false-positive dispute requests to vendors if no malicious code is present.
2. **Enforce HTTPS & HSTS**: Enforce HTTP Strict Transport Security (HSTS) across all primary domains and legacy campus endpoints, including [http://lanarkshirefederation.ac.uk/](https://www.virustotal.com/gui/url/07cd8ae5c787030522cf3113b2ba03117e7efb033e554f92a801319e8cae053d), [http://lanarkshireist.ac.uk/](https://www.virustotal.com/gui/url/e05e35c2400d08257d96692cf8c666ceddf09f3322e0522d4e002bdb4eae8576), and [http://motherwell.ac.uk/](https://www.virustotal.com/gui/url/39dc150bea9161502d5fe8193c8ce298eae39d4da8b88390b4ba9d603feb2d52).
3. **Decommission Inactive Subdomains**: Conduct an authoritative DNS audit of legacy mail servers and entry points (e.g., [gate1.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/gate1.coatbridge.ac.uk), [mailman.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mailman.cumbernauld.ac.uk), [ftp.mwell.ac.uk](https://www.virustotal.com/gui/domain/ftp.mwell.ac.uk)) to prevent potential subdomain hijacking.
4. **Harden Authentication Gateways**: Verify MFA and access policies on remote access endpoints such as [ccvpn.nclan.ac.uk](https://www.virustotal.com/gui/domain/ccvpn.nclan.ac.uk), [remote.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/remote.cumbernauld.ac.uk), and [exchange.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/exchange.nclanarkshire.ac.uk).

### Draft YARA Detection Rule

```yara
rule Network_Academic_Legacy_Unencrypted_Endpoint {
    meta:
        description = "Detects HTTP traffic referencing unencrypted legacy domain endpoints subject to vendor flagging"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"
        reference = "GTI Analysis Report - Academic Domains"
    strings:
        $target_url1 = "http://cumbernauld.ac.uk" ascii wide lower
        $target_url2 = "http://Procurement@nclan.ac.uk" ascii wide lower
        $hdr_user_agent = "User-Agent:" ascii
    condition:
        $hdr_user_agent and any of ($target_url*)
}
```

### Network Monitoring Baseline Candidates

The following URL and infrastructure points should be placed on perimeter SOC monitoring lists:

* **Flagged URL Endpoint**:
  * [http://cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/a319111f630da3bf1b981169c8b3ded9437f6bea7b35713226fa40021f5acdc4) *(Verdict: 1/67 malicious)*

* **Core Institutional IP Infrastructure (For Traffic Baseline Mapping)**:
  * [212.219.164.6](https://www.virustotal.com/gui/ip-address/212.219.164.6) ([coatbridge.ac.uk](https://www.virustotal.com/gui/domain/coatbridge.ac.uk))
  * [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3) ([cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk), [motherwell.ac.uk](https://www.virustotal.com/gui/domain/motherwell.ac.uk), [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk), [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk))
  * [88.208.252.193](https://www.virustotal.com/gui/ip-address/88.208.252.193) ([mwell.ac.uk](https://www.virustotal.com/gui/domain/mwell.ac.uk))
  * [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) ([nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk), [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk))
  * [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79) ([nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk))

---

## IV. Key Threats Identified

### Low Severity Threats

#### Target Endpoint: [http://cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/a319111f630da3bf1b981169c8b3ded9437f6bea7b35713226fa40021f5acdc4)
* **Parent Domain**: [cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk)
* **Verdict**: 1/67 Security Vendor Flagged
* **Severity**: LOW
* **Analysis**: The root unencrypted HTTP endpoint for the legacy Cumbernauld College domain registered a single detection out of 67 reporting vendor engines. A review of associated infrastructure shows that related subdomains such as [http://leonardo.cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/46993ad52b06936b8903754e484dc87ca109a9e669882af47ed46e7260e20b95) retain a 0/97 clean score. This flag is categorized as a low-risk heuristic detection or single-engine false positive, likely due to outdated web server response headers or unencrypted HTTP transport.

*(Note: No Critical or High Severity threats were identified within the target dataset.)*

---

## V. Undetected/Benign Observations

The telemetry indicates that the overwhelming majority of infrastructure endpoints are benign and operating as intended. Below is the detailed breakdown of benign domain targets, associated subdomains, and communicating infrastructure:

### Target Domain: [coatbridge.ac.uk](https://www.virustotal.com/gui/domain/coatbridge.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Historical IP Resolution**: [212.219.164.6](https://www.virustotal.com/gui/ip-address/212.219.164.6)
* **Subdomain Infrastructure**:
  * Functional services: [sharepoint.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.coatbridge.ac.uk), [moodle.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/moodle.coatbridge.ac.uk), [blogs.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/blogs.coatbridge.ac.uk)
  * Mail & Authentication: [mail.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/mail.coatbridge.ac.uk), [webmail.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/webmail.coatbridge.ac.uk), [exch.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/exch.coatbridge.ac.uk), [shib.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/shib.coatbridge.ac.uk)
  * Network/Testing: [gate1.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/gate1.coatbridge.ac.uk), [esoltest.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/esoltest.coatbridge.ac.uk), [pickup2.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/pickup2.coatbridge.ac.uk), [www.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/www.coatbridge.ac.uk)

### Target Domain: [cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Historical IP Resolution**: [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3)
* **Associated Clean URLs**: [http://leonardo.cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/46993ad52b06936b8903754e484dc87ca109a9e669882af47ed46e7260e20b95) (0/97)
* **Subdomain Infrastructure**:
  * Core portal subdomains: [www.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/www.cumbernauld.ac.uk), [intranet.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/intranet.cumbernauld.ac.uk), [mobile.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mobile.cumbernauld.ac.uk), [remote.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/remote.cumbernauld.ac.uk)
  * Student & Learning Portals: [moodle.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/moodle.cumbernauld.ac.uk), [mahara.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mahara.cumbernauld.ac.uk), [apply.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/apply.cumbernauld.ac.uk), [enquirer.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/enquirer.cumbernauld.ac.uk), [heritage.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/heritage.cumbernauld.ac.uk), [leonardo.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/leonardo.cumbernauld.ac.uk)
  * Mail services: [exchange.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/exchange.cumbernauld.ac.uk), [webmail.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/webmail.cumbernauld.ac.uk), [mailman.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mailman.cumbernauld.ac.uk)

### Target Domain: [lanarkshirebusinessschool.ac.uk](https://www.virustotal.com/gui/domain/lanarkshirebusinessschool.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Analysis**: Standalone academic domain holding a clean reputation across all vendor engines.

### Target Domain: [lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/lanarkshirefederation.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Associated Clean URLs**: [http://lanarkshirefederation.ac.uk/](https://www.virustotal.com/gui/url/07cd8ae5c787030522cf3113b2ba03117e7efb033e554f92a801319e8cae053d) (0/71)
* **Subdomains**: [cloud.lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/cloud.lanarkshirefederation.ac.uk), [fedonline.lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/fedonline.lanarkshirefederation.ac.uk)

### Target Domain: [lanarkshireist.ac.uk](https://www.virustotal.com/gui/domain/lanarkshireist.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Associated Clean URLs**: [http://lanarkshireist.ac.uk/](https://www.virustotal.com/gui/url/e05e35c2400d08257d96692cf8c666ceddf09f3322e0522d4e002bdb4eae8576) (0/97)

### Target Domain: [motherwell.ac.uk](https://www.virustotal.com/gui/domain/motherwell.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Historical IP Resolution**: [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3)
* **Associated Clean URLs**: [http://motherwell.ac.uk/](https://www.virustotal.com/gui/url/39dc150bea9161502d5fe8193c8ce298eae39d4da8b88390b4ba9d603feb2d52) (0/66)
* **Subdomains**: [mclearnet.motherwell.ac.uk](https://www.virustotal.com/gui/domain/mclearnet.motherwell.ac.uk), [www.motherwell.ac.uk](https://www.virustotal.com/gui/domain/www.motherwell.ac.uk)

### Target Domain: [mwell.ac.uk](https://www.virustotal.com/gui/domain/mwell.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Historical IP Resolution**: [88.208.252.193](https://www.virustotal.com/gui/ip-address/88.208.252.193)
* **Subdomains**: [www.mwell.ac.uk](https://www.virustotal.com/gui/domain/www.mwell.ac.uk), [ftp.mwell.ac.uk](https://www.virustotal.com/gui/domain/ftp.mwell.ac.uk)

### Target Domain: [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Historical IP Resolutions**: [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) (2024-07-02), [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3)
* **Associated Clean URLs**:
  * [https://celcat.nclan.ac.uk/](https://www.virustotal.com/gui/url/cce1b55d80ea4421c20db21b7c5fe44ebece147ee5493d2c06584a45e10cb4f0) (0/92)
  * [http://Procurement@nclan.ac.uk/](https://www.virustotal.com/gui/url/41c1f50511d9802204b69ba51307989a79dc283974d25a7bae8302e65d504b3e) (0/94)
  * [https://infopoint.nclan.ac.uk/](https://www.virustotal.com/gui/url/994c99f696896149b2237372b43de8817c2779fa33136aacf72ea004c0bfda67) (0/97)
  * [https://fedonline.nclan.ac.uk/](https://www.virustotal.com/gui/url/87226ba7eac8875d048b92174b651ab42843b97fc62b9345bef0cba1adfc84d2) (0/97)
  * [http://nclan.ac.uk/](https://www.virustotal.com/gui/url/146b8c5beadb94841a4f7dad64ef3b96abcb0f0357f944274564beefad4ee317) (0/95)
* **Subdomains**: [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk), [nclnow.nclan.ac.uk](https://www.virustotal.com/gui/domain/nclnow.nclan.ac.uk), [ncl-eduroam.nclan.ac.uk](https://www.virustotal.com/gui/domain/ncl-eduroam.nclan.ac.uk), [nclbot-prod.nclan.ac.uk](https://www.virustotal.com/gui/domain/nclbot-prod.nclan.ac.uk), [library.nclan.ac.uk](https://www.virustotal.com/gui/domain/library.nclan.ac.uk), [celcat.nclan.ac.uk](https://www.virustotal.com/gui/domain/celcat.nclan.ac.uk), [enterpriseenrollment.nclan.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.nclan.ac.uk), [mail.nclan.ac.uk](https://www.virustotal.com/gui/domain/mail.nclan.ac.uk), [jabber.nclan.ac.uk](https://www.virustotal.com/gui/domain/jabber.nclan.ac.uk), [autodiscover.nclan.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nclan.ac.uk), [tracker.nclan.ac.uk](https://www.virustotal.com/gui/domain/tracker.nclan.ac.uk), [leonardo.nclan.ac.uk](https://www.virustotal.com/gui/domain/leonardo.nclan.ac.uk), [ncl-cu-exp-e.nclan.ac.uk](https://www.virustotal.com/gui/domain/ncl-cu-exp-e.nclan.ac.uk), [fedonline.nclan.ac.uk](https://www.virustotal.com/gui/domain/fedonline.nclan.ac.uk), [ccvpn.nclan.ac.uk](https://www.virustotal.com/gui/domain/ccvpn.nclan.ac.uk)

### Target Domain: [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk)
* **Verdict**: 0/91 (Undetected | Severity: NONE)
* **Historical IP Resolutions**: [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) (2024-07-25), [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79), [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3)
* **Associated Clean URLs**:
  * Primary URLs: [https://nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/03043ba12a1b5fed7db8aca8f5aa3b6d234aa1ae61e2412a72d0ca296b05eabe) (0/92), [http://www.nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/e9fd8a4a3d4f0ec56db402589eef54595ad547b7e105a7455aa1a2dd944a74e4) (0/92), [http://nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/76b297cc9b007100d67a4b7b22643cadb42d0d415d7c0d05a1702800b6e3783a) (0/92), [https://www.nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/5f39cff5eec9137f6d450e8277ab4203b463719c0b302bf3246474b4edbca8a1) (0/95)
  * Public Resources & Content Pages: [http://nclanarkshire.ac.uk/for-applicants/open-days](https://www.virustotal.com/gui/url/09f1a241f674eb8c7ce48e8778f9d7a4296046774586cbeb0ff08bb45519a01b) (0/97), [http://nclanarkshire.ac.uk/students/supporting-you/key-support-absence-reporting](https://www.virustotal.com/gui/url/93348d0f3e18a49428f15ef5a476a7d9570314c37ca415608bc0ea470a999069) (0/97), [http://nclanarkshire.ac.uk/for-applicants/support-and-resources](https://www.virustotal.com/gui/url/3f3e83aeda1942a6364b278844472b9ef704e844797d57467632cbfbcb50a2f5) (0/97), [http://nclanarkshire.ac.uk/news/industry-leading-partnership-offers-degree-course-for-dental-nurses](https://www.virustotal.com/gui/url/006117e2abe3249d3a14078c134d5bae0cdb62e6787aebd42dfd6154dd630f34) (0/97), [http://nclanarkshire.ac.uk/news/congratulations-to-ncls-class-of-2020](https://www.virustotal.com/gui/url/990e2f5b82819fb1ff9f4880c96677ed77dd8e3688a362bc7db80ffa1beef637) (0/97), [http://nclanarkshire.ac.uk/news](https://www.virustotal.com/gui/url/00da02615889c132cf0a22df43728eb12e2dd26da3064bbda60da8d9d2943a5d) (0/97), [http://nclanarkshire.ac.uk/students/supporting-you/absence-reporting](https://www.virustotal.com/gui/url/21a2846955804bc8f03b6f10fbffe99229e59b2e74cd06318f18387a7cd9eae3) (0/97), [http://nclanarkshire.ac.uk/us/data-protection/data-subject-rights](https://www.virustotal.com/gui/url/827ec962eac75e1a6a5fe94b4935ff69f109811f3bb0556bf486a8f158990575) (0/97), [http://nclanarkshire.ac.uk/students/supporting-you/mental-health-support](https://www.virustotal.com/gui/url/5fc5e6cc76ad2de8686fec612ed78098c491ecb15093ea1f6d502d339d4e6879) (0/97), [http://nclanarkshire.ac.uk/us/data-protection/privacy-notices](https://www.virustotal.com/gui/url/9a78eab49d9101eff1d6d504062e36f90b0488afc9d170ba738d806f3b99748d) (0/97), [http://nclanarkshire.ac.uk/locations-and-facilities/campus-nurseries](https://www.virustotal.com/gui/url/0f73510659e33120c8051470a5fbc1ff410bfbe531dcfd6cd28da3d37f7ece44) (0/97)
* **Subdomain Infrastructure**: [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk), [exchange.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/exchange.nclanarkshire.ac.uk), [vle.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/vle.nclanarkshire.ac.uk), [webmail.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/webmail.nclanarkshire.ac.uk), [mail.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/mail.nclanarkshire.ac.uk), [smtp.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/smtp.nclanarkshire.ac.uk), [mailserver.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/mailserver.nclanarkshire.ac.uk), [intranet.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/intranet.nclanarkshire.ac.uk), [moodle.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/moodle.nclanarkshire.ac.uk), [funding.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/funding.nclanarkshire.ac.uk), [mahara.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/mahara.nclanarkshire.ac.uk), [blog.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/blog.nclanarkshire.ac.uk), [apply.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/apply.nclanarkshire.ac.uk), [www.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/www.nclanarkshire.ac.uk)

---

## Target (DOMAIN): [coatbridge.ac.uk](https://www.virustotal.com/gui/domain/coatbridge.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.219.164.6](https://www.virustotal.com/gui/ip-address/212.219.164.6) *(Date: 2019-12-04)*
- **Subdomains**:
  - [sharepoint.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/sharepoint.coatbridge.ac.uk)
  - [gate1.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/gate1.coatbridge.ac.uk)
  - [esoltest.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/esoltest.coatbridge.ac.uk)
  - [shib.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/shib.coatbridge.ac.uk)
  - [pickup2.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/pickup2.coatbridge.ac.uk)
  - [webmail.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/webmail.coatbridge.ac.uk)
  - [exch.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/exch.coatbridge.ac.uk)
  - [blogs.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/blogs.coatbridge.ac.uk)
  - [mail.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/mail.coatbridge.ac.uk)
  - [moodle.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/moodle.coatbridge.ac.uk)
  - [www.coatbridge.ac.uk](https://www.virustotal.com/gui/domain/www.coatbridge.ac.uk)
---
## Target (DOMAIN): [cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/cumbernauld.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/a319111f630da3bf1b981169c8b3ded9437f6bea7b35713226fa40021f5acdc4) *(Verdict: 1/67 malicious)*
  - [http://leonardo.cumbernauld.ac.uk/](https://www.virustotal.com/gui/url/46993ad52b06936b8903754e484dc87ca109a9e669882af47ed46e7260e20b95) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3) *(Date: 2019-10-24)*
- **Subdomains**:
  - [mobile.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mobile.cumbernauld.ac.uk)
  - [exchange.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/exchange.cumbernauld.ac.uk)
  - [webmail.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/webmail.cumbernauld.ac.uk)
  - [mailman.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mailman.cumbernauld.ac.uk)
  - [remote.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/remote.cumbernauld.ac.uk)
  - [enquirer.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/enquirer.cumbernauld.ac.uk)
  - [apply.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/apply.cumbernauld.ac.uk)
  - [heritage.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/heritage.cumbernauld.ac.uk)
  - [intranet.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/intranet.cumbernauld.ac.uk)
  - [leonardo.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/leonardo.cumbernauld.ac.uk)
  - [mahara.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/mahara.cumbernauld.ac.uk)
  - [moodle.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/moodle.cumbernauld.ac.uk)
  - [www.cumbernauld.ac.uk](https://www.virustotal.com/gui/domain/www.cumbernauld.ac.uk)
---
## Target (DOMAIN): [lanarkshirebusinessschool.ac.uk](https://www.virustotal.com/gui/domain/lanarkshirebusinessschool.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/lanarkshirefederation.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lanarkshirefederation.ac.uk/](https://www.virustotal.com/gui/url/07cd8ae5c787030522cf3113b2ba03117e7efb033e554f92a801319e8cae053d) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [cloud.lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/cloud.lanarkshirefederation.ac.uk)
  - [fedonline.lanarkshirefederation.ac.uk](https://www.virustotal.com/gui/domain/fedonline.lanarkshirefederation.ac.uk)
---
## Target (DOMAIN): [lanarkshireist.ac.uk](https://www.virustotal.com/gui/domain/lanarkshireist.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://lanarkshireist.ac.uk/](https://www.virustotal.com/gui/url/e05e35c2400d08257d96692cf8c666ceddf09f3322e0522d4e002bdb4eae8576) *(Verdict: 0/97 malicious)*
---
## Target (DOMAIN): [motherwell.ac.uk](https://www.virustotal.com/gui/domain/motherwell.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://motherwell.ac.uk/](https://www.virustotal.com/gui/url/39dc150bea9161502d5fe8193c8ce298eae39d4da8b88390b4ba9d603feb2d52) *(Verdict: 0/66 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3) *(Date: 2019-10-25)*
- **Subdomains**:
  - [mclearnet.motherwell.ac.uk](https://www.virustotal.com/gui/domain/mclearnet.motherwell.ac.uk)
  - [www.motherwell.ac.uk](https://www.virustotal.com/gui/domain/www.motherwell.ac.uk)
---
## Target (DOMAIN): [mwell.ac.uk](https://www.virustotal.com/gui/domain/mwell.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [88.208.252.193](https://www.virustotal.com/gui/ip-address/88.208.252.193) *(Date: 2019-12-04)*
- **Subdomains**:
  - [www.mwell.ac.uk](https://www.virustotal.com/gui/domain/www.mwell.ac.uk)
  - [ftp.mwell.ac.uk](https://www.virustotal.com/gui/domain/ftp.mwell.ac.uk)
---
## Target (DOMAIN): [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://celcat.nclan.ac.uk/](https://www.virustotal.com/gui/url/cce1b55d80ea4421c20db21b7c5fe44ebece147ee5493d2c06584a45e10cb4f0) *(Verdict: 0/92 malicious)*
  - [http://Procurement@nclan.ac.uk/](https://www.virustotal.com/gui/url/41c1f50511d9802204b69ba51307989a79dc283974d25a7bae8302e65d504b3e) *(Verdict: 0/94 malicious)*
  - [https://infopoint.nclan.ac.uk/](https://www.virustotal.com/gui/url/994c99f696896149b2237372b43de8817c2779fa33136aacf72ea004c0bfda67) *(Verdict: 0/97 malicious)*
  - [https://fedonline.nclan.ac.uk/](https://www.virustotal.com/gui/url/87226ba7eac8875d048b92174b651ab42843b97fc62b9345bef0cba1adfc84d2) *(Verdict: 0/97 malicious)*
  - [http://nclan.ac.uk/](https://www.virustotal.com/gui/url/146b8c5beadb94841a4f7dad64ef3b96abcb0f0357f944274564beefad4ee317) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) *(Date: 2024-07-02)*
  - [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3) *(Date: 2015-06-30)*
- **Subdomains**:
  - [nclan.ac.uk](https://www.virustotal.com/gui/domain/nclan.ac.uk)
  - [nclnow.nclan.ac.uk](https://www.virustotal.com/gui/domain/nclnow.nclan.ac.uk)
  - [ncl-eduroam.nclan.ac.uk](https://www.virustotal.com/gui/domain/ncl-eduroam.nclan.ac.uk)
  - [nclbot-prod.nclan.ac.uk](https://www.virustotal.com/gui/domain/nclbot-prod.nclan.ac.uk)
  - [library.nclan.ac.uk](https://www.virustotal.com/gui/domain/library.nclan.ac.uk)
  - [celcat.nclan.ac.uk](https://www.virustotal.com/gui/domain/celcat.nclan.ac.uk)
  - [enterpriseenrollment.nclan.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.nclan.ac.uk)
  - [mail.nclan.ac.uk](https://www.virustotal.com/gui/domain/mail.nclan.ac.uk)
  - [jabber.nclan.ac.uk](https://www.virustotal.com/gui/domain/jabber.nclan.ac.uk)
  - [autodiscover.nclan.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.nclan.ac.uk)
  - [tracker.nclan.ac.uk](https://www.virustotal.com/gui/domain/tracker.nclan.ac.uk)
  - [leonardo.nclan.ac.uk](https://www.virustotal.com/gui/domain/leonardo.nclan.ac.uk)
  - [ncl-cu-exp-e.nclan.ac.uk](https://www.virustotal.com/gui/domain/ncl-cu-exp-e.nclan.ac.uk)
  - [fedonline.nclan.ac.uk](https://www.virustotal.com/gui/domain/fedonline.nclan.ac.uk)
  - [ccvpn.nclan.ac.uk](https://www.virustotal.com/gui/domain/ccvpn.nclan.ac.uk)
---
## Target (DOMAIN): [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/03043ba12a1b5fed7db8aca8f5aa3b6d234aa1ae61e2412a72d0ca296b05eabe) *(Verdict: 0/92 malicious)*
  - [http://www.nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/e9fd8a4a3d4f0ec56db402589eef54595ad547b7e105a7455aa1a2dd944a74e4) *(Verdict: 0/92 malicious)*
  - [http://nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/76b297cc9b007100d67a4b7b22643cadb42d0d415d7c0d05a1702800b6e3783a) *(Verdict: 0/92 malicious)*
  - [https://www.nclanarkshire.ac.uk/](https://www.virustotal.com/gui/url/5f39cff5eec9137f6d450e8277ab4203b463719c0b302bf3246474b4edbca8a1) *(Verdict: 0/95 malicious)*
  - [http://nclanarkshire.ac.uk/for-applicants/open-days](https://www.virustotal.com/gui/url/09f1a241f674eb8c7ce48e8778f9d7a4296046774586cbeb0ff08bb45519a01b) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/students/supporting-you/key-support-absence-reporting](https://www.virustotal.com/gui/url/93348d0f3e18a49428f15ef5a476a7d9570314c37ca415608bc0ea470a999069) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/for-applicants/support-and-resources](https://www.virustotal.com/gui/url/3f3e83aeda1942a6364b278844472b9ef704e844797d57467632cbfbcb50a2f5) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/news/industry-leading-partnership-offers-degree-course-for-dental-nurses](https://www.virustotal.com/gui/url/006117e2abe3249d3a14078c134d5bae0cdb62e6787aebd42dfd6154dd630f34) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/news/congratulations-to-ncls-class-of-2020](https://www.virustotal.com/gui/url/990e2f5b82819fb1ff9f4880c96677ed77dd8e3688a362bc7db80ffa1beef637) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/news](https://www.virustotal.com/gui/url/00da02615889c132cf0a22df43728eb12e2dd26da3064bbda60da8d9d2943a5d) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/students/supporting-you/absence-reporting](https://www.virustotal.com/gui/url/21a2846955804bc8f03b6f10fbffe99229e59b2e74cd06318f18387a7cd9eae3) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/us/data-protection/data-subject-rights](https://www.virustotal.com/gui/url/827ec962eac75e1a6a5fe94b4935ff69f109811f3bb0556bf486a8f158990575) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/students/supporting-you/mental-health-support](https://www.virustotal.com/gui/url/5fc5e6cc76ad2de8686fec612ed78098c491ecb15093ea1f6d502d339d4e6879) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/us/data-protection/privacy-notices](https://www.virustotal.com/gui/url/9a78eab49d9101eff1d6d504062e36f90b0488afc9d170ba738d806f3b99748d) *(Verdict: 0/97 malicious)*
  - [http://nclanarkshire.ac.uk/locations-and-facilities/campus-nurseries](https://www.virustotal.com/gui/url/0f73510659e33120c8051470a5fbc1ff410bfbe531dcfd6cd28da3d37f7ece44) *(Verdict: 0/97 malicious)*
- **IP / Domain Resolutions**:
  - [51.140.210.103](https://www.virustotal.com/gui/ip-address/51.140.210.103) *(Date: 2024-07-25)*
  - [104.45.81.79](https://www.virustotal.com/gui/ip-address/104.45.81.79) *(Date: 2016-09-06)*
  - [212.219.166.3](https://www.virustotal.com/gui/ip-address/212.219.166.3) *(Date: 2015-06-18)*
- **Subdomains**:
  - [nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/nclanarkshire.ac.uk)
  - [exchange.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/exchange.nclanarkshire.ac.uk)
  - [vle.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/vle.nclanarkshire.ac.uk)
  - [webmail.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/webmail.nclanarkshire.ac.uk)
  - [mail.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/mail.nclanarkshire.ac.uk)
  - [smtp.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/smtp.nclanarkshire.ac.uk)
  - [mailserver.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/mailserver.nclanarkshire.ac.uk)
  - [intranet.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/intranet.nclanarkshire.ac.uk)
  - [moodle.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/moodle.nclanarkshire.ac.uk)
  - [funding.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/funding.nclanarkshire.ac.uk)
  - [mahara.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/mahara.nclanarkshire.ac.uk)
  - [blog.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/blog.nclanarkshire.ac.uk)
  - [apply.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/apply.nclanarkshire.ac.uk)
  - [www.nclanarkshire.ac.uk](https://www.virustotal.com/gui/domain/www.nclanarkshire.ac.uk)
---