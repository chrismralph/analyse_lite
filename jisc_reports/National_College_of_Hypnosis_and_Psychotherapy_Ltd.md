# GTI Analysis Report
Generated on: 2026-07-31 13:20:56


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Infrastructure & Threat Analysis for `nchp.ac.uk`

**Prepared by:** Senior Cyber Threat Intelligence Analyst  
**Date of Assessment:** July 31, 2026  
**Target Assessed:** [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk), representing the web infrastructure for the National College of Hypnosis and Psychotherapy. Telemetry aggregated from VirusTotal and Google Threat Intelligence (GTI) indicates an overall verdict of **UNDETECTED** with **NONE** severity (0/91 security vendors flagged the primary domain as malicious).

Key Findings & Trends:
* **Clean Reputation Profile:** None of the 91 evaluated security vendors detected malicious activity associated with the root domain [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk). Furthermore, 15 associated web URLs analyzed yielded a 0% malicious detection rate across security scanners.
* **Infrastructure Footprint:** The target domain maintains a multi-subdomain structure consisting of 15 cataloged subdomains, heavily weighted toward email infrastructure (e.g., [mail.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail.nchp.ac.uk), [mta.nchp.ac.uk](https://www.virustotal.com/gui/domain/mta.nchp.ac.uk), [smtps.nchp.ac.uk](https://www.virustotal.com/gui/domain/smtps.nchp.ac.uk), [poczta.nchp.ac.uk](https://www.virustotal.com/gui/domain/poczta.nchp.ac.uk)).
* **Historical IP Bindings:** Historical resolution telemetry connects the infrastructure to IP addresses [134.122.102.122](https://www.virustotal.com/gui/ip-address/134.122.102.122) (DigitalOcean, recorded June 2020) and [79.170.44.101](https://www.virustotal.com/gui/ip-address/79.170.44.101) (Heart Internet / Webfusion, recorded December 2019).
* **Risk Level:** **LOW / BENIGN**. No active cyber threat campaign, malware host, command-and-control (C2) channel, or phishing landing page was detected within the provided dataset.

---

## II. Threat Actors and Campaigns

Based on current threat intelligence telemetry:
* **Identified Threat Actors:** None. No known Advanced Persistent Threat (APT) groups or cybercrime threat actors are currently linked to [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk) or its subdomains.
* **Identified Campaigns:** None. There is no evidence of active watering hole attacks, spear-phishing distribution campaigns, or credential harvesting operations leveraging this infrastructure.

### Strategic Risk Analysis
While no threat actor activity is observed, academic and training institution websites remain common targets for opportunistic threat actors seeking web hosting resources for payload staging, unauthorized email relays, or SEO poisoning. The presence of several mail-centric subdomains (e.g., [mail1.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail1.nchp.ac.uk), [mail11.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail11.nchp.ac.uk)) highlights a potential surface area that should be monitored for email spoofing or unauthorized open-relay utilization.

---

## III. Actionable Summary

### Prioritized Remediation & Defense Steps
1. **Email Security Posture Enforcement:** Ensure rigorous implementation of SPF (Sender Policy Framework), DKIM (DomainKeys Identified Mail), and DMARC (Domain-based Message Authentication, Reporting, and Conformance) policies across all email subdomains, particularly [mail.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail.nchp.ac.uk), [mta.nchp.ac.uk](https://www.virustotal.com/gui/domain/mta.nchp.ac.uk), and [smtps.nchp.ac.uk](https://www.virustotal.com/gui/domain/smtps.nchp.ac.uk), to prevent domain impersonation.
2. **Subdomain Attack Surface Management:** Audit dormant or legacy subdomains—such as [archive.nchp.ac.uk](https://www.virustotal.com/gui/domain/archive.nchp.ac.uk), [comune.nchp.ac.uk](https://www.virustotal.com/gui/domain/comune.nchp.ac.uk), [poczta.nchp.ac.uk](https://www.virustotal.com/gui/domain/poczta.nchp.ac.uk), and [www2.nchp.ac.uk](https://www.virustotal.com/gui/domain/www2.nchp.ac.uk)—to ensure DNS records do not point to decommissioned external hosting providers (subdomain takeover risk).
3. **Continuous Monitoring:** Maintain telemetry logging on historical IP bindings like [134.122.102.122](https://www.virustotal.com/gui/ip-address/134.122.102.122) and [79.170.44.101](https://www.virustotal.com/gui/ip-address/79.170.44.101) to detect unauthorized DNS modifications or hijacking.

### Proactive Threat Hunting YARA Rule
Because no malicious binaries were identified in the telemetry set, the following proactive hunting rule is generated to identify potential PHP web shells or malicious code injection attempts targeting content management systems on educational web servers.

```yara
rule Web_Server_Threat_Hunting_PHP_Webshell {
    meta:
        description = "Detects obfuscated PHP code execution patterns commonly deployed on compromised web platforms"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
    strings:
        $php_tag = "<?php" ascii
        $eval_b64 = "eval(base64_decode(" ascii lower
        $system_post = "system($_POST[" ascii lower
        $passthru_get = "passthru($_GET[" ascii lower
        $gz_inflate = "gzinflate(base64_decode(" ascii lower
    condition:
        $php_tag at 0 and (
            $eval_b64 or 
            $system_post or 
            $passthru_get or 
            $gz_inflate
        )
}
```

### Network Monitoring & Blocklist Candidates
*Note: The following entities are benign/historical domain and IP associations from the threat intelligence dataset. They are listed for monitoring, audit verification, and logging baseline purposes rather than active security blocking.*

* **Historical IP Resolutions (Audit Log Baseline):**
  * [134.122.102.122](https://www.virustotal.com/gui/ip-address/134.122.102.122) (Resolution date: 2020-06-01)
  * [79.170.44.101](https://www.virustotal.com/gui/ip-address/79.170.44.101) (Resolution date: 2019-12-05)

* **Discovered Subdomains for Attack Surface Auditing:**
  * [archive.nchp.ac.uk](https://www.virustotal.com/gui/domain/archive.nchp.ac.uk)
  * [mail11.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail11.nchp.ac.uk)
  * [srv.nchp.ac.uk](https://www.virustotal.com/gui/domain/srv.nchp.ac.uk)
  * [smtps.nchp.ac.uk](https://www.virustotal.com/gui/domain/smtps.nchp.ac.uk)
  * [comune.nchp.ac.uk](https://www.virustotal.com/gui/domain/comune.nchp.ac.uk)
  * [mailsrv.nchp.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.nchp.ac.uk)
  * [poczta.nchp.ac.uk](https://www.virustotal.com/gui/domain/poczta.nchp.ac.uk)
  * [l.nchp.ac.uk](https://www.virustotal.com/gui/domain/l.nchp.ac.uk)
  * [mail1.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail1.nchp.ac.uk)
  * [mail3.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail3.nchp.ac.uk)
  * [www2.nchp.ac.uk](https://www.virustotal.com/gui/domain/www2.nchp.ac.uk)
  * [mail.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail.nchp.ac.uk)
  * [mail9.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail9.nchp.ac.uk)
  * [mta.nchp.ac.uk](https://www.virustotal.com/gui/domain/mta.nchp.ac.uk)
  * [mail2.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail2.nchp.ac.uk)

---

## IV. Key Threats Identified

A breakdown of threat severity across all analyzed endpoints in the provided data set:

### Critical Severity Threats
* *No threats identified.*

### High Severity Threats
* *No threats identified.*

### Medium Severity Threats
* *No threats identified.*

### Low Severity Threats
* *No threats identified.*

Analysis reveals zero malicious file hashes, payloads, or active malware distribution links associated with [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk).

---

## V. Undetected / Benign Observations

The telemetry indicates that all evaluated resources associated with [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk) represent legitimate organizational web resources and infrastructure endpoints.

### Detailed Review of Verified Clean URLs
The following sampled URLs were reviewed across multi-engine security scanners (90+ vendor engines) and confirmed to be completely non-malicious:
* Main Site & Educational Content:
  * [https://nchp.ac.uk/](https://www.virustotal.com/gui/url/de5f49cd3016a26450448a4b6944a6f7b53a0feb23b24d5156305db19021f4be) *(0/95 vendor detections)*
  * [https://nchp.ac.uk/about/](https://www.virustotal.com/gui/url/92c4e276938a3ac96463491c49a5ff919e254c2695074fc5937f9ad77a4a8174) *(0/96 vendor detections)*
  * [https://nchp.ac.uk/about/accreditation/](https://www.virustotal.com/gui/url/760c0ac0c5223dbdc6cd50292a975f700aceb1862847b80083621551806427fc) *(0/95 vendor detections)*
* Course Portals & Pathway Resources:
  * [https://nchp.ac.uk/our-professional-pathways/ukcp-psychotherapeutic-counsellor-pathway/](https://www.virustotal.com/gui/url/255c81f19757e0f4fa78915f551c22015c50ea4555f9cd134c462eaafaeb7603) *(0/95 vendor detections)*
  * [https://nchp.ac.uk/courses-2/course-overview/](https://www.virustotal.com/gui/url/d8c3a69c32014df685555784928041ab76827d716cad68dd78471e94e72e870d) *(0/96 vendor detections)*
  * [https://nchp.ac.uk/courses-2/about-hypno-psychotherapy/](https://www.virustotal.com/gui/url/db5ecbc9eef5839cfd86feb8b72296f87d451608b1581434adf159223dd4f502) *(0/90 vendor detections)*
  * [https://nchp.ac.uk/courses-2/pathway-to-registered-hypnotherapist/hypno/](https://www.virustotal.com/gui/url/74b468d3d5c18e5dfa5b848565021b5c01839480274bb10ed187378c6d9406a0) *(0/90 vendor detections)*
  * [https://nchp.ac.uk/courses-2/course-dates-fees/](https://www.virustotal.com/gui/url/7172a78aa9d964ca9b3ec944ad943c99c718ca230133a87b2e86cb8f626b4e7d) *(0/93 vendor detections)*
* Continuing Professional Development (CPD) & Articles:
  * [https://nchp.ac.uk/cpd/hypnosis-for-fertility/](https://www.virustotal.com/gui/url/304fe88148a66813f8a167bdf21f7fccb84e764ae1b498475292e2c601fe4a0a) *(0/96 vendor detections)*
  * [https://nchp.ac.uk/cpd/3462-2/](https://www.virustotal.com/gui/url/f271fb4ab95bd844a7162d7ecd09ec34b917c705e3f374cbda9e4cb4e5b625a0) *(0/90 vendor detections)*
  * [https://nchp.ac.uk/cpd/working-with-anxiety/](https://www.virustotal.com/gui/url/d03cf1ea63d7af13e04d33083e9f1267df3d8100cd9398e24a998cecd7ab3b31) *(0/90 vendor detections)*
  * [https://nchp.ac.uk/the-oracle/limits-of-practice/](https://www.virustotal.com/gui/url/06ff3778e107b513f5de2e322e4d1760207a55488f9c794c00249ebb6912a55b) *(0/94 vendor detections)*
  * [https://nchp.ac.uk/the-oracle/1892-2/](https://www.virustotal.com/gui/url/7bb519207e96792c8021b80002b1402de36dfc014644a020eec46d34475cf435) *(0/96 vendor detections)*
  * [https://nchp.ac.uk/development-of-self-concept-our-first-five-years/](https://www.virustotal.com/gui/url/c1da0923f584650a8f1e8874940e0c8855fc9fa7ef4274f42666d4d47d3cb143) *(0/87 vendor detections)*
* Parameterized / Dynamic Queries:
  * [https://nchp.ac.uk/?fp=+h6KMK8jFGonXiLTeThlXa9Pd8JQAD09ruG42clwwILHl6yg2a41VdC2Az98cm4q15rMXOVrnI9n/J5M4oj7cg==&prvtof=AbbLB2SoNpfnzoixrg8sNOl088W3Qyz1wrv6Px058Q8=&poru=KQ6/XaWPVhqUlDV42Uu5+VKoZVZ2lDBZ7XGR5oGMYbF2y5PhZ54x1J5AYn3UAKW7KZ8dSVk4F5RVI/Yy99IJCw==](https://www.virustotal.com/gui/url/0334bec7c1b8c4499fd505a56dffda0f8822d6db2dcd093e3ddc8f664da2db44) *(0/98 vendor detections)* - Represents a standard parameterized request string used by search filters or web frameworks.

### Conclusion
The target domain [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk) is currently clean and exhibits no direct indicators of compromise (IoCs). Routine attack surface management and standard email security hygiene are recommended to maintain this posture.

---

## Target (DOMAIN): [nchp.ac.uk](https://www.virustotal.com/gui/domain/nchp.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://nchp.ac.uk/our-professional-pathways/ukcp-psychotherapeutic-counsellor-pathway/](https://www.virustotal.com/gui/url/255c81f19757e0f4fa78915f551c22015c50ea4555f9cd134c462eaafaeb7603) *(Verdict: 0/95 malicious)*
  - [https://nchp.ac.uk/](https://www.virustotal.com/gui/url/de5f49cd3016a26450448a4b6944a6f7b53a0feb23b24d5156305db19021f4be) *(Verdict: 0/95 malicious)*
  - [https://nchp.ac.uk/the-oracle/limits-of-practice/](https://www.virustotal.com/gui/url/06ff3778e107b513f5de2e322e4d1760207a55488f9c794c00249ebb6912a55b) *(Verdict: 0/94 malicious)*
  - [https://nchp.ac.uk/?fp=+h6KMK8jFGonXiLTeThlXa9Pd8JQAD09ruG42clwwILHl6yg2a41VdC2Az98cm4q15rMXOVrnI9n/J5M4oj7cg==&prvtof=AbbLB2SoNpfnzoixrg8sNOl088W3Qyz1wrv6Px058Q8=&poru=KQ6/XaWPVhqUlDV42Uu5+VKoZVZ2lDBZ7XGR5oGMYbF2y5PhZ54x1J5AYn3UAKW7KZ8dSVk4F5RVI/Yy99IJCw==](https://www.virustotal.com/gui/url/0334bec7c1b8c4499fd505a56dffda0f8822d6db2dcd093e3ddc8f664da2db44) *(Verdict: 0/98 malicious)*
  - [https://nchp.ac.uk/courses-2/course-overview/](https://www.virustotal.com/gui/url/d8c3a69c32014df685555784928041ab76827d716cad68dd78471e94e72e870d) *(Verdict: 0/96 malicious)*
  - [https://nchp.ac.uk/cpd/hypnosis-for-fertility/](https://www.virustotal.com/gui/url/304fe88148a66813f8a167bdf21f7fccb84e764ae1b498475292e2c601fe4a0a) *(Verdict: 0/96 malicious)*
  - [https://nchp.ac.uk/the-oracle/1892-2/](https://www.virustotal.com/gui/url/7bb519207e96792c8021b80002b1402de36dfc014644a020eec46d34475cf435) *(Verdict: 0/96 malicious)*
  - [https://nchp.ac.uk/about/](https://www.virustotal.com/gui/url/92c4e276938a3ac96463491c49a5ff919e254c2695074fc5937f9ad77a4a8174) *(Verdict: 0/96 malicious)*
  - [https://nchp.ac.uk/about/accreditation/](https://www.virustotal.com/gui/url/760c0ac0c5223dbdc6cd50292a975f700aceb1862847b80083621551806427fc) *(Verdict: 0/95 malicious)*
  - [https://nchp.ac.uk/cpd/3462-2/](https://www.virustotal.com/gui/url/f271fb4ab95bd844a7162d7ecd09ec34b917c705e3f374cbda9e4cb4e5b625a0) *(Verdict: 0/90 malicious)*
  - [https://nchp.ac.uk/courses-2/about-hypno-psychotherapy/](https://www.virustotal.com/gui/url/db5ecbc9eef5839cfd86feb8b72296f87d451608b1581434adf159223dd4f502) *(Verdict: 0/90 malicious)*
  - [https://nchp.ac.uk/cpd/working-with-anxiety/](https://www.virustotal.com/gui/url/d03cf1ea63d7af13e04d33083e9f1267df3d8100cd9398e24a998cecd7ab3b31) *(Verdict: 0/90 malicious)*
  - [https://nchp.ac.uk/courses-2/pathway-to-registered-hypnotherapist/hypno/](https://www.virustotal.com/gui/url/74b468d3d5c18e5dfa5b848565021b5c01839480274bb10ed187378c6d9406a0) *(Verdict: 0/90 malicious)*
  - [https://nchp.ac.uk/development-of-self-concept-our-first-five-years/](https://www.virustotal.com/gui/url/c1da0923f584650a8f1e8874940e0c8855fc9fa7ef4274f42666d4d47d3cb143) *(Verdict: 0/87 malicious)*
  - [https://nchp.ac.uk/courses-2/course-dates-fees/](https://www.virustotal.com/gui/url/7172a78aa9d964ca9b3ec944ad943c99c718ca230133a87b2e86cb8f626b4e7d) *(Verdict: 0/93 malicious)*
- **IP / Domain Resolutions**:
  - [134.122.102.122](https://www.virustotal.com/gui/ip-address/134.122.102.122) *(Date: 2020-06-01)*
  - [79.170.44.101](https://www.virustotal.com/gui/ip-address/79.170.44.101) *(Date: 2019-12-05)*
- **Subdomains**:
  - [archive.nchp.ac.uk](https://www.virustotal.com/gui/domain/archive.nchp.ac.uk)
  - [mail11.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail11.nchp.ac.uk)
  - [srv.nchp.ac.uk](https://www.virustotal.com/gui/domain/srv.nchp.ac.uk)
  - [smtps.nchp.ac.uk](https://www.virustotal.com/gui/domain/smtps.nchp.ac.uk)
  - [comune.nchp.ac.uk](https://www.virustotal.com/gui/domain/comune.nchp.ac.uk)
  - [mailsrv.nchp.ac.uk](https://www.virustotal.com/gui/domain/mailsrv.nchp.ac.uk)
  - [poczta.nchp.ac.uk](https://www.virustotal.com/gui/domain/poczta.nchp.ac.uk)
  - [l.nchp.ac.uk](https://www.virustotal.com/gui/domain/l.nchp.ac.uk)
  - [mail1.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail1.nchp.ac.uk)
  - [mail3.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail3.nchp.ac.uk)
  - [www2.nchp.ac.uk](https://www.virustotal.com/gui/domain/www2.nchp.ac.uk)
  - [mail.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail.nchp.ac.uk)
  - [mail9.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail9.nchp.ac.uk)
  - [mta.nchp.ac.uk](https://www.virustotal.com/gui/domain/mta.nchp.ac.uk)
  - [mail2.nchp.ac.uk](https://www.virustotal.com/gui/domain/mail2.nchp.ac.uk)
---