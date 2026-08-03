# GTI Analysis Report
Generated on: 2026-07-31 12:58:31


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Infrastructure Analysis

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted across four primary target domains associated with UK higher education institutions: [colc.ac.uk](https://www.virustotal.com/gui/domain/colc.ac.uk), [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk), [shared-ed.ac.uk](https://www.virustotal.com/gui/domain/shared-ed.ac.uk), and [shared-es.ac.uk](https://www.virustotal.com/gui/domain/shared-es.ac.uk). 

While all four apex domains present benign vendor detection scores (0/91 security vendors flagging them as malicious), detailed telemetry analysis reveals significant operational security risks. Specifically, [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk) is actively linked to a high-risk malicious payload, [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484), which exhibits a critical detection ratio of **54/74 vendor flags**.

Cross-infrastructure mapping indicates shared IP hosting environments across these educational entities. Historical and current resolutions bind these target domains via shared network infrastructure, notably IP addresses [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) and [40.69.72.230](https://www.virustotal.com/gui/ip-address/40.69.72.230). The connection between legitimate academic infrastructure and high-confidence malware indicates potential web application compromise, legitimate service abuse, or C2 (Command and Control) traffic masquerading as benign academic web requests.

---

## II. Threat Actors and Campaigns

While no specific named Threat Actor group or formally tracked Campaign is explicitly assigned within the raw engine telemetry, the technical profile of [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484) points to targeted infrastructure abuse commonly seen in modern cybercrime and initial access campaigns.

### Key Tactical Observations & TTPs:
* **Infrastructure Compromise & Weaponization:** Attackers frequently compromise legitimate higher education domains like [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk) to host malicious payloads or act as proxy points. Educational domains typically possess high reputation scores, allowing malware communication to bypass perimeter firewalls and secure web gateways (SWGs).
* **Network Blending:** By generating network communications to legitimate subdomains (such as [learn.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/learn.liv-coll.ac.uk) or [staffdesktop.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/staffdesktop.liv-coll.ac.uk)), adversaries obfuscate command-and-control operations within legitimate corporate and student traffic.
* **Payload Characteristics:** The high detection rate (54/74) for [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484) indicates a widely recognized malicious executable, likely functioning as a loader, trojan, or stealer designed to extract credentials from academic and administrative users.

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Host Isolation and Eradication:** Search endpoint telemetry (EDR/XDR) for any execution instances of [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484). Immediately isolate impacted hosts and execute endpoint triage.
2. **Web Server & Application Audit:** Perform an immediate security review of [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk) and its subdomains—specifically web content directories and upload portals (e.g., WordPress upload paths observed in benign queries)—to eliminate web shells or unauthenticated upload endpoints.
3. **Network Boundary Controls:** Deploy blocklists for high-risk IPs associated with past or current malware communications. Monitor egress connections to related educational IP infrastructure for anomalous HTTP/HTTPS POST payloads.

### Detection Rule (YARA Syntax)

The following draft YARA rule is created to detect instances of the identified malicious binary on endpoints and file shares:

```yara
rule Malware_Win_Avalon3_Payload {
    meta:
        description = "Detects malicious avalon3.exe binary observed communicating with compromised infrastructure"
        author = "Senior Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "HIGH"
        sample_hash = "bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484"
    strings:
        $mz = { 4D 5A }
        $s1 = "avalon3.exe" ascii wide NOCASE
    condition:
        $mz at 0 and $s1
}
```

### Network Blocklist Candidates

#### File Indicators (IOCs)
* SHA-256 / Binary Link: [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484)

#### Network Indicators (IP Addresses & Domains)
* **IP Address:** [212.219.22.12](https://www.virustotal.com/gui/ip-address/212.219.22.12)
* **IP Address:** [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105)
* **IP Address:** [148.252.248.97](https://www.virustotal.com/gui/ip-address/148.252.248.97)
* **IP Address:** [148.252.214.150](https://www.virustotal.com/gui/ip-address/148.252.214.150)
* **IP Address:** [40.69.72.230](https://www.virustotal.com/gui/ip-address/40.69.72.230)
* **IP Address:** [195.195.209.3](https://www.virustotal.com/gui/ip-address/195.195.209.3)
* **IP Address:** [195.195.205.3](https://www.virustotal.com/gui/ip-address/195.195.205.3)

---

## IV. Key Threats Identified

### High Severity Threats

#### 1. Executable Payload: [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484)
* **Detection Score:** 54/74 Security Vendors
* **Threat Classification:** Critical / High-Risk Executable Malware
* **Impact Analysis:** This executable shows active network communication dependencies involving [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk). The overwhelming vendor consensus confirms that this file is malicious. Execution on an enterprise network could lead to unauthorized local access, privilege escalation, persistent backdoor creation, and credential theft across connected academic networks.

### Medium Severity Threats

#### 1. Network Vulnerability / Infrastructure Abuse: [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk)
* **Verdict Score:** 0/91 Security Vendors (Domain Level)
* **Threat Classification:** Medium Risk / Abused Educational Infrastructure
* **Impact Analysis:** Although the apex domain remains unflagged by public threat lists, its direct communication relationship with [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484) presents an elevated operational risk. Attackers are likely leveraging the domain's legacy servers, subdomains, or unpatched web platforms for malicious communication relays.

---

## V. Undetected/Benign Observations

Multiple target domains, associated subdomains, and web URLs analyzed during this assessment returned completely benign or undetected verdicts across security vendor engines:

### Undetected Target Domains
* [colc.ac.uk](https://www.virustotal.com/gui/domain/colc.ac.uk) *(Verdict: 0/91)* – Resolves to [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) and contains the subdomain [autodiscover.colc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.colc.ac.uk).
* [shared-ed.ac.uk](https://www.virustotal.com/gui/domain/shared-ed.ac.uk) *(Verdict: 0/91)* – Shares infrastructure with [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) and [40.69.72.230](https://www.virustotal.com/gui/ip-address/40.69.72.230). Associated subdomains include [cpd.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/cpd.shared-ed.ac.uk), [sip.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/sip.shared-ed.ac.uk), [enterpriseenrollment.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.shared-ed.ac.uk), [portal.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/portal.shared-ed.ac.uk), [webinars.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/webinars.shared-ed.ac.uk), [www.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/www.shared-ed.ac.uk), and [mail.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/mail.shared-ed.ac.uk).
* [shared-es.ac.uk](https://www.virustotal.com/gui/domain/shared-es.ac.uk) *(Verdict: 0/91)* – Fully undetected apex educational domain.

### Verified Benign Web Endpoints & Subdomains
The following associated web resources and educational portals were queried and confirmed clean (0 detections across 90+ vendors):
* **Main & Learning Portals:** [https://liv-coll.ac.uk/](https://www.virustotal.com/gui/url/838557813889e45c900b07a711f4100353b75fb90812eddef0e7c7a2b63f76c2), [https://www.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/8f1c41e100caa3e5ba89803dcdaae1a9821edac3619d83bfa64674ef62d98763), [http://learn.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/46684a5f1717de577c756ff4821d0ff83d4fba0e393e3de713de4e7b4bb6a8fc), [https://learn.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/e500d32d1c8c1463f5774b1d9d929a028d85b716494c20fac2ebdff5bac23bbf), and [https://apply.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/d32991a6c08310e2561825cc92f31e2e6575c95d65bdfd069b5b2817815e2b15).
* **Course & Administrative Resources:** [https://liv-coll.ac.uk/about-us/ofsted-report](https://www.virustotal.com/gui/url/b39f6ef7e2ce38b50674ddfe068ed0e22cae747fe7d80cc520d59b5ea467e109), [http://liv-coll.ac.uk/course-search](https://www.virustotal.com/gui/url/121ede0d1796bfb2b421ee855a37e327f47057dbfc9ec3cca6c2496ccb7cab61), [https://liv-coll.ac.uk/course-areas/health-and-social-care](https://www.virustotal.com/gui/url/62585de8923358d19c99dd0cecdc84a63285e90e684c12b7ddccddfbb22c8fda), [https://liv-coll.ac.uk/college-life/our-campuses/the-arts-centre](https://www.virustotal.com/gui/url/242daace2968fa6e914c4aba87c923e8f2038bd2aa2fc26895b236e4790d9708), [https://liv-coll.ac.uk/support-at-college/wellbeing](https://www.virustotal.com/gui/url/768f257f969057494e3eef52f5f09b994c732677bbb4bb7fdcee39b0d01fc406), [https://business.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/3135db42955c4441b6724a2dabe0874c1912e9fb853e31c0d0672359d08e9920), [https://liv-coll.ac.uk/course-areas/construction-building](https://www.virustotal.com/gui/url/3085a0a4906beb701868b70c84f88fd5a858a5092736e483829e742a0eaae92d), [http://shared-ed.ac.uk/](https://www.virustotal.com/gui/url/88c8baf6cf3e9096e4f6c4c773f84283445e48fab2516a696d9c6787b1030a7c), and policy document [https://liv-coll.ac.uk/wp-content/uploads/2024/06/021-HE-Fitness-to-Study-Policy-and-Procedure-23-24-1.pdf](https://www.virustotal.com/gui/url/a41d7ea6f9cb54e784368b6c630fa1764f22fd98658d4fce5a23ff0d7ad66799).
* **Marketing & Tracking URLs:** [https://liv-coll.ac.uk/college-life/open-days-events/open-event-vauxhall-road-feb-2026\u0026ct=ga\u0026cd=CAEYACoUMTM3NTg2NzQzNDY0MTk5OTE0NTAyHDk4NmU2NDY2Y2UxMTZhZDg6Y28udWs6ZW46R0I\u0026usg=AOvVaw22J6VEoIWmhBzlymbUqh01](https://www.virustotal.com/gui/url/13c62df04cff21091a6961b87267e1fab03a9d1ae5c3fb9870e895f376637349) and [https://liv-coll.ac.uk/?utm_medium=audio&utm_source=spotify&utm_campaign=imhere](https://www.virustotal.com/gui/url/c621f32e3873fb9758d653d43dd5f3429b5b5b95b2b99099bbe63d4eefb6435d).
* **Infrastructure Subdomains:** Valid enterprise infrastructure components including [public.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/public.liv-coll.ac.uk), [staffdesktop.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/staffdesktop.liv-coll.ac.uk), [business.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/business.liv-coll.ac.uk), [learn.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/learn.liv-coll.ac.uk), [enterpriseenrollment.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.liv-coll.ac.uk), [mailserver.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/mailserver.liv-coll.ac.uk), [cpd2.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/cpd2.liv-coll.ac.uk), [dialect.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/dialect.liv-coll.ac.uk), [desktop.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/desktop.liv-coll.ac.uk), [lync.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/lync.liv-coll.ac.uk), [smtp.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/smtp.liv-coll.ac.uk), [mail.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/mail.liv-coll.ac.uk), [jobs.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/jobs.liv-coll.ac.uk), and [careers.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/careers.liv-coll.ac.uk).

**Analytical Insight:** The clean status of these endpoints confirms that the institutional web presence is predominantly legitimate. However, threat actors leverage the implicit trust of these clean URLs to bypass perimeter filters when communicating with malicious payloads like [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484). Continuous monitoring of all subdomains and shared hosting nodes remains essential.

---

## Target (DOMAIN): [colc.ac.uk](https://www.virustotal.com/gui/domain/colc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2020-11-29)*
- **Subdomains**:
  - [autodiscover.colc.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.colc.ac.uk)
---
## Target (DOMAIN): [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://liv-coll.ac.uk/](https://www.virustotal.com/gui/url/838557813889e45c900b07a711f4100353b75fb90812eddef0e7c7a2b63f76c2) *(Verdict: 0/92 malicious)*
  - [https://liv-coll.ac.uk/about-us/ofsted-report](https://www.virustotal.com/gui/url/b39f6ef7e2ce38b50674ddfe068ed0e22cae747fe7d80cc520d59b5ea467e109) *(Verdict: 0/92 malicious)*
  - [http://liv-coll.ac.uk/course-search](https://www.virustotal.com/gui/url/121ede0d1796bfb2b421ee855a37e327f47057dbfc9ec3cca6c2496ccb7cab61) *(Verdict: 0/92 malicious)*
  - [http://learn.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/46684a5f1717de577c756ff4821d0ff83d4fba0e393e3de713de4e7b4bb6a8fc) *(Verdict: 0/91 malicious)*
  - [https://liv-coll.ac.uk/course-areas/health-and-social-care](https://www.virustotal.com/gui/url/62585de8923358d19c99dd0cecdc84a63285e90e684c12b7ddccddfbb22c8fda) *(Verdict: 0/93 malicious)*
  - [https://learn.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/e500d32d1c8c1463f5774b1d9d929a028d85b716494c20fac2ebdff5bac23bbf) *(Verdict: 0/91 malicious)*
  - [https://apply.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/d32991a6c08310e2561825cc92f31e2e6575c95d65bdfd069b5b2817815e2b15) *(Verdict: 0/92 malicious)*
  - [https://liv-coll.ac.uk/college-life/our-campuses/the-arts-centre](https://www.virustotal.com/gui/url/242daace2968fa6e914c4aba87c923e8f2038bd2aa2fc26895b236e4790d9708) *(Verdict: 0/95 malicious)*
  - [https://liv-coll.ac.uk/support-at-college/wellbeing](https://www.virustotal.com/gui/url/768f257f969057494e3eef52f5f09b994c732677bbb4bb7fdcee39b0d01fc406) *(Verdict: 0/95 malicious)*
  - [https://business.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/3135db42955c4441b6724a2dabe0874c1912e9fb853e31c0d0672359d08e9920) *(Verdict: 0/95 malicious)*
  - [https://liv-coll.ac.uk/wp-content/uploads/2024/06/021-HE-Fitness-to-Study-Policy-and-Procedure-23-24-1.pdf](https://www.virustotal.com/gui/url/a41d7ea6f9cb54e784368b6c630fa1764f22fd98658d4fce5a23ff0d7ad66799) *(Verdict: 0/94 malicious)*
  - [https://www.liv-coll.ac.uk/](https://www.virustotal.com/gui/url/8f1c41e100caa3e5ba89803dcdaae1a9821edac3619d83bfa64674ef62d98763) *(Verdict: 0/92 malicious)*
  - [https://liv-coll.ac.uk/course-areas/construction-building](https://www.virustotal.com/gui/url/3085a0a4906beb701868b70c84f88fd5a858a5092736e483829e742a0eaae92d) *(Verdict: 0/94 malicious)*
  - [https://liv-coll.ac.uk/college-life/open-days-events/open-event-vauxhall-road-feb-2026\u0026ct=ga\u0026cd=CAEYACoUMTM3NTg2NzQzNDY0MTk5OTE0NTAyHDk4NmU2NDY2Y2UxMTZhZDg6Y28udWs6ZW46R0I\u0026usg=AOvVaw22J6VEoIWmhBzlymbUqh01](https://www.virustotal.com/gui/url/13c62df04cff21091a6961b87267e1fab03a9d1ae5c3fb9870e895f376637349) *(Verdict: 0/97 malicious)*
  - [https://liv-coll.ac.uk/?utm_medium=audio&utm_source=spotify&utm_campaign=imhere](https://www.virustotal.com/gui/url/c621f32e3873fb9758d653d43dd5f3429b5b5b95b2b99099bbe63d4eefb6435d) *(Verdict: 0/98 malicious)*
- **Communicating Malicious Files**:
  - [avalon3.exe (bc3e48d0a943...)](https://www.virustotal.com/gui/file/bc3e48d0a94374bd4fe15089bac71648882016585f601fbc12408eaecb2f1484) *(Verdict: 54/74 malicious)*
- **IP / Domain Resolutions**:
  - [212.219.22.12](https://www.virustotal.com/gui/ip-address/212.219.22.12) *(Date: 2024-04-26)*
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2019-12-03)*
  - [148.252.248.97](https://www.virustotal.com/gui/ip-address/148.252.248.97) *(Date: 2019-07-22)*
  - [148.252.214.150](https://www.virustotal.com/gui/ip-address/148.252.214.150) *(Date: 2018-10-04)*
  - [40.69.72.230](https://www.virustotal.com/gui/ip-address/40.69.72.230) *(Date: 2017-01-21)*
  - [195.195.209.3](https://www.virustotal.com/gui/ip-address/195.195.209.3) *(Date: 2016-01-17)*
  - [195.195.205.3](https://www.virustotal.com/gui/ip-address/195.195.205.3) *(Date: 2014-07-16)*
- **Subdomains**:
  - [liv-coll.ac.uk](https://www.virustotal.com/gui/domain/liv-coll.ac.uk)
  - [public.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/public.liv-coll.ac.uk)
  - [staffdesktop.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/staffdesktop.liv-coll.ac.uk)
  - [business.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/business.liv-coll.ac.uk)
  - [learn.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/learn.liv-coll.ac.uk)
  - [enterpriseenrollment.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.liv-coll.ac.uk)
  - [mailserver.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/mailserver.liv-coll.ac.uk)
  - [cpd2.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/cpd2.liv-coll.ac.uk)
  - [dialect.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/dialect.liv-coll.ac.uk)
  - [desktop.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/desktop.liv-coll.ac.uk)
  - [lync.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/lync.liv-coll.ac.uk)
  - [smtp.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/smtp.liv-coll.ac.uk)
  - [mail.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/mail.liv-coll.ac.uk)
  - [jobs.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/jobs.liv-coll.ac.uk)
  - [careers.liv-coll.ac.uk](https://www.virustotal.com/gui/domain/careers.liv-coll.ac.uk)
---
## Target (DOMAIN): [shared-ed.ac.uk](https://www.virustotal.com/gui/domain/shared-ed.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://shared-ed.ac.uk/](https://www.virustotal.com/gui/url/88c8baf6cf3e9096e4f6c4c773f84283445e48fab2516a696d9c6787b1030a7c) *(Verdict: 0/71 malicious)*
- **IP / Domain Resolutions**:
  - [213.171.195.105](https://www.virustotal.com/gui/ip-address/213.171.195.105) *(Date: 2019-11-30)*
  - [40.69.72.230](https://www.virustotal.com/gui/ip-address/40.69.72.230) *(Date: 2019-07-04)*
- **Subdomains**:
  - [cpd.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/cpd.shared-ed.ac.uk)
  - [sip.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/sip.shared-ed.ac.uk)
  - [enterpriseenrollment.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/enterpriseenrollment.shared-ed.ac.uk)
  - [portal.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/portal.shared-ed.ac.uk)
  - [webinars.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/webinars.shared-ed.ac.uk)
  - [www.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/www.shared-ed.ac.uk)
  - [mail.shared-ed.ac.uk](https://www.virustotal.com/gui/domain/mail.shared-ed.ac.uk)
---
## Target (DOMAIN): [shared-es.ac.uk](https://www.virustotal.com/gui/domain/shared-es.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---