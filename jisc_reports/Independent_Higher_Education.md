# GTI Analysis Report
Generated on: 2026-07-31 13:10:32


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment of `ihe.ac.uk`

**Report Date:** July 31, 2026  
**Prepared By:** Senior Cyber Threat Intelligence Analyst  
**Target Entity:** Independent Higher Education (UK) Domain Infrastructure — [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk)

---

## I. Executive Summary

A comprehensive threat intelligence assessment was conducted on the domain [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk), representing the web infrastructure for Independent Higher Education in the United Kingdom. Aggregated telemetry from VirusTotal and Google Threat Intelligence (GTI) yields an **UNDETECTED** verdict with a **0/91** security vendor malicious detection ratio and a overall Threat Severity rating of **NONE**.

The domain is hosted behind Cloudflare's Anycast Content Delivery Network (CDN) and reverse proxy infrastructure, resolving to IP addresses [104.21.70.63](https://www.virustotal.com/gui/ip-address/104.21.70.63) and [172.67.220.171](https://www.virustotal.com/gui/ip-address/172.67.220.171). Evaluation of 15 associated endpoint URLs—including public policy documents, member directories, ticketing subdomains, and event portals—revealed zero malicious indicators across all security vendor engines. 

Current technical evidence demonstrates that [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) is currently clean, securely managed, and presents no active technical risk or operational threat to consumer or partner enterprise environments.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Analysis of the GTI telemetry reveals **no explicit Threat Actor attribution** tied to [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) or its linked sub-infrastructure. No Advanced Persistent Threat (APT) groups or cybercrime syndicates are currently observed utilizing or targeting this infrastructure for command-and-control (C2), malware distribution, or payload staging.

### Campaign Analysis
There are **no active or historical malicious campaigns** associated with [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) in the dataset. 

While academic domains (`.ac.uk`) are historically high-value targets for credential harvesting, spear-phishing, and subdomain takeover attempts by opportunistic threat actors seeking access to institutional networks, [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) shows no indication of compromise, abuse, or association with ongoing adversary operations.

---

## III. Actionable Summary

### Prioritized Remediation and Defensive Steps
Although the asset is clean, maintaining a zero-trust posture across organizational web assets requires continuous hygiene and proactive monitoring:

1. **Subdomain Hijacking Defense & DNS Monitoring**: Regularly audit DNS records for subdomains such as [conference.ihe.ac.uk](https://www.virustotal.com/gui/domain/conference.ihe.ac.uk), [tickets.ihe.ac.uk](https://www.virustotal.com/gui/domain/tickets.ihe.ac.uk), [community.ihe.ac.uk](https://www.virustotal.com/gui/domain/community.ihe.ac.uk), and [members.ihe.ac.uk](https://www.virustotal.com/gui/domain/members.ihe.ac.uk) to prevent dangling CNAME entries that could lead to subdomain takeover.
2. **Cloudflare WAF & Edge Security**: Ensure Web Application Firewall (WAF) policies remain enforced across IP endpoints [104.21.70.63](https://www.virustotal.com/gui/ip-address/104.21.70.63) and [172.67.220.171](https://www.virustotal.com/gui/ip-address/172.67.220.171) to mitigate potential Layer 7 DDoS and exploit attempts against content management systems (CMS).
3. **Public Document Verification**: Continuously verify file integrity and access permissions for hosted public PDF assets, such as [https://ihe.ac.uk/sites/default/files/uploads/document/IHE%20Awards%202024%20-%20categories%20and%20criteria.pdf](https://www.virustotal.com/gui/url/de5d6983b7219ef6d7f58a8d36764995c14ae39015c101d291f220afbd1875fd), ensuring malicious actors cannot overwrite media uploads with malicious payloads.

### Proactive YARA Detection Rule
To proactively monitor internal endpoints and email gateways for credential harvesting or phishing templates attempting to spoof [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) assets, deploy the following YARA rule:

```yara
rule Hunt_Academic_Spoof_IHE
{
    meta:
        description = "Detects potential phishing templates or documents spoofing IHE domain assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
    strings:
        $domain = "ihe.ac.uk" ascii wide nocase
        $sub_tickets = "tickets.ihe.ac.uk" ascii wide nocase
        $sub_members = "members.ihe.ac.uk" ascii wide nocase
        $phish_kw1 = "login credentials" ascii wide nocase
        $phish_kw2 = "verify your password" ascii wide nocase
    condition:
        any of ($domain, $sub_*) and any of ($phish_kw*)
}
```

### Network Blocklist Candidates
* **Malicious IPs:** None identified.
* **Malicious Domains:** None identified.
* **Operational Note:** IP addresses [104.21.70.63](https://www.virustotal.com/gui/ip-address/104.21.70.63) and [172.67.220.171](https://www.virustotal.com/gui/ip-address/172.67.220.171) belong to Cloudflare's shared infrastructure. **Do not place these IPs on network blocklists**, as doing so will block legitimate traffic to thousands of benign benign websites hosted on the Cloudflare network.

---

## IV. Key Threats Identified

A breakdown of threat severity levels based on the telemetry dataset for [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk):

| Severity Level | Threat Identification & Analysis |
| :--- | :--- |
| **CRITICAL** | **Zero threats identified.** No malicious binaries, executable payloads, or severe C2 links observed. |
| **HIGH** | **Zero threats identified.** No active ransomware, credential harvest portals, or exploit kits detected. |
| **MEDIUM** | **Zero threats identified.** No suspicious redirect chains or PUP/adware engines flagged. |
| **LOW** | **Zero threats identified.** No low-risk unwanted applications or security policy violations detected. |

---

## V. Undetected/Benign Observations

All components of the target domain submitted for analysis returned clean verdicts across vendor engines. Below is a detailed breakdown of the benign elements supporting [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk).

### 1. Subdomains Analyzed
The following subdomains are operational components of the organization's enterprise online infrastructure:
* [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) (Apex Domain)
* [www.ihe.ac.uk](https://www.virustotal.com/gui/domain/www.ihe.ac.uk) (Main Web Portal)
* [conference.ihe.ac.uk](https://www.virustotal.com/gui/domain/conference.ihe.ac.uk) (Event Subdomain)
* [tickets.ihe.ac.uk](https://www.virustotal.com/gui/domain/tickets.ihe.ac.uk) (Event & Ticketing Portal)
* [community.ihe.ac.uk](https://www.virustotal.com/gui/domain/community.ihe.ac.uk) (User Community Portal)
* [members.ihe.ac.uk](https://www.virustotal.com/gui/domain/members.ihe.ac.uk) (Member Access Portal)

### 2. Evaluated URLs
All 15 evaluated URLs returned 0 malicious detections across security providers:
* [https://ihe.ac.uk/](https://www.virustotal.com/gui/url/dbd1ac5b19c41678bea51d6dcf4f983adab9ec2055bec92385c88d7aee560191) *(0/92 malicious engines)*
* [http://www.ihe.ac.uk/](https://www.virustotal.com/gui/url/b9fe1eb5da329729e6085bfdad9613619b26959dcab3c17a2399dfdddfd5d575) *(0/92 malicious engines)*
* [http://ihe.ac.uk/](https://www.virustotal.com/gui/url/f8a7259a0fa5ec0127a3b0dcbd8d9e891b94f631d066c46f42dfe1a0a389ef6e) *(0/97 malicious engines)*
* [https://tickets.ihe.ac.uk/](https://www.virustotal.com/gui/url/d7ed2f62c0bb067a2318d48896c703efa8a721778fcf101e094b5931bd3167a8) *(0/94 malicious engines)*
* [https://ihe.ac.uk/our-members](https://www.virustotal.com/gui/url/d7cbef3fc285f934ca230550adf6d9a9b502a7fbac25cdd6cb97429c48b927ea) *(0/94 malicious engines)*
* [https://ihe.ac.uk/our-members/futureworks](https://www.virustotal.com/gui/url/369493715d115ed5594bdee198c02df4d058f8c0008b4b1cb1b2282730b7bc70) *(0/94 malicious engines)*
* [https://ihe.ac.uk/our-members/london-professional-training-college](https://www.virustotal.com/gui/url/3411dcd68ad7550634d2e827bea1b389a010ff463947d486c1f7cb3a0df09526) *(0/95 malicious engines)*
* [https://ihe.ac.uk/events](https://www.virustotal.com/gui/url/bb3634476dd91f983ec9fe0c09056a98c317be24e1f157cf42dafcf6ca1e6f19) *(0/95 malicious engines)*
* [https://ihe.ac.uk/events/digital-education-forum-0](https://www.virustotal.com/gui/url/c73140171c98d84edfe1171cbf34a2bde9d6559d72c341abe14e3ac733feab5e) *(0/95 malicious engines)*
* [https://ihe.ac.uk/360](https://www.virustotal.com/gui/url/e86b794184c9b82c61a98ea3209aa9fd3d3e5f9e76a0feb336751d62d92145f9) *(0/97 malicious engines)*
* [https://ihe.ac.uk/390](https://www.virustotal.com/gui/url/5b9b24564d337d076d5c1b1a3245d21556bacb1f9272a87982ceee8022ade920) *(0/96 malicious engines)*
* [https://ihe.ac.uk/latest/publications/academic-partnerships-working-paper-definitions-and-early-data](https://www.virustotal.com/gui/url/a23fdc214706a2b78b76366fb308b541fd7cdfd8cd308abc87f00fe579630eaa) *(0/96 malicious engines)*
* [https://ihe.ac.uk/latest/publications/academic-partnerships-uk-final-report](https://www.virustotal.com/gui/url/77c0379eb0901e53b7170a9e5cdaebeeba0656d4c7cad8ff7f1ec19f202832ec) *(0/97 malicious engines)*
* [https://ihe.ac.uk/latest/policy-and-insights/future-proofing-student-experience-compassionate-communication-higher](https://www.virustotal.com/gui/url/49b1350aba238b0586013e6fd66b2b09a82c47ab0cd158dd050f7ecc535bddaa) *(0/98 malicious engines)*
* [https://ihe.ac.uk/sites/default/files/uploads/document/IHE%20Awards%202024%20-%20categories%20and%20criteria.pdf](https://www.virustotal.com/gui/url/de5d6983b7219ef6d7f58a8d36764995c14ae39015c101d291f220afbd1875fd) *(0/97 malicious engines)*

### 3. IP Infrastructure Resolutions
The domain resolves to Cloudflare network infrastructure (recorded 2022-10-15):
* [104.21.70.63](https://www.virustotal.com/gui/ip-address/104.21.70.63)
* [172.67.220.171](https://www.virustotal.com/gui/ip-address/172.67.220.171)

**Conclusion:** The infrastructure of [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk) is currently clean and exhibits no active compromise or risk posture. Normal operations may proceed without security restrictions.

---

## Target (DOMAIN): [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ihe.ac.uk/](https://www.virustotal.com/gui/url/dbd1ac5b19c41678bea51d6dcf4f983adab9ec2055bec92385c88d7aee560191) *(Verdict: 0/92 malicious)*
  - [http://www.ihe.ac.uk/](https://www.virustotal.com/gui/url/b9fe1eb5da329729e6085bfdad9613619b26959dcab3c17a2399dfdddfd5d575) *(Verdict: 0/92 malicious)*
  - [https://tickets.ihe.ac.uk/](https://www.virustotal.com/gui/url/d7ed2f62c0bb067a2318d48896c703efa8a721778fcf101e094b5931bd3167a8) *(Verdict: 0/94 malicious)*
  - [https://ihe.ac.uk/our-members](https://www.virustotal.com/gui/url/d7cbef3fc285f934ca230550adf6d9a9b502a7fbac25cdd6cb97429c48b927ea) *(Verdict: 0/94 malicious)*
  - [https://ihe.ac.uk/latest/policy-and-insights/future-proofing-student-experience-compassionate-communication-higher](https://www.virustotal.com/gui/url/49b1350aba238b0586013e6fd66b2b09a82c47ab0cd158dd050f7ecc535bddaa) *(Verdict: 0/98 malicious)*
  - [https://ihe.ac.uk/latest/publications/academic-partnerships-uk-final-report](https://www.virustotal.com/gui/url/77c0379eb0901e53b7170a9e5cdaebeeba0656d4c7cad8ff7f1ec19f202832ec) *(Verdict: 0/97 malicious)*
  - [http://ihe.ac.uk/](https://www.virustotal.com/gui/url/f8a7259a0fa5ec0127a3b0dcbd8d9e891b94f631d066c46f42dfe1a0a389ef6e) *(Verdict: 0/97 malicious)*
  - [https://ihe.ac.uk/sites/default/files/uploads/document/IHE%20Awards%202024%20-%20categories%20and%20criteria.pdf](https://www.virustotal.com/gui/url/de5d6983b7219ef6d7f58a8d36764995c14ae39015c101d291f220afbd1875fd) *(Verdict: 0/97 malicious)*
  - [https://ihe.ac.uk/360](https://www.virustotal.com/gui/url/e86b794184c9b82c61a98ea3209aa9fd3d3e5f9e76a0feb336751d62d92145f9) *(Verdict: 0/97 malicious)*
  - [https://ihe.ac.uk/390](https://www.virustotal.com/gui/url/5b9b24564d337d076d5c1b1a3245d21556bacb1f9272a87982ceee8022ade920) *(Verdict: 0/96 malicious)*
  - [https://ihe.ac.uk/latest/publications/academic-partnerships-working-paper-definitions-and-early-data](https://www.virustotal.com/gui/url/a23fdc214706a2b78b76366fb308b541fd7cdfd8cd308abc87f00fe579630eaa) *(Verdict: 0/96 malicious)*
  - [https://ihe.ac.uk/our-members/futureworks](https://www.virustotal.com/gui/url/369493715d115ed5594bdee198c02df4d058f8c0008b4b1cb1b2282730b7bc70) *(Verdict: 0/94 malicious)*
  - [https://ihe.ac.uk/our-members/london-professional-training-college](https://www.virustotal.com/gui/url/3411dcd68ad7550634d2e827bea1b389a010ff463947d486c1f7cb3a0df09526) *(Verdict: 0/95 malicious)*
  - [https://ihe.ac.uk/events](https://www.virustotal.com/gui/url/bb3634476dd91f983ec9fe0c09056a98c317be24e1f157cf42dafcf6ca1e6f19) *(Verdict: 0/95 malicious)*
  - [https://ihe.ac.uk/events/digital-education-forum-0](https://www.virustotal.com/gui/url/c73140171c98d84edfe1171cbf34a2bde9d6559d72c341abe14e3ac733feab5e) *(Verdict: 0/95 malicious)*
- **IP / Domain Resolutions**:
  - [104.21.70.63](https://www.virustotal.com/gui/ip-address/104.21.70.63) *(Date: 2022-10-15)*
  - [172.67.220.171](https://www.virustotal.com/gui/ip-address/172.67.220.171) *(Date: 2022-10-15)*
- **Subdomains**:
  - [conference.ihe.ac.uk](https://www.virustotal.com/gui/domain/conference.ihe.ac.uk)
  - [tickets.ihe.ac.uk](https://www.virustotal.com/gui/domain/tickets.ihe.ac.uk)
  - [community.ihe.ac.uk](https://www.virustotal.com/gui/domain/community.ihe.ac.uk)
  - [members.ihe.ac.uk](https://www.virustotal.com/gui/domain/members.ihe.ac.uk)
  - [ihe.ac.uk](https://www.virustotal.com/gui/domain/ihe.ac.uk)
  - [www.ihe.ac.uk](https://www.virustotal.com/gui/domain/www.ihe.ac.uk)
---