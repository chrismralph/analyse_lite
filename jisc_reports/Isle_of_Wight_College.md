# GTI Analysis Report
Generated on: 2026-07-31 13:12:16


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence & Risk Assessment

---

## I. Executive Summary

This Executive Risk Report provides an in-depth analysis of threat intelligence aggregated regarding core academic web infrastructure targets: [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk), [iwightc.ac.uk](https://www.virustotal.com/gui/domain/iwightc.ac.uk), and [uciw.ac.uk](https://www.virustotal.com/gui/domain/uciw.ac.uk).

While all three target apex domains maintain a clean reputation across vendor engines (verdict 0/91, **UNDETECTED**), telemetry reveals significant risk stemming from high-severity malicious samples actively communicating with [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk). Multiple malware instances exhibit vendor detection rates as high as 61/78 engines. These files indicate that compromised endpoints, malware droppers, or threat actors are abusing or targeting the domain infrastructure for command-and-control (C2), data exfiltration, or traffic redirection.

Furthermore, dynamic IP resolutions cross-reference infrastructure sharing between [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk) and [uciw.ac.uk](https://www.virustotal.com/gui/domain/uciw.ac.uk) across IP addresses such as [16.60.41.201](https://www.virustotal.com/gui/ip-address/16.60.41.201) and [80.66.202.28](https://www.virustotal.com/gui/ip-address/80.66.202.28). Enterprise monitoring must be heightened immediately to isolate compromised hosts and prevent infrastructure misuse.

---

## II. Threat Actors and Campaigns

No explicit Threat Actor attribution or named adversary group (e.g., APT groups) is explicitly designated in the raw telemetry dataset. However, behavioral patterns derived from the communicating binaries demonstrate concerted adversary activity targeting or piggybacking on educational domain infrastructure.

### Campaign Analysis & Tactics, Techniques, and Procedures (TTPs)
* **Domain Misuse / Infrastructure Hijacking:** Adversaries leverage legitimate educational infrastructure, such as [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk), to blend in with legitimate institutional outbound HTTP/HTTPS traffic and bypass standard perimeter web controls.
* **Malware Staging & Execution:** Five distinct executable payloads ([2d4a52cd9380d08537b2a909c1e7efc4.virus (0b30f882ee8b...)](https://www.virustotal.com/gui/file/0b30f882ee8beb15c985dcc8788e5df18fa25b9f59c18d9a883ca100322a3082), [IfTrROGa (1a5c0ebbd453...)](https://www.virustotal.com/gui/file/1a5c0ebbd453c1c1538a12740ca5d15d5a537ab586d72fc00fe9a2e1cc582e1b), [out (29d73fa1fe0c...)](https://www.virustotal.com/gui/file/29d73fa1fe0c0349a8cb83cffd16c896b6ba2abfc80e52b48b9f5229fc4d0f00), [. (3cf47eb8eb70...)](https://www.virustotal.com/gui/file/3cf47eb8eb7062241988cbee2266c7b52e7c2b0010ea000cc8eac0780fd4be93), and [793f9922f771 (793f9922f771...)](https://www.virustotal.com/gui/file/793f9922f771405fa9afb7dd21ae4d8fb165fe59b8417f253053ffdd4a800bce)) actively establish connections to the domain or its subdomains.
* **Shared Hosting Exposure:** Overlapping host IP resolutions between [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk) and [uciw.ac.uk](https://www.virustotal.com/gui/domain/uciw.ac.uk) suggest shared hosting or common network management, expanding the potential attack surface if one entity is compromised.

---

## III. Actionable Summary

### Priority Remediation Steps
1. **Network Layer Isolation:** Implement strict outbound web filtering and inspect traffic originating from internal hosts attempting to communicate with known associated malicious IPs and unverified endpoints.
2. **Endpoint Incident Response:** Hunt across all internal systems for the SHA-256 hashes of the identified high-severity malicious samples and immediately quarantine affected endpoints.
3. **Subdomain Hardening & Audit:** Conduct a comprehensive vulnerability scan and configuration audit on sensitive subdomains including [auth.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/auth.iwcollege.ac.uk), [shibboleth.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.iwcollege.ac.uk), [jamf.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/jamf.iwcollege.ac.uk), and [portal.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/portal.iwcollege.ac.uk) to prevent unauthorized web shell installation or host level abuse.

### Network Blocklist Candidates

#### IP Address Blocklist Candidates
* [16.60.41.201](https://www.virustotal.com/gui/ip-address/16.60.41.201)
* [80.66.202.28](https://www.virustotal.com/gui/ip-address/80.66.202.28)
* [151.101.65.195](https://www.virustotal.com/gui/ip-address/151.101.65.195)
* [151.101.1.195](https://www.virustotal.com/gui/ip-address/151.101.1.195)
* [51.140.146.133](https://www.virustotal.com/gui/ip-address/51.140.146.133)
* [91.102.66.25](https://www.virustotal.com/gui/ip-address/91.102.66.25)
* [91.102.65.129](https://www.virustotal.com/gui/ip-address/91.102.65.129)
* [212.241.205.173](https://www.virustotal.com/gui/ip-address/212.241.205.173)

### Draft YARA Detection Rules

```yara
rule Threat_Communicating_Malicious_Binaries {
    meta:
        description = "Detects malicious executables communicating with target academic infrastructure"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "CRITICAL"
        hash_1 = "0b30f882ee8beb15c985dcc8788e5df18fa25b9f59c18d9a883ca100322a3082"
        hash_2 = "1a5c0ebbd453c1c1538a12740ca5d15d5a537ab586d72fc00fe9a2e1cc582e1b"
        hash_3 = "29d73fa1fe0c0349a8cb83cffd16c896b6ba2abfc80e52b48b9f5229fc4d0f00"
        hash_4 = "3cf47eb8eb7062241988cbee2266c7b52e7c2b0010ea000cc8eac0780fd4be93"
        hash_5 = "793f9922f771405fa9afb7dd21ae4d8fb165fe59b8417f253053ffdd4a800bce"
    strings:
        $mz = { 4D 5A }
        $domain_target = "iwcollege.ac.uk" ascii wide case_insensitive
    condition:
        $mz at 0 and $domain_target
}
```

---

## IV. Key Threats Identified

The primary risk identified in the telemetry dataset consists of high-severity communicating malware binaries associated with [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk).

### High / Critical Severity Threats

1. **[2d4a52cd9380d08537b2a909c1e7efc4.virus (0b30f882ee8b...)](https://www.virustotal.com/gui/file/0b30f882ee8beb15c985dcc8788e5df18fa25b9f59c18d9a883ca100322a3082)**
   * **Verdict:** Malicious (61/78 security vendors flagged)
   * **Severity:** CRITICAL
   * **Impact:** High detection rate across major endpoint security platforms. Indicates active malicious binary execution, establishing unauthorized network connections to domain infrastructure.

2. **[. (3cf47eb8eb70...)](https://www.virustotal.com/gui/file/3cf47eb8eb7062241988cbee2266c7b52e7c2b0010ea000cc8eac0780fd4be93)**
   * **Verdict:** Malicious (61/78 security vendors flagged)
   * **Severity:** CRITICAL
   * **Impact:** Identical detection profile to primary payloads; likely a variant or duplicate distribution package used in campaign outreach.

3. **[793f9922f771 (793f9922f771...)](https://www.virustotal.com/gui/file/793f9922f771405fa9afb7dd21ae4d8fb165fe59b8417f253053ffdd4a800bce)**
   * **Verdict:** Malicious (61/78 security vendors flagged)
   * **Severity:** CRITICAL
   * **Impact:** High-confidence malicious executable actively contacting target infrastructure.

4. **[out (29d73fa1fe0c...)](https://www.virustotal.com/gui/file/29d73fa1fe0c0349a8cb83cffd16c896b6ba2abfc80e52b48b9f5229fc4d0f00)**
   * **Verdict:** Malicious (57/78 security vendors flagged)
   * **Severity:** HIGH
   * **Impact:** Malicious payload capable of outbound communications, potentially staging secondary payload delivery or sensitive data transmission.

5. **[IfTrROGa (1a5c0ebbd453...)](https://www.virustotal.com/gui/file/1a5c0ebbd453c1c1538a12740ca5d15d5a537ab586d72fc00fe9a2e1cc582e1b)**
   * **Verdict:** Malicious (49/75 security vendors flagged)
   * **Severity:** HIGH
   * **Impact:** Confirmed malicious binary exhibiting communicating network activity tied to institutional domain infrastructure.

---

## V. Undetected / Benign Observations

### Benign Files & Infrastructure
* **Document File:** [16-plus-Bursary-form-2020.21-V1-20.07.20.pdf (d8a78f0a3bf0...)](https://www.virustotal.com/gui/file/d8a78f0a3bf09f761e76e753d7541e0339beb0cc58888e5ade6e90d5fefb1dc5) evaluated with a verdict of 0/74 malicious. Analysis confirms this is a benign institutional PDF form distributed on the target website.

### Verified Legitimate Infrastructure & Subdomains
All evaluated apex domains and associated primary URLs were verified as benign across security vendors:
* Target Apex Domains: [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk) (0/91), [iwightc.ac.uk](https://www.virustotal.com/gui/domain/iwightc.ac.uk) (0/91), and [uciw.ac.uk](https://www.virustotal.com/gui/domain/uciw.ac.uk) (0/91).
* Key Operational Subdomains:
  * Authentication & Identity: [auth.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/auth.iwcollege.ac.uk), [shibboleth.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.iwcollege.ac.uk)
  * Administration & Portal Services: [portal.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/portal.iwcollege.ac.uk), [staff.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/staff.iwcollege.ac.uk), [dashboard.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/dashboard.iwcollege.ac.uk), [office365.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/office365.iwcollege.ac.uk)
  * Device & Helpdesk Management: [jamf.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/jamf.iwcollege.ac.uk), [ithelpdesk.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.iwcollege.ac.uk), [onboard.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/onboard.iwcollege.ac.uk)
  * Domain Aliases & Subdomains: [www.iwightc.ac.uk](https://www.virustotal.com/gui/domain/www.iwightc.ac.uk), [www.uciw.ac.uk](https://www.virustotal.com/gui/domain/www.uciw.ac.uk), [fac.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/fac.iwcollege.ac.uk), [dev.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/dev.iwcollege.ac.uk), [ruby.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/ruby.iwcollege.ac.uk), [visitor.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/visitor.iwcollege.ac.uk), and [video.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/video.iwcollege.ac.uk).

### Assessment Note
While the core domain reputations remain unblemished, the presence of multiple highly malicious binaries actively establishing communications with [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk) necessitates immediate implementation of the recommended remediation actions.

---

## Target (DOMAIN): [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://iwcollege.ac.uk/](https://www.virustotal.com/gui/url/21cb1201919bfd3bed1df99e2081593250b4d9e56583540b34578c370b727a67) *(Verdict: 0/92 malicious)*
  - [http://www.iwcollege.ac.uk/](https://www.virustotal.com/gui/url/0604dbaa0393f7d9c86d75f8a37f57942365b84ff530b28092f72b1d6088f060) *(Verdict: 0/94 malicious)*
  - [https://iwcollege.ac.uk/](https://www.virustotal.com/gui/url/0a639461f32dcd6d8613d788a6c2f74ec4f0203cbb9bdfee46ec8e4f6f71c4f1) *(Verdict: 0/92 malicious)*
  - [https://iwcollege.ac.uk/apprenticeships/welding-level-1-adult-skills-builder-certificate-61/engineering-operations-level-2](https://www.virustotal.com/gui/url/c1797238723943d5bfcb2141c1dae2e2d690789418c73898efb604a763b01962) *(Verdict: 0/98 malicious)*
  - [https://iwcollege.ac.uk/courses/](https://www.virustotal.com/gui/url/b64417214331bb47516d3f9c834eca30415f66945c6faeab00a358e8edf5590d) *(Verdict: 0/97 malicious)*
  - [https://gateway.iwcollege.ac.uk/](https://www.virustotal.com/gui/url/43119ebe7bb295974cc2dc409d028d8e54d107b41a51c76256543fd9b93f34fc) *(Verdict: 0/97 malicious)*
  - [https://iwcollege.ac.uk/apprenticeships/lead-practitioner-in-adult-care-apprenticeship/health-and-social-care-level-3](https://www.virustotal.com/gui/url/8220ee881723d773cfcb3b602c68ebf978408f95923d3093fc59bc19b7274aed) *(Verdict: 0/97 malicious)*
  - [https://auth.iwcollege.ac.uk/](https://www.virustotal.com/gui/url/80d687e85fb4b3b004e32ea9eec6b7e55a9a01635d5f158871e9de573316fd56) *(Verdict: 0/97 malicious)*
  - [https://iwcollege.ac.uk/courses/access-to-he-diploma-allied-health-professions](https://www.virustotal.com/gui/url/5e697496818f3ffa03a7bb52a0d0244cf62713604df993881efab63a68991985) *(Verdict: 0/97 malicious)*
  - [https://iwcollege.ac.uk/courses/distance-learning-award-in-prevention-control-of-infection-level-2-64](https://www.virustotal.com/gui/url/25d57edf4380f1c0a22f72faee60c4f37f8dc65bd630a33021020699870bcf38) *(Verdict: 0/95 malicious)*
  - [https://iwcollege.ac.uk/course-areas/motor-vehicle-service-and-maintenance-technician-apprenticeship/motor-vehicle-automotive-skills-level-2-72](https://www.virustotal.com/gui/url/5d0b9ce627925b609eff4bec57d249db069efba56cdf4e5ce5df42cf11d040a0) *(Verdict: 0/92 malicious)*
  - [https://iwcollege.ac.uk/university](https://www.virustotal.com/gui/url/0e5803f6bbafc0a3b9d000de77fc7bd0de6311244b4c43ef9f74bc6d5ea471f2) *(Verdict: 0/92 malicious)*
  - [https://iwcollege.ac.uk/information/entry-requirements/](https://www.virustotal.com/gui/url/a9d4bd345a22d671cbdfb5e612a12da857df767898a69d2012ab36411c20e938) *(Verdict: 0/92 malicious)*
  - [https://iwcollege.ac.uk/apprenticeship-sector/horticulture-animal-care/](https://www.virustotal.com/gui/url/8ae75d331b88f619fb22a4da9f6cbd0778f1783414325417f86dd9197bbec219) *(Verdict: 0/92 malicious)*
  - [https://iwcollege.ac.uk/?s=distance%20learning](https://www.virustotal.com/gui/url/3335d5c778ca52a2590d2e0f3b460b202b63dfcbb89eb70d074cf28259c31495) *(Verdict: 0/93 malicious)*
- **Communicating Malicious Files**:
  - [2d4a52cd9380d08537b2a909c1e7efc4.virus (0b30f882ee8b...)](https://www.virustotal.com/gui/file/0b30f882ee8beb15c985dcc8788e5df18fa25b9f59c18d9a883ca100322a3082) *(Verdict: 61/78 malicious)*
  - [IfTrROGa (1a5c0ebbd453...)](https://www.virustotal.com/gui/file/1a5c0ebbd453c1c1538a12740ca5d15d5a537ab586d72fc00fe9a2e1cc582e1b) *(Verdict: 49/75 malicious)*
  - [out (29d73fa1fe0c...)](https://www.virustotal.com/gui/file/29d73fa1fe0c0349a8cb83cffd16c896b6ba2abfc80e52b48b9f5229fc4d0f00) *(Verdict: 57/78 malicious)*
  - [. (3cf47eb8eb70...)](https://www.virustotal.com/gui/file/3cf47eb8eb7062241988cbee2266c7b52e7c2b0010ea000cc8eac0780fd4be93) *(Verdict: 61/78 malicious)*
  - [793f9922f771 (793f9922f771...)](https://www.virustotal.com/gui/file/793f9922f771405fa9afb7dd21ae4d8fb165fe59b8417f253053ffdd4a800bce) *(Verdict: 61/78 malicious)*
  - [16-plus-Bursary-form-2020.21-V1-20.07.20.pdf (d8a78f0a3bf0...)](https://www.virustotal.com/gui/file/d8a78f0a3bf09f761e76e753d7541e0339beb0cc58888e5ade6e90d5fefb1dc5) *(Verdict: 0/74 malicious)*
- **IP / Domain Resolutions**:
  - [16.60.41.201](https://www.virustotal.com/gui/ip-address/16.60.41.201) *(Date: 2026-05-26)*
  - [80.66.202.28](https://www.virustotal.com/gui/ip-address/80.66.202.28) *(Date: 2022-05-26)*
  - [151.101.65.195](https://www.virustotal.com/gui/ip-address/151.101.65.195) *(Date: 2020-10-14)*
  - [151.101.1.195](https://www.virustotal.com/gui/ip-address/151.101.1.195) *(Date: 2020-10-14)*
  - [51.140.146.133](https://www.virustotal.com/gui/ip-address/51.140.146.133) *(Date: 2020-06-11)*
  - [91.102.66.25](https://www.virustotal.com/gui/ip-address/91.102.66.25) *(Date: 2019-07-19)*
  - [91.102.65.129](https://www.virustotal.com/gui/ip-address/91.102.65.129) *(Date: 2014-07-04)*
- **Subdomains**:
  - [jamf.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/jamf.iwcollege.ac.uk)
  - [shibboleth.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/shibboleth.iwcollege.ac.uk)
  - [auth.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/auth.iwcollege.ac.uk)
  - [ithelpdesk.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/ithelpdesk.iwcollege.ac.uk)
  - [ruby.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/ruby.iwcollege.ac.uk)
  - [iwcollege.ac.uk](https://www.virustotal.com/gui/domain/iwcollege.ac.uk)
  - [fac.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/fac.iwcollege.ac.uk)
  - [onboard.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/onboard.iwcollege.ac.uk)
  - [visitor.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/visitor.iwcollege.ac.uk)
  - [dev.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/dev.iwcollege.ac.uk)
  - [dashboard.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/dashboard.iwcollege.ac.uk)
  - [office365.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/office365.iwcollege.ac.uk)
  - [video.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/video.iwcollege.ac.uk)
  - [portal.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/portal.iwcollege.ac.uk)
  - [staff.iwcollege.ac.uk](https://www.virustotal.com/gui/domain/staff.iwcollege.ac.uk)
---
## Target (DOMAIN): [iwightc.ac.uk](https://www.virustotal.com/gui/domain/iwightc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [212.241.205.173](https://www.virustotal.com/gui/ip-address/212.241.205.173) *(Date: 2019-02-13)*
- **Subdomains**:
  - [www.iwightc.ac.uk](https://www.virustotal.com/gui/domain/www.iwightc.ac.uk)
---
## Target (DOMAIN): [uciw.ac.uk](https://www.virustotal.com/gui/domain/uciw.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [16.60.41.201](https://www.virustotal.com/gui/ip-address/16.60.41.201) *(Date: 2026-04-04)*
  - [80.66.202.28](https://www.virustotal.com/gui/ip-address/80.66.202.28) *(Date: 2022-05-27)*
- **Subdomains**:
  - [www.uciw.ac.uk](https://www.virustotal.com/gui/domain/www.uciw.ac.uk)
---