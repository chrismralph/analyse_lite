# GTI Analysis Report
Generated on: 2026-07-31 13:00:04


## Executive AI Risk Report (Gemini)
# Executive Risk Report

## I. Executive Summary

A comprehensive threat intelligence evaluation was conducted on target domains affiliated with the Scottish further education sector: [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk), [collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/collegesscotland.ac.uk), and [njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/njncscotlandscolleges.ac.uk). 

Across all targets, **0 out of 91+ security vendors** flagged the primary domains or associated URLs as malicious. The overall security assessment verdict across all three domains is **UNDETECTED** with a threat severity rating of **NONE**. 

Key structural and technical observations from the intelligence data include:
- **Shared Infrastructure**: All three primary targets resolve to shared IP infrastructure, specifically [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131) and historical node [52.50.115.76](https://www.virustotal.com/gui/ip-address/52.50.115.76). This demonstrates centralized administrative and technical hosting.
- **Icon Correlation Artifacts**: Domain [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk) shares a favicon hash with two standalone files ([f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453](https://www.virustotal.com/gui/file/f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453) and [1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f](https://www.virustotal.com/gui/file/1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f)). While not flagged as malicious, assets sharing visual identifiers warrant continuous brand monitoring to prevent potential phishing or brand spoofing abuses.
- **Benign Operational Traffic**: Associated URLs represent standard institutional activities including public communications, job evaluations, financial disclosures, and internal resources (e.g., [intranet.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/intranet.collegesscotland.ac.uk)).

---

## II. Threat Actors and Campaigns

Based on the aggregated threat intelligence data from VirusTotal/GTI, **no specific Threat Actors or structured cyber Threat Campaigns** have been observed or attributed to these domains. 

The targets exhibit benign operational characteristics with no active Command and Control (C2) activity, malware delivery, or phishing campaigns identified. However, security teams should remain vigilant regarding potential brand impersonation using the domain assets or correlated favicons identified in files [f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453](https://www.virustotal.com/gui/file/f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453) and [1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f](https://www.virustotal.com/gui/file/1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Maintain Whitelisting / Allowlist Rules**: Do not block the target domains or shared IPs in perimeter devices (firewalls, web proxies), as they host operational educational services.
2. **Implement Favicon & Brand Impersonation Monitoring**: Monitor external domain registrations using the correlated favicon hashes associated with files [f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453](https://www.virustotal.com/gui/file/f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453) and [1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f](https://www.virustotal.com/gui/file/1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f) to catch lookalike phishing infrastructure early.
3. **Internal Subdomain Audit**: Restrict and enforce strict authentication controls on sensitive subdomains such as [intranet.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/intranet.collegesscotland.ac.uk) and administrative endpoints like [eot.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/eot.collegeemployersscotland.ac.uk).

### YARA Detection Rules
The following draft YARA rule is designed to flag endpoints or web assets containing references or signatures matching correlated target files:

```yara
rule Detect_Correlated_Favicon_Assets {
    meta:
        description = "Detects files correlated with target domain favicons and lookalike assets"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Informational"
        reference = "GTI Analysis Report"
    strings:
        $hash_sha256_1 = "f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453" ascii wide lower
        $hash_sha256_2 = "1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f" ascii wide lower
        $domain_1 = "collegeemployersscotland.ac.uk" ascii wide nocase
        $domain_2 = "collegesscotland.ac.uk" ascii wide nocase
    condition:
        any of ($hash_sha256_*) or any of ($domain_*)
}
```

### Infrastructure Monitoring / Blocklist Candidates
*Note: The following infrastructure items are non-malicious and represent legitimate institutional infrastructure. They are listed for tracking and telemetry analysis rather than active blocking.*

- **Domains to Allowlist/Monitor**:
  - [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk)
  - [collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/collegesscotland.ac.uk)
  - [njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/njncscotlandscolleges.ac.uk)
- **Subdomains**:
  - [eot.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/eot.collegeemployersscotland.ac.uk)
  - [www.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/www.collegeemployersscotland.ac.uk)
  - [intranet.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/intranet.collegesscotland.ac.uk)
  - [www.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/www.collegesscotland.ac.uk)
  - [www.njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/www.njncscotlandscolleges.ac.uk)
- **Associated IP Infrastructure**:
  - [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131)
  - [52.50.115.76](https://www.virustotal.com/gui/ip-address/52.50.115.76)
  - [37.128.190.72](https://www.virustotal.com/gui/ip-address/37.128.190.72)

---

## IV. Key Threats Identified

### High Severity
*None identified.* No malicious software, trojans, ransomware, or exploits were associated with any of the target assets.

### Medium Severity
*None identified.*

### Low / Informational Severity
- **Lookalike Favicon File Associations**:
  - File SHA256: [f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453](https://www.virustotal.com/gui/file/f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453)
  - File SHA256: [1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f](https://www.virustotal.com/gui/file/1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f)
  - **Analysis**: These files share identical favicon visual hashes with [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk). While currently unflagged, threat actors routinely scrape favicon hashes to build lookalike phishing portals. Security teams should monitor open-source web telemetry for unauthorized deployments using these same icons.

---

## V. Undetected/Benign Observations

All target domains and associated endpoints evaluated in the dataset demonstrate benign operational characteristics.

### 1. Target Domain: [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED).
- **Subdomains**: [eot.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/eot.collegeemployersscotland.ac.uk), [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk), [www.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/www.collegeemployersscotland.ac.uk).
- **Associated Clean URLs**:
  - [http://collegeemployersscotland.ac.uk/](https://www.virustotal.com/gui/url/20a3be807377c6c5d03edb377a34d5840ce1d6bc7ae2b422bda2ef8c59fd1d37) (0/93 vendors)
  - [https://collegeemployersscotland.ac.uk/news/latest/533-comment-on-eis-fela-ballot-result-2](https://www.virustotal.com/gui/url/7a85790ef35f93029dfbb65ce333690205be6ceffea1a92507c26e46ea6ee35a) (0/94 vendors)
  - [https://collegeemployersscotland.ac.uk/news/latest/539-college-employers-and-eis-fela-formally-ratify-lecturer-pay-deal](https://www.virustotal.com/gui/url/9e7c79092e08f27de8fc89bb777ea99242c2104a78772b63f8b739d536882159) (0/97 vendors)
  - [https://collegeemployersscotland.ac.uk/doclink/lecturing-staff-full-and-final-offer-2022-23-2023-24-and-2024-25/eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsZWN0dXJpbmctc3RhZmYtZnVsbC1hbmQtZmluYWwtb2ZmZXItMjAyMi0yMy0yMDIzLTI0LWFuZC0yMDI0LTI1IiwiaWF0IjoxNzA5OTAyOTQyLCJleHAiOjE3MDk5ODkzNDJ9.vEmc_GohGbbISOLLHwpw7gmoZCs-ZsjIKVly2DxKQfc](https://www.virustotal.com/gui/url/f85e6baa9b5fdef9b966e013657cf0853408b2f449b6fa426aaa9ddf096e8821) (0/94 vendors)
  - [https://collegeemployersscotland.ac.uk/about/about-us](https://www.virustotal.com/gui/url/4a88ee1402617f3c275efc79361fe0b6745f72e4aa210e3c52bcdb8f8da02713) (0/90 vendors)

### 2. Target Domain: [collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/collegesscotland.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED).
- **Subdomains**: [intranet.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/intranet.collegesscotland.ac.uk), [www.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/www.collegesscotland.ac.uk), [collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/collegesscotland.ac.uk).
- **Associated Clean URLs**:
  - [https://collegesscotland.ac.uk/23-colleges-scotland/news/media-releases/468-comment-on-the-resource-spending-review](https://www.virustotal.com/gui/url/3b575bbbc50304161af67e4b88edb5dfe67764cfdf1b8d1937fa79dfbdf19852) (0/93 vendors)
  - [https://collegesscotland.ac.uk/login?return=aHR0cHM6Ly9jb2xsZWdlc3Njb3RsYW5kLmFjLnVrL2RvY3VtZW50cy9hYm91dC11cy8xOTk3LWNzLWFubnVhbC1yZXBvcnQtMjAyMS0yMi9maWxl](https://www.virustotal.com/gui/url/fa03151b1f69531eeae494f92d966f85c702109cf813a2cdf2708672b62426e1) (0/90 vendors)
  - [http://collegesscotland.ac.uk/about-us/management-and-governance/financial-statements/165-cs-consolidated-financial-statements-for-year-ended-31-july-2013](https://www.virustotal.com/gui/url/f5e85334606ddd224269269b68dc6f553d2694f65bce7c2215229121d2cc791a) (0/89 vendors)
- **Historical IP Resolutions**: [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131), [52.50.115.76](https://www.virustotal.com/gui/ip-address/52.50.115.76), [37.128.190.72](https://www.virustotal.com/gui/ip-address/37.128.190.72).

### 3. Target Domain: [njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/njncscotlandscolleges.ac.uk)
- **Verdict**: 0/91 security vendor detections (UNDETECTED).
- **Subdomains**: [www.njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/www.njncscotlandscolleges.ac.uk), [njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/njncscotlandscolleges.ac.uk).
- **Associated Clean URLs**:
  - [https://njncscotlandscolleges.ac.uk/job-evaluation/jobevaluation.html](https://www.virustotal.com/gui/url/a1a8dae072224f72e2cfaa5dd7e058d20c8d7841a45944ece4c68568d7c4ab2f) (0/96 vendors)
  - [https://njncscotlandscolleges.ac.uk/about-us/686-njnc-agreement-side-table-lecturing-november-2017.html](https://www.virustotal.com/gui/url/d3d312b3dd20cbe2c15f91463760b90cb13e9d37edf528c6d29b54e7632bb986) (0/90 vendors)
  - [https://njncscotlandscolleges.ac.uk/njnc-central-committee/central-committee-members.html](https://www.virustotal.com/gui/url/473b57619b20bda298acbb770fa3f99411989518c3d0b67e8d36c4c250b4a497) (0/90 vendors)
- **Historical IP Resolutions**: [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131), [52.50.115.76](https://www.virustotal.com/gui/ip-address/52.50.115.76).

---

## Target (DOMAIN): [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
- **Correlated Lookalike Sites (Same Favicon)**:
  - [f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453](https://www.virustotal.com/gui/file/f36d7fe0651f61f0b9ac9b75443aa10dd963cad919be4aace5cf0ff71b535453) (Type: FILE)
  - [1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f](https://www.virustotal.com/gui/file/1251749f020f3c1d1b7ad736b6ffb8dc0e01b7ed6251d402be907e3b9f189c6f) (Type: FILE)

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://collegeemployersscotland.ac.uk/](https://www.virustotal.com/gui/url/20a3be807377c6c5d03edb377a34d5840ce1d6bc7ae2b422bda2ef8c59fd1d37) *(Verdict: 0/93 malicious)*
  - [https://collegeemployersscotland.ac.uk/news/latest/533-comment-on-eis-fela-ballot-result-2](https://www.virustotal.com/gui/url/7a85790ef35f93029dfbb65ce333690205be6ceffea1a92507c26e46ea6ee35a) *(Verdict: 0/94 malicious)*
  - [https://collegeemployersscotland.ac.uk/news/latest/539-college-employers-and-eis-fela-formally-ratify-lecturer-pay-deal](https://www.virustotal.com/gui/url/9e7c79092e08f27de8fc89bb777ea99242c2104a78772b63f8b739d536882159) *(Verdict: 0/97 malicious)*
  - [https://collegeemployersscotland.ac.uk/](https://www.virustotal.com/gui/url/aa4add94eedb7719a74f0031b2b4489fa58890beb7bd5ac80b551de5d093beed) *(Verdict: 0/93 malicious)*
  - [https://collegeemployersscotland.ac.uk/doclink/lecturing-staff-full-and-final-offer-2022-23-2023-24-and-2024-25/eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsZWN0dXJpbmctc3RhZmYtZnVsbC1hbmQtZmluYWwtb2ZmZXItMjAyMi0yMy0yMDIzLTI0LWFuZC0yMDI0LTI1IiwiaWF0IjoxNzA5OTAyOTQyLCJleHAiOjE3MDk5ODkzNDJ9.vEmc_GohGbbISOLLHwpw7gmoZCs-ZsjIKVly2DxKQfc](https://www.virustotal.com/gui/url/f85e6baa9b5fdef9b966e013657cf0853408b2f449b6fa426aaa9ddf096e8821) *(Verdict: 0/94 malicious)*
  - [https://collegeemployersscotland.ac.uk/news/latest](https://www.virustotal.com/gui/url/68e374b8ef9b558612fda08ecc75b906776de2b5fd041cc232cdc0cf09f5e251) *(Verdict: 0/95 malicious)*
  - [https://collegeemployersscotland.ac.uk/news/latest/531-acceptance-of-three-year-pay-offer-joint-statement-by-college-employers-scotland-and-support-staff-trade-unions](https://www.virustotal.com/gui/url/9f7cf405f6852a7bb5d04b126ec8338a3d5f475634643d6b58e084d1c37192d2) *(Verdict: 0/95 malicious)*
  - [https://collegeemployersscotland.ac.uk/about/about-us](https://www.virustotal.com/gui/url/4a88ee1402617f3c275efc79361fe0b6745f72e4aa210e3c52bcdb8f8da02713) *(Verdict: 0/90 malicious)*
  - [https://collegeemployersscotland.ac.uk/member-colleges/member-colleges](https://www.virustotal.com/gui/url/1f9a836828e54b29c0c1ff4aadab7ee8d3dd00445b42218e8599360548495c33) *(Verdict: 0/95 malicious)*
  - [https://collegeemployersscotland.ac.uk/our-work/job-evaluation](https://www.virustotal.com/gui/url/36809f9c0a33692a0d5b7a5aff4973cdb4e47ad1f8ee65ff3ed3c9e3ed4af353) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131) *(Date: 2022-04-04)*
- **Subdomains**:
  - [eot.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/eot.collegeemployersscotland.ac.uk)
  - [collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/collegeemployersscotland.ac.uk)
  - [www.collegeemployersscotland.ac.uk](https://www.virustotal.com/gui/domain/www.collegeemployersscotland.ac.uk)
---
## Target (DOMAIN): [collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/collegesscotland.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://collegesscotland.ac.uk/](https://www.virustotal.com/gui/url/7a0eb94917f7a19bc6d7094270bbf9a8608f54ec026ca47688a9b90003d4dd5b) *(Verdict: 0/91 malicious)*
  - [https://collegesscotland.ac.uk/23-colleges-scotland/news/media-releases/468-comment-on-the-resource-spending-review](https://www.virustotal.com/gui/url/3b575bbbc50304161af67e4b88edb5dfe67764cfdf1b8d1937fa79dfbdf19852) *(Verdict: 0/93 malicious)*
  - [https://collegesscotland.ac.uk/](https://www.virustotal.com/gui/url/b5ca2dd3f4606a9c904df15b95d5783de117f9c7494c8c8bda7ccf524af0bc4b) *(Verdict: 0/91 malicious)*
  - [https://collegesscotland.ac.uk/documents/news/media-releases/1844-careers-by-design-wednesday-9-february-2022](https://www.virustotal.com/gui/url/c3dd9f234cc3d8ac9a864966de8365732af05ba780e653595f2221e1eb5e64b2) *(Verdict: 0/97 malicious)*
  - [https://collegesscotland.ac.uk/news/latest/543-re-instate-the-flexible-workforce-development-fund-urgent-call-to-ministers](https://www.virustotal.com/gui/url/0755700122b6fff50beabed78db1fffb9e390833fc44095dacfc65ec9f0d8533) *(Verdict: 0/96 malicious)*
  - [https://collegesscotland.ac.uk/our-members/colleges-in-scotland](https://www.virustotal.com/gui/url/fc5a6b62b703597f2ef8ab4325325263dca86c6d5438b51f3d18152a28fc60a6) *(Verdict: 0/95 malicious)*
  - [https://collegesscotland.ac.uk/19-colleges-scotland/about-us/contact-us/59-directions](https://www.virustotal.com/gui/url/36b7263441443fcd20bcca37c05711dcaa3ca9a108e626cb067694a4475878ee) *(Verdict: 0/90 malicious)*
  - [https://collegesscotland.ac.uk/login?return=aHR0cHM6Ly9jb2xsZWdlc3Njb3RsYW5kLmFjLnVrL2RvY3VtZW50cy9hYm91dC11cy8xOTk3LWNzLWFubnVhbC1yZXBvcnQtMjAyMS0yMi9maWxl](https://www.virustotal.com/gui/url/fa03151b1f69531eeae494f92d966f85c702109cf813a2cdf2708672b62426e1) *(Verdict: 0/90 malicious)*
  - [https://collegesscotland.ac.uk/documents/about-us/1997-cs-annual-report-2021-22/file](https://www.virustotal.com/gui/url/32cedaa3356d99affbb1cfdc9cf701c9b8c5244f8ca637b0c7e030e8dea27f9a) *(Verdict: 0/90 malicious)*
  - [https://collegesscotland.ac.uk/news?start=36](https://www.virustotal.com/gui/url/27de29c6b2f4f3afad2fdb7335fc3c84dddbaf5c2b8fbcf1adeacd4890d3e063) *(Verdict: 0/93 malicious)*
  - [https://collegesscotland.ac.uk/Colleges-Scotland/contact-us.html](https://www.virustotal.com/gui/url/659569bbab9b4da71f92a3f51f549faf76ef25e264aa251a405fa5f2a5895937) *(Verdict: 0/91 malicious)*
  - [https://collegesscotland.ac.uk/briefings-and-publications/publications/178-modern-apprenticeships-brochure](https://www.virustotal.com/gui/url/600e8d27b5e541820ce70edcd883260b621e0e23b2415f7f71d7bc5174cb3da7) *(Verdict: 0/89 malicious)*
  - [https://collegesscotland.ac.uk/index.php](https://www.virustotal.com/gui/url/b54ba21028fd79254639459e3d36f9c511dd05e0f3b3be64065834a2c7d9c3ec) *(Verdict: 0/89 malicious)*
  - [http://collegesscotland.ac.uk/about-us/management-and-governance/financial-statements/165-cs-consolidated-financial-statements-for-year-ended-31-july-2013](https://www.virustotal.com/gui/url/f5e85334606ddd224269269b68dc6f553d2694f65bce7c2215229121d2cc791a) *(Verdict: 0/89 malicious)*
  - [https://collegesscotland.ac.uk/briefings-and-publications/briefings/1670-consultation-on-strategic-transport-projects-review-2-stpr2-update-and-phase-1-recommendations-report/file.html](https://www.virustotal.com/gui/url/95317aaa00fe23ce84768a521c74ecb49aa281538e0632c66f2a8af443b1b3f6) *(Verdict: 0/87 malicious)*
- **IP / Domain Resolutions**:
  - [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131) *(Date: 2019-11-21)*
  - [52.50.115.76](https://www.virustotal.com/gui/ip-address/52.50.115.76) *(Date: 2019-09-29)*
  - [37.128.190.72](https://www.virustotal.com/gui/ip-address/37.128.190.72) *(Date: 2015-09-21)*
- **Subdomains**:
  - [intranet.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/intranet.collegesscotland.ac.uk)
  - [www.collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/www.collegesscotland.ac.uk)
  - [collegesscotland.ac.uk](https://www.virustotal.com/gui/domain/collegesscotland.ac.uk)
---
## Target (DOMAIN): [njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/njncscotlandscolleges.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://njncscotlandscolleges.ac.uk/job-evaluation/jobevaluation.html](https://www.virustotal.com/gui/url/a1a8dae072224f72e2cfaa5dd7e058d20c8d7841a45944ece4c68568d7c4ab2f) *(Verdict: 0/96 malicious)*
  - [http://njncscotlandscolleges.ac.uk/](https://www.virustotal.com/gui/url/f69d116fb37e5bb84fb93f5c381680d15a8eb0c79f240f95293edd106b4bf826) *(Verdict: 0/96 malicious)*
  - [https://njncscotlandscolleges.ac.uk/](https://www.virustotal.com/gui/url/331e0a88add1653155dacc24b3f6649be93a2314ef5bf80ce7b677bd6add4b37) *(Verdict: 0/93 malicious)*
  - [https://njncscotlandscolleges.ac.uk/about-us/686-njnc-agreement-side-table-lecturing-november-2017.html](https://www.virustotal.com/gui/url/d3d312b3dd20cbe2c15f91463760b90cb13e9d37edf528c6d29b54e7632bb986) *(Verdict: 0/90 malicious)*
  - [https://njncscotlandscolleges.ac.uk/njnc-side-table-support-staff/side-table-support-staff-agreements-guidance.html](https://www.virustotal.com/gui/url/b270ca85d0f55b400f0848af98f6f25f95e006ae08db646e723547cc7227c88d) *(Verdict: 0/90 malicious)*
  - [https://njncscotlandscolleges.ac.uk/job-eval-latest-news/](https://www.virustotal.com/gui/url/8d361fff04b70c7be408ae8d232f2aa62b5c0d6518608703218149b5504a8384) *(Verdict: 0/88 malicious)*
  - [https://njncscotlandscolleges.ac.uk/njnc/lecturing-staff/900-draft-joint-statement-friday-23-april-2021/file.html](https://www.virustotal.com/gui/url/3470cb4efdf35f5da63b5274cb5d1026c8cdb11ca0ba889b598077340bb6c85d) *(Verdict: 0/88 malicious)*
  - [https://njncscotlandscolleges.ac.uk/njnc-central-committee/central-committee-members.html](https://www.virustotal.com/gui/url/473b57619b20bda298acbb770fa3f99411989518c3d0b67e8d36c4c250b4a497) *(Verdict: 0/90 malicious)*
  - [https://njncscotlandscolleges.ac.uk/njnc/lecturing-staff/700-circular-03-19-njnc-may-agreement-2019-terms-and-conditions.html](https://www.virustotal.com/gui/url/178f0ffc29f40311b76c82ae7caab16b690b4daf1ec7d3d37ffbbb6250f7d954) *(Verdict: 0/89 malicious)*
  - [https://njncscotlandscolleges.ac.uk/job-evaluation/jobevalemployees.html](https://www.virustotal.com/gui/url/6a45ded193aa8ce37a0f277e39c65dc6fa8af7a3fc5149649c02802075d393ce) *(Verdict: 0/79 malicious)*
- **IP / Domain Resolutions**:
  - [34.248.40.131](https://www.virustotal.com/gui/ip-address/34.248.40.131) *(Date: 2019-11-21)*
  - [52.50.115.76](https://www.virustotal.com/gui/ip-address/52.50.115.76) *(Date: 2019-09-30)*
- **Subdomains**:
  - [www.njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/www.njncscotlandscolleges.ac.uk)
  - [njncscotlandscolleges.ac.uk](https://www.virustotal.com/gui/domain/njncscotlandscolleges.ac.uk)
---