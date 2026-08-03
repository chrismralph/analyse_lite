# GTI Analysis Report
Generated on: 2026-07-31 13:36:42


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Evaluation

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation of the primary domain assets [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk) and [stmellituscollege.ac.uk](https://www.virustotal.com/gui/domain/stmellituscollege.ac.uk). Grounded in telemetry from VirusTotal and Google Threat Intelligence (GTI), this analysis assesses the security standing, infrastructure relationships, historical domain resolutions, and potential exposures for these academic web resources.

Overall assessment concludes that both apex domains currently maintain a status of **UNDETECTED** with a overall vendor severity rating of **NONE** (0 out of 91 security vendors flagging the primary domain structures). However, granular URL telemetry reveals that specific sub-paths hosted under [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk) have triggered low-level anomalous detections (1 out of 90/91 security vendors). These flagged URLs represent targeted content paths, such as administrative/job postings, staff publications, and news items. While the isolated engine flags likely reflect low-confidence heuristic detections or benign script parsing anomalies, they necessitate proactive continuous monitoring, Content Management System (CMS) hardening, and subdomain perimeter audits to mitigate potential third-party library or web script injection risks.

---

## II. Threat Actors and Campaigns

### Threat Actor Analysis
Currently, no explicit Advanced Persistent Threat (APT) groups or known adversary entities have been directly linked in telemetry to [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk) or [stmellituscollege.ac.uk](https://www.virustotal.com/gui/domain/stmellituscollege.ac.uk). The lack of explicit attribution suggests that the infrastructure is not serving as active Command and Control (C2) or primary payload distribution channels for targeted threat actors.

### Campaign Context & Exploitation Dynamics
Although no named threat actor campaign is formally tied to these domains, the detection of single-vendor flags across distinct deep content URLs points toward common web-layer operational anomalies:
1. **CMS Component Vulnerabilities**: Higher education web applications often utilize legacy CMS extensions, plug-ins, or embedded media resources. Opportunistic actors frequently target such public-facing endpoints for Search Engine Optimization (SEO) spam injection or redirection schemes.
2. **Third-Party Resource Integrity**: Detections on paths such as news and staff publication pages can be caused by external scripts, tracked dynamic URLs, or compromised external media hosts referenced within the web pages.

---

## III. Actionable Summary

To ensure structural security integrity and eliminate low-level threat indicators, security operations and network infrastructure teams should implement the following prioritized remediation steps.

### Prioritized Remediation Steps
1. **CMS and Web Application Audit**: Perform a deep-file integrity scan of the web application hosting [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk), specifically targeting the directories managing news, job postings, and staff publications.
2. **Staging & Subdomain Exposure Management**: Decommission or enforce strict IP white-listing on non-production subdomains, particularly legacy or development endpoints such as [old.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/old.stmellitus.ac.uk), [stage.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stage.stmellitus.ac.uk), [staging.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/staging.stmellitus.ac.uk), and [uat.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/uat.stmellitus.ac.uk).
3. **Web Application Firewall (WAF) Rule Deployment**: Enforce strict filtering on input parameters across public forms (e.g., job application portals and contact endpoints) to prevent SQLi and XSS attempts.

### Draft YARA Detection Rules
The following YARA rules are designed to detect potential web shell artifacts, obfuscated dynamic scripts, or unauthorized payload injections within public web server directories hosting these paths.

```yara
rule Web_Compromise_ObfuscatedScript_Detection {
    meta:
        description = "Detects obfuscated PHP script execution and webshell indicators on web server directories"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Medium"

    strings:
        $php_tag = "<?php" ascii wide
        $eval_b64 = "eval(base64_decode(" ascii wide lower
        $passthru = "passthru(" ascii wide lower
        $shell_exec = "shell_exec(" ascii wide lower
        $gzinflate = "gzinflate(base64_decode(" ascii wide lower

    condition:
        $php_tag and (1 of ($eval_b64, $passthru, $shell_exec, $gzinflate))
}
```

```yara
rule Web_Compromise_Path_Specific_Artifacts {
    meta:
        description = "Monitors targeted content sub-paths for potential payload drop artifacts"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        severity = "Low"

    strings:
        $path1 = "/news/amos-yong-speaks-smc" ascii wide
        $path2 = "/jobs/east-midlands-peter-stream-formation-group-tutor" ascii wide
        $path3 = "/study/postgraduate-programmes" ascii wide
        $path4 = "/staff-publications" ascii wide
        $mal_script = "<script src=\"http" ascii wide lower

    condition:
        any of ($path*) and $mal_script
}
```

### Network Blocklist & Monitoring Candidates
Security Operation Centers (SOC) and perimeter gateways should monitor or apply elevated inspection rules for the following flagged URLs and associated historical infrastructure components:

* **Flagged URLs for Path Inspection**:
  * [https://stmellitus.ac.uk/news/amos-yong-speaks-smc](https://www.virustotal.com/gui/url/0011c960379414cebb580b2e7019426868c185449485eb33a540fb49b8e8cc52)
  * [https://stmellitus.ac.uk/jobs/east-midlands-peter-stream-formation-group-tutor](https://www.virustotal.com/gui/url/fb8dd138e924e6c039c062bfbd12c42080cfffdc8d10c5d0ece0714f0cf423db)
  * [https://stmellitus.ac.uk/study/postgraduate-programmes](https://www.virustotal.com/gui/url/fbba6e0cb9bb9562d02e5100b6990b9df0b6899f8dba412db898eefd67cfb751)
  * [https://stmellitus.ac.uk/staff-publications](https://www.virustotal.com/gui/url/1eaa1c998a3342369ece415e3c534522e6e66d38bf53e48e4205f91412cbc225)

* **Associated IP Infrastructure (Historical Resolutions)**:
  * [144.126.235.164](https://www.virustotal.com/gui/ip-address/144.126.235.164)
  * [134.209.28.194](https://www.virustotal.com/gui/ip-address/134.209.28.194)
  * [68.183.44.250](https://www.virustotal.com/gui/ip-address/68.183.44.250)
  * [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3)
  * [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2)
  * [52.210.129.85](https://www.virustotal.com/gui/ip-address/52.210.129.85)

---

## IV. Key Threats Identified

The evaluation identified four distinct sub-resources under [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk) that triggered positive security engine verdicts. Analysis categorizes these indicators by severity level:

### Low Severity Threats (Single-Engine Flagged URLs)

1. **[https://stmellitus.ac.uk/news/amos-yong-speaks-smc](https://www.virustotal.com/gui/url/0011c960379414cebb580b2e7019426868c185449485eb33a540fb49b8e8cc52)**
   * **Detection Verdict**: 1/90 Security Vendors flagged as Malicious.
   * **Analysis**: News release endpoint. The single detection is typically indicative of suspicious outbound hyperlinks embedded within the article body, third-party social media tracking widgets, or dynamic URL parameters triggering low-confidence engine heuristics.

2. **[https://stmellitus.ac.uk/jobs/east-midlands-peter-stream-formation-group-tutor](https://www.virustotal.com/gui/url/fb8dd138e924e6c039c062bfbd12c42080cfffdc8d10c5d0ece0714f0cf423db)**
   * **Detection Verdict**: 1/90 Security Vendors flagged as Malicious.
   * **Analysis**: Recruitment page sub-path. Web forms handling user uploaded files or applicant tracking parameters are occasionally miscategorized by vendors if dynamic script behaviors resemble data harvesting patterns.

3. **[https://stmellitus.ac.uk/study/postgraduate-programmes](https://www.virustotal.com/gui/url/fbba6e0cb9bb9562d02e5100b6990b9df0b6899f8dba412db898eefd67cfb751)**
   * **Detection Verdict**: 1/90 Security Vendors flagged as Malicious.
   * **Analysis**: Academic program landing page. Vulnerable to false positives associated with inline JavaScript or embedded PDF resources detailing course prospectuses.

4. **[https://stmellitus.ac.uk/staff-publications](https://www.virustotal.com/gui/url/1eaa1c998a3342369ece415e3c534522e6e66d38bf53e48e4205f91412cbc225)**
   * **Detection Verdict**: 1/91 Security Vendors flagged as Malicious.
   * **Analysis**: Academic publication repository path. External links pointing to scholarly repositories or off-site academic publications may resolve to domains that have separately suffered reputation degradation.

---

## V. Undetected/Benign Observations

A substantial proportion of the dataset reflects healthy network hygiene and benign operational infrastructure across both target entities.

### Apex Domain and Alternate Target Evaluation
* **[stmellituscollege.ac.uk](https://www.virustotal.com/gui/domain/stmellituscollege.ac.uk)**: Flagged 0/91 (Undetected, Severity: NONE). Represents a completely clean secondary domain asset.
* **[stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk)**: Apex domain flagged 0/91 (Undetected, Severity: NONE).

### Benign Baseline Content URLs
The core index pages and administrative content paths exhibit unblemished detection ratios across 92 to 97 vendor security evaluations:
* Root Endpoints: [https://stmellitus.ac.uk/](https://www.virustotal.com/gui/url/bf87932be00fc9ae6ba8996eacc91df85716a194e5be8e1378d5d1ce1e008929) (0/92), [http://www.stmellitus.ac.uk/](https://www.virustotal.com/gui/url/7fd12c8e5e805b67518b589f2e838c4404422fade5a56b56287ee51a29eb0a39) (0/92), [http://stmellitus.ac.uk/](https://www.virustotal.com/gui/url/595c66362902653f572cd8c34a4ee8ddad2b6639c97979a3d1513852452e555d) (0/92).
* Academic & Institutional Resources: [https://stmellitus.ac.uk/btbb-24](https://www.virustotal.com/gui/url/66bcf4ad6bed492a2104f7e53cfc2d643c2cffb5737260257d613e24ca72983a) (0/92), [https://stmellitus.ac.uk/sptc](https://www.virustotal.com/gui/url/b4b17e6961483504ee3a8bce52b4adf960824f3f5e223459bcd5a8a1e1c6c4a5) (0/94), [https://stmellitus.ac.uk/study/routes/caleb-stream](https://www.virustotal.com/gui/url/fbda3a844752ed00c5543da4730e3e9dd7fbcb6efb3c7e4954d41823329fe258) (0/97), [https://stmellitus.ac.uk/contact](https://www.virustotal.com/gui/url/2833ca07b8b4260427bf1cd7786035eed765b3ba6e72a6387d6dcba127b7e72d) (0/97), [http://assets.stmellitus.ac.uk/](https://www.virustotal.com/gui/url/8f4be02ee0c999e2eb2b7289c766160b1e24e89c602dab6f0c4adf9b69e02219) (0/97), [https://stmellitus.ac.uk/ordinand-placements](https://www.virustotal.com/gui/url/8161114df65d19ee41fac19bd691c2236b31b00b339a8bd98d2b9e62b91fdebc) (0/96), [https://stmellitus.ac.uk/staff/bishop-guli-francis-dehqani](https://www.virustotal.com/gui/url/0cee6d54bfa91cad73afcc5f6713bc857f9bae27c1b635d08c52b680ad22e68e) (0/96), and [https://stmellitus.ac.uk/study/routes/ordination-training](https://www.virustotal.com/gui/url/11c39d811c49a84b449841e59c7dfe95c16d8d471cb2b264dfa27e3fea6d02f5) (0/92).

### Infrastructure Subdomains & IP Resolutions
The associated domain taxonomy includes production, assets, communication platforms, and testing environments:
* **Active Subdomains**: [www.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/www.stmellitus.ac.uk), [assets.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/assets.stmellitus.ac.uk), [autodiscover.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stmellitus.ac.uk), [meet.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/meet.stmellitus.ac.uk), and [sip.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/sip.stmellitus.ac.uk).
* **Development/Legacy Subdomains**: [stage.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stage.stmellitus.ac.uk), [staging.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/staging.stmellitus.ac.uk), [uat.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/uat.stmellitus.ac.uk), and [old.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/old.stmellitus.ac.uk). *Recommendation*: Ensure non-production environments do not mirror live user databases or active access controls.
* **Historical IP Mapping**: Resolutions track over time across reputable cloud hosting providers and CDNs, moving sequentially from [52.210.129.85](https://www.virustotal.com/gui/ip-address/52.210.129.85) (2017), [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) and [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) (2018–2019), to [68.183.44.250](https://www.virustotal.com/gui/ip-address/68.183.44.250) (2021), [134.209.28.194](https://www.virustotal.com/gui/ip-address/134.209.28.194) (March 2025), and currently [144.126.235.164](https://www.virustotal.com/gui/ip-address/144.126.235.164) (June 2025). No IP address in this resolution history exhibits active malicious network reputation flags.

---

## Target (DOMAIN): [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://stmellitus.ac.uk/news/amos-yong-speaks-smc](https://www.virustotal.com/gui/url/0011c960379414cebb580b2e7019426868c185449485eb33a540fb49b8e8cc52) *(Verdict: 1/90 malicious)*
  - [https://stmellitus.ac.uk/jobs/east-midlands-peter-stream-formation-group-tutor](https://www.virustotal.com/gui/url/fb8dd138e924e6c039c062bfbd12c42080cfffdc8d10c5d0ece0714f0cf423db) *(Verdict: 1/90 malicious)*
  - [https://stmellitus.ac.uk/study/postgraduate-programmes](https://www.virustotal.com/gui/url/fbba6e0cb9bb9562d02e5100b6990b9df0b6899f8dba412db898eefd67cfb751) *(Verdict: 1/90 malicious)*
  - [https://stmellitus.ac.uk/staff-publications](https://www.virustotal.com/gui/url/1eaa1c998a3342369ece415e3c534522e6e66d38bf53e48e4205f91412cbc225) *(Verdict: 1/91 malicious)*
  - [https://stmellitus.ac.uk/](https://www.virustotal.com/gui/url/bf87932be00fc9ae6ba8996eacc91df85716a194e5be8e1378d5d1ce1e008929) *(Verdict: 0/92 malicious)*
  - [http://www.stmellitus.ac.uk/](https://www.virustotal.com/gui/url/7fd12c8e5e805b67518b589f2e838c4404422fade5a56b56287ee51a29eb0a39) *(Verdict: 0/92 malicious)*
  - [http://stmellitus.ac.uk/](https://www.virustotal.com/gui/url/595c66362902653f572cd8c34a4ee8ddad2b6639c97979a3d1513852452e555d) *(Verdict: 0/92 malicious)*
  - [https://stmellitus.ac.uk/btbb-24](https://www.virustotal.com/gui/url/66bcf4ad6bed492a2104f7e53cfc2d643c2cffb5737260257d613e24ca72983a) *(Verdict: 0/92 malicious)*
  - [https://stmellitus.ac.uk/sptc](https://www.virustotal.com/gui/url/b4b17e6961483504ee3a8bce52b4adf960824f3f5e223459bcd5a8a1e1c6c4a5) *(Verdict: 0/94 malicious)*
  - [https://stmellitus.ac.uk/study/routes/caleb-stream](https://www.virustotal.com/gui/url/fbda3a844752ed00c5543da4730e3e9dd7fbcb6efb3c7e4954d41823329fe258) *(Verdict: 0/97 malicious)*
  - [https://stmellitus.ac.uk/contact](https://www.virustotal.com/gui/url/2833ca07b8b4260427bf1cd7786035eed765b3ba6e72a6387d6dcba127b7e72d) *(Verdict: 0/97 malicious)*
  - [http://assets.stmellitus.ac.uk/](https://www.virustotal.com/gui/url/8f4be02ee0c999e2eb2b7289c766160b1e24e89c602dab6f0c4adf9b69e02219) *(Verdict: 0/97 malicious)*
  - [https://stmellitus.ac.uk/ordinand-placements](https://www.virustotal.com/gui/url/8161114df65d19ee41fac19bd691c2236b31b00b339a8bd98d2b9e62b91fdebc) *(Verdict: 0/96 malicious)*
  - [https://stmellitus.ac.uk/staff/bishop-guli-francis-dehqani](https://www.virustotal.com/gui/url/0cee6d54bfa91cad73afcc5f6713bc857f9bae27c1b635d08c52b680ad22e68e) *(Verdict: 0/96 malicious)*
  - [https://stmellitus.ac.uk/study/routes/ordination-training](https://www.virustotal.com/gui/url/11c39d811c49a84b449841e59c7dfe95c16d8d471cb2b264dfa27e3fea6d02f5) *(Verdict: 0/92 malicious)*
- **IP / Domain Resolutions**:
  - [144.126.235.164](https://www.virustotal.com/gui/ip-address/144.126.235.164) *(Date: 2025-06-24)*
  - [134.209.28.194](https://www.virustotal.com/gui/ip-address/134.209.28.194) *(Date: 2025-03-26)*
  - [68.183.44.250](https://www.virustotal.com/gui/ip-address/68.183.44.250) *(Date: 2021-11-11)*
  - [23.185.0.3](https://www.virustotal.com/gui/ip-address/23.185.0.3) *(Date: 2019-12-07)*
  - [23.185.0.2](https://www.virustotal.com/gui/ip-address/23.185.0.2) *(Date: 2018-08-04)*
  - [52.210.129.85](https://www.virustotal.com/gui/ip-address/52.210.129.85) *(Date: 2017-11-30)*
- **Subdomains**:
  - [stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stmellitus.ac.uk)
  - [stage.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/stage.stmellitus.ac.uk)
  - [uat.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/uat.stmellitus.ac.uk)
  - [old.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/old.stmellitus.ac.uk)
  - [assets.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/assets.stmellitus.ac.uk)
  - [staging.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/staging.stmellitus.ac.uk)
  - [autodiscover.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/autodiscover.stmellitus.ac.uk)
  - [meet.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/meet.stmellitus.ac.uk)
  - [sip.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/sip.stmellitus.ac.uk)
  - [www.stmellitus.ac.uk](https://www.virustotal.com/gui/domain/www.stmellitus.ac.uk)
---
## Target (DOMAIN): [stmellituscollege.ac.uk](https://www.virustotal.com/gui/domain/stmellituscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---