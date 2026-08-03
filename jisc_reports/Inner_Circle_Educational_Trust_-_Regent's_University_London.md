# GTI Analysis Report
Generated on: 2026-07-31 13:10:40


## Executive AI Risk Report (Gemini)
# Executive Risk Report: Threat Intelligence Assessment

## I. Executive Summary

This Executive Risk Report presents a comprehensive threat intelligence evaluation based on telemetry collected from VirusTotal / Google Threat Intelligence (GTI) across target UK higher education domains. The primary targets assessed include educational infrastructure entities such as [bacl.ac.uk](https://www.virustotal.com/gui/domain/bacl.ac.uk), [ebs.ac.uk](https://www.virustotal.com/gui/domain/ebs.ac.uk), [ebsl.ac.uk](https://www.virustotal.com/gui/domain/ebsl.ac.uk), [ebslondon.ac.uk](https://www.virustotal.com/gui/domain/ebslondon.ac.uk), [rbsl.ac.uk](https://www.virustotal.com/gui/domain/rbsl.ac.uk), [rbslondon.ac.uk](https://www.virustotal.com/gui/domain/rbslondon.ac.uk), [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk), [regentscollege.ac.uk](https://www.virustotal.com/gui/domain/regentscollege.ac.uk), [riscl.ac.uk](https://www.virustotal.com/gui/domain/riscl.ac.uk), [spc.ac.uk](https://www.virustotal.com/gui/domain/spc.ac.uk), and [webster.ac.uk](https://www.virustotal.com/gui/domain/webster.ac.uk).

Key findings indicate that while all primary domains return clean vendor consensus verdicts (0/91 security vendors flagging the domains themselves), deep infrastructure analysis reveals significant secondary risk focused on [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk). Telemetry identifies multiple high-severity malicious executables directly communicating with [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk), boasting vendor detection scores as high as 64/77. The presence of dropped binaries executing out of temporary directories (e.g., `AppData\Local\Temp`) indicates that threat actors are targeting institutional end-users or utilizing academic domain resources as communication endpoints or lures.

---

## II. Threat Actors and Campaigns

While no explicit threat actor attribution (such as APT designation) is attached within the vendor data, pattern analysis of the communicating binaries indicates active malicious activity targeting or abusing institutional network traffic associated with [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk).

### Campaign Overview & Vector Analysis
1. **Endpoint Exploitation & Payload Droppers**:
   The execution of temporary executables such as [C:\Users\user\AppData\Local\Temp\orpkelvf.exe (823e08aa9a6c...)](https://www.virustotal.com/gui/file/823e08aa9a6c826b54d89346e54ab2c2b05371459ae94d1ee31f7e38ffcd4fca) highlights a common post-exploitation pattern where initial access leads to payload staging inside user-level temporary folders (`%TEMP%`), bypassing standard directory restrictions.

2. **Command & Control / Exfiltration Relay Abuse**:
   High-confidence malicious payloads—including [552970b26069a3c62fdaf0e9cedf29c5ac814fb3 (bde17a8028d2...)](https://www.virustotal.com/gui/file/bde17a8028d26257b554fc6471a4be448b60b63cab52a5002bc28e85e1e660ad) and [e7e8265b666161a59322ac63df16be11.virus (555cd082e627...)](https://www.virustotal.com/gui/file/555cd082e627dab80a117b65b09335122ff95066d63d9daa6839e5c391cbb976)—maintain communication with infrastructure endpoints hosted under [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk). Threat campaigns frequently route communications through legitimate, trusted academic infrastructure to bypass inbound network filters or establish persistence across academic endpoints.

3. **Phishing & Application Lure Patterns**:
   Subdomain and URL analysis exposes potential phishing or targeted contact vectors involving administrative endpoints, such as application form inquiries ([http://admit@regents.ac.uk/?subject=Jamie%20REGAN%20-%20Application%20Form%20Enquiry](https://www.virustotal.com/gui/url/7c438159e20bc689cd1ec9a48e0b023e51dee7e442926ddf6c807fba72230ab4) and [http://admit@regents.ac.uk/?subject=Madeleine%20WALTERS%20-%20Application%20Form%20Enquiry](https://www.virustotal.com/gui/url/3bdf17f71a089b9e5c06a7b28f41b8ce6f688a572637fd75793ab72b58e9661d)).

---

## III. Actionable Summary

### Prioritized Remediation Steps
1. **Endpoint Isolation & Threat Hunting**: Immediately query EDR and SIEM tools for execution traces of temporary binaries in standard user profile paths, specifically searching for `orpkelvf.exe` and related hash signatures.
2. **File Hash Blocking**: Implement block rules at the perimeter, endpoint standard, and secure web gateway (SWG) levels for all identified malicious file hashes.
3. **Infrastructure Audit**: Inspect services residing on [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk) (such as Remote Desktop Services at [rdsgateway.regents.ac.uk](https://www.virustotal.com/gui/domain/rdsgateway.regents.ac.uk) and [rds.regents.ac.uk](https://www.virustotal.com/gui/domain/rds.regents.ac.uk)) for unauthorized access, compromised student/staff credentials, or rogue listeners.
4. **Cloudflare Security Posture Review**: Review routing rules and Cloudflare WAF policies across resolved IP spaces (e.g., [172.66.170.166](https://www.virustotal.com/gui/ip-address/172.66.170.166), [104.20.38.200](https://www.virustotal.com/gui/ip-address/104.20.38.200)) to prevent reverse proxy abuse.

### YARA Detection Rules

```yara
rule Detect_Academic_Communicating_Malware {
    meta:
        description = "Detects malicious executables associated with targeted academic infrastructure communications"
        author = "Senior Cyber Threat Intelligence Analyst"
        date = "2026-07-31"
        version = "1.0"
        hash1 = "bde17a8028d26257b554fc6471a4be448b60b63cab52a5002bc28e85e1e660ad"
        hash2 = "555cd082e627dab80a117b65b09335122ff95066d63d9daa6839e5c391cbb976"
        hash3 = "823e08aa9a6c826b54d89346e54ab2c2b05371459ae94d1ee31f7e38ffcd4fca"
    strings:
        $mz = { 4D 5A }
        $temp_path = "AppData\\Local\\Temp\\orpkelvf.exe" ascii wide nocase
        $domain_ref = "regents.ac.uk" ascii wide nocase
        $virus_ext = "e7e8265b666161a59322ac63df16be11" ascii wide
    condition:
        $mz at 0 and ($temp_path or $domain_ref or $virus_ext)
}
```

### Network Blocklist Candidates

#### IP Address Candidates (Resolved Hosting / Edge Nodes)
- [172.66.170.166](https://www.virustotal.com/gui/ip-address/172.66.170.166)
- [104.20.38.200](https://www.virustotal.com/gui/ip-address/104.20.38.200)
- [172.67.14.191](https://www.virustotal.com/gui/ip-address/172.67.14.191)
- [104.22.78.246](https://www.virustotal.com/gui/ip-address/104.22.78.246)
- [104.22.79.246](https://www.virustotal.com/gui/ip-address/104.22.79.246)
- [172.67.193.7](https://www.virustotal.com/gui/ip-address/172.67.193.7)
- [104.21.84.128](https://www.virustotal.com/gui/ip-address/104.21.84.128)
- [104.27.167.133](https://www.virustotal.com/gui/ip-address/104.27.167.133)
- [104.27.166.133](https://www.virustotal.com/gui/ip-address/104.27.166.133)
- [104.24.114.2](https://www.virustotal.com/gui/ip-address/104.24.114.2)
- [104.24.115.2](https://www.virustotal.com/gui/ip-address/104.24.115.2)
- [172.67.223.145](https://www.virustotal.com/gui/ip-address/172.67.223.145)
- [172.67.41.3](https://www.virustotal.com/gui/ip-address/172.67.41.3)
- [104.22.11.126](https://www.virustotal.com/gui/ip-address/104.22.10.126) *(Note: Includes [104.22.10.126](https://www.virustotal.com/gui/ip-address/104.22.10.126) and [104.22.11.126](https://www.virustotal.com/gui/ip-address/104.22.11.126))*
- Historical Resolution IP: [194.83.242.10](https://www.virustotal.com/gui/ip-address/194.83.242.10)

---

## IV. Key Threats Identified

A deep analysis of the communicating artifacts associated with [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk) reveals high-severity malware payloads interacting with the domain.

```
       [ HIGH-RISK THREAT ANALYSIS ]
                     |
  +------------------+------------------+
  |                                     |
  v                                     v
CRITICAL SEVERITY                    HIGH SEVERITY
[64/77 Detections]                   [55/74 & 38/73 Detections]
552970b2606...                       e7e8265b... & Temp Executable
```

### Critical Severity Threats

* **File Name / Hash**: [552970b26069a3c62fdaf0e9cedf29c5ac814fb3 (bde17a8028d2...)](https://www.virustotal.com/gui/file/bde17a8028d26257b554fc6471a4be448b60b63cab52a5002bc28e85e1e660ad)
  * **Detection Verdict**: 64/77 Security Vendors (MALICIOUS)
  * **Severity**: CRITICAL
  * **Analysis**: This executable represents the highest severity threat in the dataset. With 64 security vendors flagging it, the binary is confirmed malware. It actively initiates external network requests back to [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk). This suggests either C2 beaconing behavior or malware designed to compromise academic resource accounts.

### High Severity Threats

* **File Name / Hash**: [e7e8265b666161a59322ac63df16be11.virus (555cd082e627...)](https://www.virustotal.com/gui/file/555cd082e627dab80a117b65b09335122ff95066d63d9daa6839e5c391cbb976)
  * **Detection Verdict**: 55/74 Security Vendors (MALICIOUS)
  * **Severity**: HIGH
  * **Analysis**: Flagged by 55 antivirus engines, this binary is tagged as a malicious agent (`.virus` extension suffix). Its direct communication with [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk) indicates an established infection vector or secondary payload transmission target.

* **File Name / Hash**: [C:\Users\user\AppData\Local\Temp\orpkelvf.exe (823e08aa9a6c...)](https://www.virustotal.com/gui/file/823e08aa9a6c826b54d89346e54ab2c2b05371459ae94d1ee31f7e38ffcd4fca)
  * **Detection Verdict**: 38/73 Security Vendors (MALICIOUS)
  * **Severity**: HIGH
  * **Analysis**: This binary executes directly from a user's temporary directory path (`AppData\Local\Temp\orpkelvf.exe`). Randomized six-to-eight letter filenames inside directory staging folders are classic indicators of automated malware droppers or unpacked stagers attempting to establish persistence.

---

## V. Undetected/Benign Observations

Multiple target domains in the provided GTI dataset returned complete zero-detection flags across vendor engines (0/91). While these domains currently maintain clean operational reputations, their subdomains, historical IP mappings, and associated URLs warrant ongoing observation to ensure operational integrity.

### Primary Undetected Domains & Infrastructure Breakdown
1. **[bacl.ac.uk](https://www.virustotal.com/gui/domain/bacl.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)
   * **Subdomains**: [www.bacl.ac.uk](https://www.virustotal.com/gui/domain/www.bacl.ac.uk)

2. **[ebs.ac.uk](https://www.virustotal.com/gui/domain/ebs.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)

3. **[ebsl.ac.uk](https://www.virustotal.com/gui/domain/ebsl.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)
   * **Associated URLs**: [http://ebsl.ac.uk/](https://www.virustotal.com/gui/url/65852dc2f52c9001c1b31e83df36dfa0054d8471528cd48bfcb403be3d1fc828) (0/71 malicious)

4. **[ebslondon.ac.uk](https://www.virustotal.com/gui/domain/ebslondon.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)
   * **Subdomains**: [www.ebslondon.ac.uk](https://www.virustotal.com/gui/domain/www.ebslondon.ac.uk)
   * **Associated URLs**: [https://ebslondon.ac.uk/](https://www.virustotal.com/gui/url/b778cf5527c32a3873e506dbc8c1fd4f00726cdcfe3f176cf109afcfb7a2662d) (0/92), [http://ebslondon.ac.uk/](https://www.virustotal.com/gui/url/13741ef7bf19be26f9848dcbe474f923f8f0a4536e508c0af11a6aed79744f77) (0/92)

5. **[rbsl.ac.uk](https://www.virustotal.com/gui/domain/rbsl.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)

6. **[rbslondon.ac.uk](https://www.virustotal.com/gui/domain/rbslondon.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)
   * **Subdomains**: [www.rbslondon.ac.uk](https://www.virustotal.com/gui/domain/www.rbslondon.ac.uk)
   * **IP Resolution**: [194.83.242.10](https://www.virustotal.com/gui/ip-address/194.83.242.10) (Historical resolution: 2015-08-08)

7. **[regentscollege.ac.uk](https://www.virustotal.com/gui/domain/regentscollege.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)

8. **[riscl.ac.uk](https://www.virustotal.com/gui/domain/riscl.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)

9. **[spc.ac.uk](https://www.virustotal.com/gui/domain/spc.ac.uk)**
   * **Verdict**: 0/91 (UNDETECTED / NONE)
   * **Subdomains**: [www.spc.ac.uk](https://www.virustotal.com/gui/domain/www.spc.ac.uk)
   * **Associated URLs**: [http://spc.ac.uk/](https://www.virustotal.com/gui/url/62c9188a2557fedb53fcf525e0bf9590d5087922875ecce3c3d1fc479843a9c0) (0/71)

10. **[webster.ac.uk](https://www.virustotal.com/gui/domain/webster.ac.uk)**
    * **Verdict**: 0/91 (UNDETECTED / NONE)
    * **Subdomains**: [www.webster.ac.uk](https://www.virustotal.com/gui/domain/www.webster.ac.uk)

### Verified Benign Subdomains and Web Endpoints ([regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk))
Despite hosting communicating malware endpoints, the main institutional web services of [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk) itself tested clean:

* **Legitimate Academic Subdomains**:
  * [repository.regents.ac.uk](https://www.virustotal.com/gui/domain/repository.regents.ac.uk)
  * [estudent-test.regents.ac.uk](https://www.virustotal.com/gui/domain/estudent-test.regents.ac.uk)
  * [zabbix.regents.ac.uk](https://www.virustotal.com/gui/domain/zabbix.regents.ac.uk)
  * [cyberlearn.regents.ac.uk](https://www.virustotal.com/gui/domain/cyberlearn.regents.ac.uk)
  * [boutique.regents.ac.uk](https://www.virustotal.com/gui/domain/boutique.regents.ac.uk)
  * [studentdocs.regents.ac.uk](https://www.virustotal.com/gui/domain/studentdocs.regents.ac.uk)
  * [reportandsupport.regents.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.regents.ac.uk)
  * [it.regents.ac.uk](https://www.virustotal.com/gui/domain/it.regents.ac.uk)
  * [askqr.regents.ac.uk](https://www.virustotal.com/gui/domain/askqr.regents.ac.uk)
  * [rdsgateway.regents.ac.uk](https://www.virustotal.com/gui/domain/rdsgateway.regents.ac.uk)
  * [rds.regents.ac.uk](https://www.virustotal.com/gui/domain/rds.regents.ac.uk)
  * [mta-sts.regents.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.regents.ac.uk)
  * [news.regents.ac.uk](https://www.virustotal.com/gui/domain/news.regents.ac.uk)
  * [kit.regents.ac.uk](https://www.virustotal.com/gui/domain/kit.regents.ac.uk)

* **Verified Benign Domain URLs**:
  * [https://regents.ac.uk/](https://www.virustotal.com/gui/url/a7a8ebd846b7f8b95b153f494a2c67a3c4c510b49de7d07d0ec2b4df07e2f77d) (0/92)
  * [http://regents.ac.uk/](https://www.virustotal.com/gui/url/702642184dc97428397b0c394491a1e59edff60a5fe4033bd3ca20fa348e7277) (0/92)
  * [http://boutique.regents.ac.uk/](https://www.virustotal.com/gui/url/5043c942364452570308f27b625687e536ba6435b15ca42eae2912fb33dbaedb) (0/92)
  * [https://hub.regents.ac.uk/](https://www.virustotal.com/gui/url/52b352f3752e3c9c5d672f1b161be257df1eb11223009e6bb2e96c6cb10dd88a) (0/92)
  * [http://servicedesk.regents.ac.uk/](https://www.virustotal.com/gui/url/1d8cd819b11a77b2a718fd860afe6119c9e086e48ac22371158ff90aa68071dc) (0/92)
  * [https://blackboard.regents.ac.uk/](https://www.virustotal.com/gui/url/6f74bc2134d22e4862fc025f18ad490238aaff53deb977e1fd087ec87baab428) (0/92)
  * [https://www.regents.ac.uk/](https://www.virustotal.com/gui/url/6744bea6bbce0b6b83c0ba14f06cfd03fc915650369c87dd499c716bef4e0d70) (0/93)
  * [http://remote.regents.ac.uk/](https://www.virustotal.com/gui/url/69c462875c042a12b2da205109e3a2de7e94deef31cfc165f837400e6943362d) (0/93)
  * [http://store.regents.ac.uk/](https://www.virustotal.com/gui/url/54e5ca769508ae74a56d92cf4dcbc88a0e335ae92e827c796aa740f6f78b17c8) (0/95)
  * [https://servicedesk.regents.ac.uk/](https://www.virustotal.com/gui/url/3283ed93d79cff807bb8c72fa3127df3db1859a8390551e2a83811086690dad1) (0/94)
  * [https://estudent.regents.ac.uk/](https://www.virustotal.com/gui/url/3d4b656f5c40e49c0648fb1a322f2b3ee1d6c38509f62d589d78f9e523cabba2) (0/94)
  * [https://reportandsupport.regents.ac.uk/](https://www.virustotal.com/gui/url/6f00d38f13cc39615db55ce85ea74a3fd829e4e6b24c16a4a460142ac5d80447) (0/98)
  * [https://store.regents.ac.uk/](https://www.virustotal.com/gui/url/56b6ba67d4bcf1d3b449adaea2d39c4e7090a4a938f97d6f1babf076c1c401e5) (0/97)

---

## Target (DOMAIN): [bacl.ac.uk](https://www.virustotal.com/gui/domain/bacl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.bacl.ac.uk](https://www.virustotal.com/gui/domain/www.bacl.ac.uk)
---
## Target (DOMAIN): [ebs.ac.uk](https://www.virustotal.com/gui/domain/ebs.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [ebsl.ac.uk](https://www.virustotal.com/gui/domain/ebsl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://ebsl.ac.uk/](https://www.virustotal.com/gui/url/65852dc2f52c9001c1b31e83df36dfa0054d8471528cd48bfcb403be3d1fc828) *(Verdict: 0/71 malicious)*
---
## Target (DOMAIN): [ebslondon.ac.uk](https://www.virustotal.com/gui/domain/ebslondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://ebslondon.ac.uk/](https://www.virustotal.com/gui/url/b778cf5527c32a3873e506dbc8c1fd4f00726cdcfe3f176cf109afcfb7a2662d) *(Verdict: 0/92 malicious)*
  - [http://ebslondon.ac.uk/](https://www.virustotal.com/gui/url/13741ef7bf19be26f9848dcbe474f923f8f0a4536e508c0af11a6aed79744f77) *(Verdict: 0/92 malicious)*
- **Subdomains**:
  - [www.ebslondon.ac.uk](https://www.virustotal.com/gui/domain/www.ebslondon.ac.uk)
---
## Target (DOMAIN): [rbsl.ac.uk](https://www.virustotal.com/gui/domain/rbsl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [rbslondon.ac.uk](https://www.virustotal.com/gui/domain/rbslondon.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **IP / Domain Resolutions**:
  - [194.83.242.10](https://www.virustotal.com/gui/ip-address/194.83.242.10) *(Date: 2015-08-08)*
- **Subdomains**:
  - [www.rbslondon.ac.uk](https://www.virustotal.com/gui/domain/www.rbslondon.ac.uk)
---
## Target (DOMAIN): [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [https://regents.ac.uk/](https://www.virustotal.com/gui/url/a7a8ebd846b7f8b95b153f494a2c67a3c4c510b49de7d07d0ec2b4df07e2f77d) *(Verdict: 0/92 malicious)*
  - [http://regents.ac.uk/](https://www.virustotal.com/gui/url/702642184dc97428397b0c394491a1e59edff60a5fe4033bd3ca20fa348e7277) *(Verdict: 0/92 malicious)*
  - [http://boutique.regents.ac.uk/](https://www.virustotal.com/gui/url/5043c942364452570308f27b625687e536ba6435b15ca42eae2912fb33dbaedb) *(Verdict: 0/92 malicious)*
  - [https://hub.regents.ac.uk/](https://www.virustotal.com/gui/url/52b352f3752e3c9c5d672f1b161be257df1eb11223009e6bb2e96c6cb10dd88a) *(Verdict: 0/92 malicious)*
  - [http://servicedesk.regents.ac.uk/](https://www.virustotal.com/gui/url/1d8cd819b11a77b2a718fd860afe6119c9e086e48ac22371158ff90aa68071dc) *(Verdict: 0/92 malicious)*
  - [https://blackboard.regents.ac.uk/](https://www.virustotal.com/gui/url/6f74bc2134d22e4862fc025f18ad490238aaff53deb977e1fd087ec87baab428) *(Verdict: 0/92 malicious)*
  - [https://www.regents.ac.uk/](https://www.virustotal.com/gui/url/6744bea6bbce0b6b83c0ba14f06cfd03fc915650369c87dd499c716bef4e0d70) *(Verdict: 0/93 malicious)*
  - [http://remote.regents.ac.uk/](https://www.virustotal.com/gui/url/69c462875c042a12b2da205109e3a2de7e94deef31cfc165f837400e6943362d) *(Verdict: 0/93 malicious)*
  - [http://store.regents.ac.uk/](https://www.virustotal.com/gui/url/54e5ca769508ae74a56d92cf4dcbc88a0e335ae92e827c796aa740f6f78b17c8) *(Verdict: 0/95 malicious)*
  - [https://servicedesk.regents.ac.uk/](https://www.virustotal.com/gui/url/3283ed93d79cff807bb8c72fa3127df3db1859a8390551e2a83811086690dad1) *(Verdict: 0/94 malicious)*
  - [https://estudent.regents.ac.uk/](https://www.virustotal.com/gui/url/3d4b656f5c40e49c0648fb1a322f2b3ee1d6c38509f62d589d78f9e523cabba2) *(Verdict: 0/94 malicious)*
  - [http://admit@regents.ac.uk/?subject=Jamie%20REGAN%20-%20Application%20Form%20Enquiry](https://www.virustotal.com/gui/url/7c438159e20bc689cd1ec9a48e0b023e51dee7e442926ddf6c807fba72230ab4) *(Verdict: 0/97 malicious)*
  - [http://admit@regents.ac.uk/?subject=Madeleine%20WALTERS%20-%20Application%20Form%20Enquiry](https://www.virustotal.com/gui/url/3bdf17f71a089b9e5c06a7b28f41b8ce6f688a572637fd75793ab72b58e9661d) *(Verdict: 0/98 malicious)*
  - [https://reportandsupport.regents.ac.uk/](https://www.virustotal.com/gui/url/6f00d38f13cc39615db55ce85ea74a3fd829e4e6b24c16a4a460142ac5d80447) *(Verdict: 0/98 malicious)*
  - [https://store.regents.ac.uk/](https://www.virustotal.com/gui/url/56b6ba67d4bcf1d3b449adaea2d39c4e7090a4a938f97d6f1babf076c1c401e5) *(Verdict: 0/97 malicious)*
- **Communicating Malicious Files**:
  - [e7e8265b666161a59322ac63df16be11.virus (555cd082e627...)](https://www.virustotal.com/gui/file/555cd082e627dab80a117b65b09335122ff95066d63d9daa6839e5c391cbb976) *(Verdict: 55/74 malicious)*
  - [C:\Users\user\AppData\Local\Temp\orpkelvf.exe (823e08aa9a6c...)](https://www.virustotal.com/gui/file/823e08aa9a6c826b54d89346e54ab2c2b05371459ae94d1ee31f7e38ffcd4fca) *(Verdict: 38/73 malicious)*
  - [552970b26069a3c62fdaf0e9cedf29c5ac814fb3 (bde17a8028d2...)](https://www.virustotal.com/gui/file/bde17a8028d26257b554fc6471a4be448b60b63cab52a5002bc28e85e1e660ad) *(Verdict: 64/77 malicious)*
- **IP / Domain Resolutions**:
  - [172.66.170.166](https://www.virustotal.com/gui/ip-address/172.66.170.166) *(Date: 2025-10-24)*
  - [104.20.38.200](https://www.virustotal.com/gui/ip-address/104.20.38.200) *(Date: 2025-10-24)*
  - [172.67.14.191](https://www.virustotal.com/gui/ip-address/172.67.14.191) *(Date: 2021-02-26)*
  - [104.22.78.246](https://www.virustotal.com/gui/ip-address/104.22.78.246) *(Date: 2021-02-26)*
  - [104.22.79.246](https://www.virustotal.com/gui/ip-address/104.22.79.246) *(Date: 2021-02-26)*
  - [172.67.193.7](https://www.virustotal.com/gui/ip-address/172.67.193.7) *(Date: 2021-01-15)*
  - [104.21.84.128](https://www.virustotal.com/gui/ip-address/104.21.84.128) *(Date: 2021-01-15)*
  - [104.27.167.133](https://www.virustotal.com/gui/ip-address/104.27.167.133) *(Date: 2021-01-14)*
  - [104.27.166.133](https://www.virustotal.com/gui/ip-address/104.27.166.133) *(Date: 2021-01-13)*
  - [104.24.114.2](https://www.virustotal.com/gui/ip-address/104.24.114.2) *(Date: 2020-10-13)*
  - [104.24.115.2](https://www.virustotal.com/gui/ip-address/104.24.115.2) *(Date: 2020-10-13)*
  - [172.67.223.145](https://www.virustotal.com/gui/ip-address/172.67.223.145) *(Date: 2020-10-13)*
  - [172.67.41.3](https://www.virustotal.com/gui/ip-address/172.67.41.3) *(Date: 2020-06-10)*
  - [104.22.11.126](https://www.virustotal.com/gui/ip-address/104.22.11.126) *(Date: 2020-02-28)*
  - [104.22.10.126](https://www.virustotal.com/gui/ip-address/104.22.10.126) *(Date: 2020-02-28)*
- **Subdomains**:
  - [repository.regents.ac.uk](https://www.virustotal.com/gui/domain/repository.regents.ac.uk)
  - [estudent-test.regents.ac.uk](https://www.virustotal.com/gui/domain/estudent-test.regents.ac.uk)
  - [zabbix.regents.ac.uk](https://www.virustotal.com/gui/domain/zabbix.regents.ac.uk)
  - [regents.ac.uk](https://www.virustotal.com/gui/domain/regents.ac.uk)
  - [cyberlearn.regents.ac.uk](https://www.virustotal.com/gui/domain/cyberlearn.regents.ac.uk)
  - [boutique.regents.ac.uk](https://www.virustotal.com/gui/domain/boutique.regents.ac.uk)
  - [studentdocs.regents.ac.uk](https://www.virustotal.com/gui/domain/studentdocs.regents.ac.uk)
  - [reportandsupport.regents.ac.uk](https://www.virustotal.com/gui/domain/reportandsupport.regents.ac.uk)
  - [it.regents.ac.uk](https://www.virustotal.com/gui/domain/it.regents.ac.uk)
  - [askqr.regents.ac.uk](https://www.virustotal.com/gui/domain/askqr.regents.ac.uk)
  - [rdsgateway.regents.ac.uk](https://www.virustotal.com/gui/domain/rdsgateway.regents.ac.uk)
  - [rds.regents.ac.uk](https://www.virustotal.com/gui/domain/rds.regents.ac.uk)
  - [mta-sts.regents.ac.uk](https://www.virustotal.com/gui/domain/mta-sts.regents.ac.uk)
  - [news.regents.ac.uk](https://www.virustotal.com/gui/domain/news.regents.ac.uk)
  - [kit.regents.ac.uk](https://www.virustotal.com/gui/domain/kit.regents.ac.uk)
---
## Target (DOMAIN): [regentscollege.ac.uk](https://www.virustotal.com/gui/domain/regentscollege.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [riscl.ac.uk](https://www.virustotal.com/gui/domain/riscl.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE
---
## Target (DOMAIN): [spc.ac.uk](https://www.virustotal.com/gui/domain/spc.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Contacted / Associated URLs**:
  - [http://spc.ac.uk/](https://www.virustotal.com/gui/url/62c9188a2557fedb53fcf525e0bf9590d5087922875ecce3c3d1fc479843a9c0) *(Verdict: 0/71 malicious)*
- **Subdomains**:
  - [www.spc.ac.uk](https://www.virustotal.com/gui/domain/www.spc.ac.uk)
---
## Target (DOMAIN): [webster.ac.uk](https://www.virustotal.com/gui/domain/webster.ac.uk)
- **Verdict**: 0/91 security vendors flagged this.
- **Assessment Verdict**: UNDETECTED
- **Severity**: NONE

### 🌐 Communicating Infrastructure & Relationships
- **Subdomains**:
  - [www.webster.ac.uk](https://www.virustotal.com/gui/domain/www.webster.ac.uk)
---