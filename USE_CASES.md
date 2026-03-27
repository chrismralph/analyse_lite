# Analyse Lite: Security Operations Use Cases

> [!TIP]
> **Native Execution:** The workflows described below can be executed using the standalone `analyse_lite.py` script OR natively within the master toolkit via `python3 -m gti analyse`.

The `analyse-lite` tool has been engineered to drastically reduce the friction between collecting raw indicator data and presenting actionable, executive-level Threat Intelligence. 

Below are the primary operational use cases demonstrating how analysts can utilize the tool to optimize their workflows.

---

## 1. Automated Bulk IoC Extraction & Enrichment
**The Scenario:** A Tier 1 analyst receives an unstructured threat report, a memory dump, or a messy CSV (e.g., `2026-03-24_ZEISS-IoC.csv`) filled with thousands of lines of log data, text, and mixed file hashes. Extracting the real IoCs by hand is tedious and error-prone.

**The Solution:** The analyst feeds the raw file directly into `analyse-lite`.
```bash
python3 analyse_lite.py --hash-file messy_logs.csv
```
**How it works under the hood:**
- **Regex Extraction:** The script scans every line of the document and perfectly isolates any valid MD5, SHA-1, and SHA-256 strings, ignoring all surrounding garbage text.
- **Mathematical Deduplication:** It drops the identified hashes into an in-memory Set; if the messy file contains 4,000 lines but only 12 unique indicators, exactly 12 lookups are staged.
- **Asynchronous Execution:** It utilizes a `ThreadPoolExecutor` to simultaneously hit the VT API, parsing the 12 hashes in seconds rather than processing them sequentially.

---

## 2. Zero-Click Executive Briefing Generation (Gemini AI)
**The Scenario:** Incident Response has isolated 15 novel malware payloads during an active containment. The CISO requests an immediate situational briefing on what the payloads do, who they belong to, and the overall consensus risk. 

**The Solution:** The analyst generates a synthesized Markdown report utilizing the integrated Gemini 2.5 Flash pipeline.
```bash
python3 analyse_lite.py --hash-file payloads.txt --report --gemini
```
**How it works under the hood:**
- **Relationship Mapping:** As `analyse-lite` looks up the hashes, any file flagged as `MALICIOUS` triggers automatic secondary queries. The tool traverses the VirusTotal STIX graph to pull down any documented **Threat Actors** and **Campaigns** associated with the binaries.
- **Deep-Linking:** Found entities are woven into the Markdown report with direct GUI URL links (`/gui/collection/threat-actor--<id>`), giving leadership immediate one-click visual proof.
- **AI Synthesis:** The entire aggregated intelligence context is silently handed to Google's `gemini-2.5-flash` model, which enforces an explicit, 5-part hierarchical brief:
  1. Executive Summary
  2. Threat Actors & Campaigns
  3. Actionable Mitigation Summary
  4. Key Threats Identified
  5. Undetected/Benign Observations
  This brief is then injected securely at the top of the generated Markdown file.

---

## 3. High-Velocity Quota Management & Caching
**The Scenario:** A Threat Hunting team is periodically rescanning a master list of 500 historical indicators. Re-querying them every day would burn through their organizational API quota or trigger rate limiting.

**The Solution:** The tool relies on intelligent local caching logic housed in `~/.gti_tool/cache/analyse/`.
```bash
python3 analyse_lite.py --hash-file master_list.txt 
```
**How it works under the hood:**
- **Cache Hits:** If a hash was previously queried, `analyse-lite` instantly retrieves the JSON locally, resulting in **zero** network calls and zero API quota consumption.
- **Enforced Refreshes:** If the SOC wants to know if a generic trojan from last month has recently been attributed to a specific APT, they add the `--force` flag. This bypasses the local cache, forcing a fresh API pull to identify new relationships and Threat Actor associations.

---

## 4. Headless Automation via NDJSON
**The Scenario:** A Security Engineering team wants to integrate GTI analysis directly into a SOAR playbook (like Splunk SOAR or Cortex XSOAR) without dealing with CLI prompts or verbose logging.

**The Solution:** Executing the script with silent machine-readable outputs.
```bash
python3 analyse_lite.py --hash-file automated_feed.txt --raw > results.ndjson
```
**How it works under the hood:**
- All human-readable terminal updates (`sys.stderr`) are suppressed.
- The output `stdout` is exclusively formatted as single-line JSON objects, making it perfectly tailored for programmatic ingestion (`jq`), dashboard data lakes, or subsequent automation pipelines.
