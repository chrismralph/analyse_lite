#!/usr/bin/env python3
"""
Splunk Phantom / SOAR Connector for Google Threat Intelligence (GTI / VirusTotal)
Analyse-Lite SOAR Action Implementation.
"""

import sys
import os
import json
import base64
import hashlib
import time
import re
import ipaddress
from datetime import datetime

# Phantom SOAR BaseConnector Imports with fallback for standalone/mock testing
try:
    import phantom.app as phantom
    from phantom.base_connector import BaseConnector
    from phantom.action_result import ActionResult
    from phantom.vault import Vault
    PHANTOM_ENV = True
except ImportError:
    PHANTOM_ENV = False

    class ActionResult(dict):
        def __init__(self, param=None):
            super().__init__()
            self.param = param or {}
            self.data = []
            self.summary = {}
            self.status = False
            self.message = ""

        def set_status(self, status, message=""):
            self.status = status
            self.message = message
            return status

        def add_data(self, item):
            self.data.append(item)

        def update_summary(self, summary_dict):
            self.summary.update(summary_dict)

        def get_status(self):
            return self.status

        def get_message(self):
            return self.message

        def get_data(self):
            return self.data

        def get_summary(self):
            return self.summary

    class BaseConnector:
        def __init__(self):
            self._action_results = []
            self._config = {}

        def initialize(self):
            return True

        def finalize(self):
            return True

        def get_config(self):
            return self._config

        def set_config(self, cfg):
            self._config = cfg

        def add_action_result(self, action_result):
            self._action_results.append(action_result)
            return action_result

        def save_progress(self, msg):
            sys.stderr.write(f"[PROGRESS] {msg}\n")

        def debug_print(self, tag, msg=""):
            sys.stderr.write(f"[DEBUG] {tag}: {msg}\n")

        def error_print(self, tag, msg=""):
            sys.stderr.write(f"[ERROR] {tag}: {msg}\n")

    class phantom:
        APP_SUCCESS = True
        APP_ERROR = False
        
    class Vault:
        @staticmethod
        def get_file_info(vault_id):
            return []

import requests
from analyse_lite_consts import *

# Google GenAI import (optional)
try:
    from google import genai
    HAS_GENAI = True
except ImportError:
    HAS_GENAI = False


class AnalyseLiteConnector(BaseConnector):
    """
    Splunk Phantom / SOAR Connector implementing Google Threat Intelligence (GTI / VirusTotal)
    Analyse-Lite automated investigation, enrichment, and AI-driven triage actions.
    """

    def __init__(self):
        super(AnalyseLiteConnector, self).__init__()
        self._api_key = None
        self._gemini_api_key = None
        self._verify_ssl = True
        self._session = None

    def initialize(self):
        """
        Initializes configuration and HTTP session.
        """
        config = self.get_config()
        self._api_key = config.get("api_key")
        self._gemini_api_key = config.get("gemini_api_key") or os.environ.get("GEMINI_API_KEY")
        self._verify_ssl = config.get("verify_server_cert", True)

        self._session = requests.Session()
        self._session.headers.update({
            "Accept": "application/json",
            "x-tool": DEFAULT_TOOL_HEADER
        })
        if self._api_key:
            self._session.headers.update({"X-Apikey": self._api_key})

        return phantom.APP_SUCCESS

    def finalize(self):
        """
        Cleanup on connector shutdown.
        """
        if self._session:
            self._session.close()
        return phantom.APP_SUCCESS

    def _get_headers(self, override_key=None):
        headers = {
            "Accept": "application/json",
            "x-tool": DEFAULT_TOOL_HEADER
        }
        api_key = override_key or self._api_key
        if api_key:
            headers["X-Apikey"] = api_key
        return headers

    def _robust_request(self, method, url, **kwargs):
        """
        Robust HTTP request handler with automatic retry and exponential backoff.
        """
        max_retries = 3
        backoff_base = 2.0
        kwargs.setdefault("verify", self._verify_ssl)
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT)

        for attempt in range(max_retries + 1):
            try:
                resp = self._session.request(method, url, **kwargs)
                if resp.status_code == 429 and attempt < max_retries:
                    sleep_time = (backoff_base ** attempt) + 1.0
                    self.save_progress(f"Rate limited (HTTP 429). Retrying in {sleep_time:.1f}s...")
                    time.sleep(sleep_time)
                    continue
                return resp
            except Exception as e:
                if attempt == max_retries:
                    raise e
                time.sleep(backoff_base ** attempt)
        return None

    def _is_ip_address(self, value):
        """
        Determines if a string is a valid IPv4 or IPv6 address.
        """
        try:
            ipaddress.ip_address(value.strip())
            return True
        except ValueError:
            return False

    def _detect_ioc_type(self, target):
        """
        Auto-detects IOC type from format.
        """
        target = target.strip()
        if target.startswith(("http://", "https://")):
            return "url"
        if self._is_ip_address(target):
            return "ip"
        if re.match(r'^T\d{4}(?:\.\d{3})?$', target, re.IGNORECASE):
            return "mitre_ttp"
        if target.lower().startswith("actor:"):
            return "threat_actor"
        if target.lower().startswith("industry:"):
            return "industry_target"
        if re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', target):
            return "file"
        return "domain"

    def _poll_analysis(self, analysis_id, api_key=None, timeout=DEFAULT_POLL_TIMEOUT):
        """
        Polls asynchronous analysis ID until completion.
        """
        url = f"{BASE_URL}/analyses/{analysis_id}"
        headers = self._get_headers(api_key)
        start_time = datetime.now()

        while (datetime.now() - start_time).total_seconds() < timeout:
            try:
                resp = self._robust_request("GET", url, headers=headers)
                if resp and resp.status_code == 200:
                    data = resp.json()
                    status = data.get("data", {}).get("attributes", {}).get("status")
                    if status == "completed":
                        return data
                time.sleep(DEFAULT_POLL_INTERVAL)
            except Exception as e:
                self.error_print("poll_analysis", str(e))
                break
        return None

    def _parse_common_attributes(self, attributes, output_dict):
        """
        Extracts standard analysis stats, Mandiant GTI assessment, and YARA findings.
        """
        stats = attributes.get("last_analysis_stats", {})
        if stats:
            total = sum(stats.values())
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            output_dict["vendor_stats"] = {
                "malicious": malicious,
                "suspicious": suspicious,
                "undetected": stats.get("undetected", 0),
                "harmless": stats.get("harmless", 0),
                "timeout": stats.get("timeout", 0),
                "total": total
            }
            output_dict["verdict"] = f"{malicious}/{total} security vendors flagged this."
            output_dict["positives"] = malicious
            output_dict["total_scans"] = total

        output_dict["tags"] = attributes.get("tags", [])
        output_dict["names"] = attributes.get("names", [])

        if "gti_assessment" in attributes:
            assessment = attributes["gti_assessment"]
            output_dict["gti_assessment"] = assessment
            if isinstance(assessment, dict):
                verdict_obj = assessment.get("verdict", {})
                severity_obj = assessment.get("severity", {})
                output_dict["gti_verdict"] = verdict_obj.get("value") if isinstance(verdict_obj, dict) else str(verdict_obj)
                output_dict["gti_severity"] = severity_obj.get("value") if isinstance(severity_obj, dict) else str(severity_obj)
                output_dict["threat_score"] = assessment.get("threat_score")

        yara_results = attributes.get("crowdsourced_yara_results", [])
        output_dict["crowdsourced_yara"] = [
            {
                "rule_name": yr.get("rule_name"),
                "ruleset_name": yr.get("ruleset_name"),
                "description": yr.get("description"),
                "source": yr.get("source")
            }
            for yr in yara_results
        ]

    def _fetch_relationships(self, base_path, key, output_dict, api_key=None):
        """
        Fetches Threat Actors, Campaigns, and communicating infrastructure.
        """
        headers = self._get_headers(api_key)

        # Threat Actors
        try:
            resp = self._robust_request("GET", f"{BASE_URL}/{base_path}/{key}/threat_actors", headers=headers)
            if resp and resp.status_code == 200:
                actors = []
                for item in resp.json().get("data", []):
                    name = item.get("attributes", {}).get("name")
                    item_id = item.get("id")
                    if name and item_id:
                        actors.append({"name": name, "id": item_id, "gti_link": f"https://www.virustotal.com/gui/threat-actor/{item_id}"})
                    elif name:
                        actors.append({"name": name, "id": name, "gti_link": ""})
                output_dict["threat_actors"] = actors
        except Exception as e:
            self.debug_print("fetch_relationships_actors", str(e))

        # Campaigns
        try:
            resp = self._robust_request("GET", f"{BASE_URL}/{base_path}/{key}/campaigns", headers=headers)
            if resp and resp.status_code == 200:
                campaigns = []
                for item in resp.json().get("data", []):
                    name = item.get("attributes", {}).get("name")
                    item_id = item.get("id")
                    if name and item_id:
                        campaigns.append({"name": name, "id": item_id, "gti_link": f"https://www.virustotal.com/gui/campaign/{item_id}"})
                    elif name:
                        campaigns.append({"name": name, "id": name, "gti_link": ""})
                output_dict["campaigns"] = campaigns
        except Exception as e:
            self.debug_print("fetch_relationships_campaigns", str(e))

        # Communicating Infrastructure
        comm_infra = {
            "contacted_domains": [],
            "contacted_ips": [],
            "contacted_urls": [],
            "itw_urls": [],
            "execution_parents": [],
            "resolutions": [],
            "subdomains": [],
            "communicating_files": [],
            "urls": []
        }

        def _get_verdict_str(attrs):
            stats = attrs.get("last_analysis_stats", {})
            if stats:
                mal = stats.get("malicious", 0)
                tot = sum(stats.values())
                if tot > 0:
                    return f"{mal}/{tot} malicious"
            return "Undetected"

        if base_path == "files":
            try:
                r = self._robust_request("GET", f"{BASE_URL}/files/{key}/contacted_domains", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        d_id = x.get("id")
                        if d_id:
                            comm_infra["contacted_domains"].append({
                                "domain": d_id,
                                "verdict": _get_verdict_str(x.get("attributes", {})),
                                "gti_link": f"https://www.virustotal.com/gui/domain/{d_id}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/files/{key}/contacted_ips", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        ip_id = x.get("id")
                        if ip_id:
                            comm_infra["contacted_ips"].append({
                                "ip": ip_id,
                                "verdict": _get_verdict_str(x.get("attributes", {})),
                                "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_id}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/files/{key}/contacted_urls", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["contacted_urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/files/{key}/itw_urls", headers=headers, params={"limit": 10})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["itw_urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/files/{key}/execution_parents", headers=headers, params={"limit": 10})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        p_hash = x.get("id")
                        attrs = x.get("attributes", {})
                        p_name = (attrs.get("names") or [p_hash[:12]])[0]
                        if p_hash:
                            comm_infra["execution_parents"].append({
                                "file_hash": p_hash,
                                "name": p_name,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/file/{p_hash}"
                            })
            except Exception: pass

        elif base_path == "domains":
            try:
                r = self._robust_request("GET", f"{BASE_URL}/domains/{key}/resolutions", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        ip_val = attrs.get("ip_address")
                        date_val = attrs.get("date")
                        date_str = datetime.fromtimestamp(date_val).strftime("%Y-%m-%d") if date_val else "N/A"
                        if ip_val:
                            comm_infra["resolutions"].append({
                                "ip": ip_val,
                                "date": date_str,
                                "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_val}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/domains/{key}/subdomains", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        s_id = x.get("id")
                        if s_id:
                            comm_infra["subdomains"].append({
                                "subdomain": s_id,
                                "gti_link": f"https://www.virustotal.com/gui/domain/{s_id}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/domains/{key}/communicating_files", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        f_hash = x.get("id")
                        attrs = x.get("attributes", {})
                        f_name = (attrs.get("names") or [f_hash[:12]])[0]
                        if f_hash:
                            comm_infra["communicating_files"].append({
                                "file_hash": f_hash,
                                "name": f_name,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/file/{f_hash}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/domains/{key}/urls", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

        elif base_path == "ip_addresses":
            try:
                r = self._robust_request("GET", f"{BASE_URL}/ip_addresses/{key}/resolutions", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        host_name = attrs.get("host_name")
                        date_val = attrs.get("date")
                        date_str = datetime.fromtimestamp(date_val).strftime("%Y-%m-%d") if date_val else "N/A"
                        if host_name:
                            comm_infra["resolutions"].append({
                                "domain": host_name,
                                "date": date_str,
                                "gti_link": f"https://www.virustotal.com/gui/domain/{host_name}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/ip_addresses/{key}/communicating_files", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        f_hash = x.get("id")
                        attrs = x.get("attributes", {})
                        f_name = (attrs.get("names") or [f_hash[:12]])[0]
                        if f_hash:
                            comm_infra["communicating_files"].append({
                                "file_hash": f_hash,
                                "name": f_name,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/file/{f_hash}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/ip_addresses/{key}/urls", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": _get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

        elif base_path == "urls":
            try:
                r = self._robust_request("GET", f"{BASE_URL}/urls/{key}/contacted_domains", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        d_id = x.get("id")
                        if d_id:
                            comm_infra["contacted_domains"].append({
                                "domain": d_id,
                                "verdict": _get_verdict_str(x.get("attributes", {})),
                                "gti_link": f"https://www.virustotal.com/gui/domain/{d_id}"
                            })
            except Exception: pass

            try:
                r = self._robust_request("GET", f"{BASE_URL}/urls/{key}/contacted_ips", headers=headers, params={"limit": 15})
                if r and r.status_code == 200:
                    for x in r.json().get("data", []):
                        ip_id = x.get("id")
                        if ip_id:
                            comm_infra["contacted_ips"].append({
                                "ip": ip_id,
                                "verdict": _get_verdict_str(x.get("attributes", {})),
                                "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_id}"
                            })
            except Exception: pass

        if any(comm_infra.values()):
            output_dict["communicating_infrastructure"] = comm_infra

    def _fetch_favicon_pivot(self, attributes, current_ioc, output_dict, api_key=None):
        """
        Performs favicon hash search for lookalike/phishing infrastructure.
        """
        fav = attributes.get("favicon") or attributes.get("favicon_attributes")
        if not fav:
            return
        md5 = fav.get("md5")
        dhash = fav.get("dhash")
        if not md5 and not dhash:
            return

        query_terms = []
        if md5: query_terms.append(f"main_icon_md5:{md5}")
        if dhash: query_terms.append(f"main_icon_dhash:{dhash}")
        search_query = " OR ".join(query_terms)

        try:
            headers = self._get_headers(api_key)
            resp = self._robust_request("GET", f"{BASE_URL}/intelligence/search", headers=headers, params={"query": search_query, "limit": 20})
            if resp and resp.status_code == 200:
                lookalikes = []
                for item in resp.json().get("data", []):
                    target_val = item.get("id")
                    t_type = item.get("type")
                    if target_val and target_val != current_ioc:
                        lookalikes.append({"target": target_val, "type": t_type})
                if lookalikes:
                    output_dict["correlated_icons"] = lookalikes
        except Exception as e:
            self.debug_print("fetch_favicon_pivot", str(e))

    def _format_yara_indentation(self, yara_code):
        """
        Formats YARA syntax with clean 4-space indentation.
        """
        lines = yara_code.splitlines()
        formatted = []
        current_section = None
        in_comment_block = False

        for line in lines:
            stripped = line.strip()
            if not stripped:
                formatted.append('')
                continue

            if '/*' in stripped and '*/' in stripped:
                if current_section in ['meta:', 'strings:', 'condition:']:
                    formatted.append('        ' + stripped)
                else:
                    formatted.append('    ' + stripped)
                continue
            elif '/*' in stripped:
                in_comment_block = True
                formatted.append('    ' + stripped)
                continue
            elif '*/' in stripped:
                in_comment_block = False
                formatted.append('    ' + stripped)
                continue

            if in_comment_block:
                formatted.append('    ' + stripped)
                continue

            if stripped.startswith('rule ') or stripped == '}':
                current_section = None
                formatted.append(stripped)
            elif stripped in ['meta:', 'strings:', 'condition:']:
                current_section = stripped
                formatted.append('    ' + stripped)
            else:
                if current_section in ['meta:', 'strings:', 'condition:']:
                    formatted.append('        ' + stripped)
                else:
                    formatted.append(stripped)

        return '\n'.join(formatted)

    def _extract_yara_from_markdown(self, markdown_text):
        """
        Extracts YARA rule blocks from markdown.
        """
        if not markdown_text:
            return ""
        pattern = re.compile(r'```yara\s*(.*?)\s*```', re.DOTALL | re.IGNORECASE)
        rules = pattern.findall(markdown_text)
        raw = "\n\n".join(rules).strip()
        return self._format_yara_indentation(raw) if raw else ""

    def _generate_gemini_report(self, report_text, gemini_key=None):
        """
        Synthesizes threat intelligence findings using Gemini Flash model.
        """
        key = gemini_key or self._gemini_api_key
        if not key:
            self.error_print("generate_gemini_report", ERR_GEMINI_KEY_MISSING)
            return None

        prompt = (
            "You are a Senior Cyber Threat Intelligence Analyst. "
            "Review the aggregated threat intelligence data from VirusTotal/GTI and produce a highly detailed, comprehensive Executive Risk Report.\n\n"
            "Your report must follow this exact structure:\n"
            "I. Executive Summary: A detailed high-level overview of the findings and trends.\n"
            "II. Threat Actors and Campaigns: Explicitly list and deeply analyze any Threat Actors and Campaigns found.\n"
            "III. Actionable Summary: Provide clear, prioritized remediation steps. "
            "Crucially, generate draft YARA rules syntax (inside ```yara code blocks, with standard 4-space indentation for meta:, strings:, and condition: sections) for any identified malicious files. Also list network blocklist candidates (malicious IPs and domains).\n"
            "IV. Key Threats Identified: Detailed analysis of malicious files, heavily categorized by severity.\n"
            "V. Undetected/Benign Observations: Discuss notable benign or undetected files and their purpose.\n"
            "CRITICAL FORMATTING INSTRUCTION: Whenever you mention a specific File Hash, Threat Actor, or Campaign, you MUST STRICTLY PRESERVE its exact markdown hyperlink (e.g., [Name](URL)) provided in the DATA. Do NOT output plain text names if a URL was provided in the source data. Weave the links natively into your analysis.\n\n"
            f"DATA:\n{report_text}"
        )

        # Attempt 1: Google GenAI SDK
        if HAS_GENAI:
            try:
                http_opts = {'headers': {'Referer': 'https://unified-feed-ui-689056354051.us-central1.run.app/'}}
                client = genai.Client(api_key=key, http_options=http_opts)
                response = client.models.generate_content(
                    model='gemini-flash-latest',
                    contents=prompt,
                )
                return response.text
            except Exception as e:
                self.debug_print("genai_sdk_failed_fallback_http", str(e))

        # Attempt 2: Direct HTTP REST endpoint fallback
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={key}"
            payload = {
                "contents": [
                    {
                        "parts": [{"text": prompt}]
                    }
                ]
            }
            headers = {"Content-Type": "application/json"}
            resp = requests.post(url, headers=headers, json=payload, timeout=60, verify=self._verify_ssl)
            if resp.status_code == 200:
                result = resp.json()
                candidates = result.get("candidates", [])
                if candidates:
                    parts = candidates[0].get("content", {}).get("parts", [])
                    if parts:
                        return parts[0].get("text", "")
            else:
                self.error_print("gemini_rest_api_error", f"HTTP {resp.status_code}: {resp.text}")
        except Exception as e:
            self.error_print("gemini_rest_api_exception", str(e))

        return None

    def _deploy_yara_rule_to_vt(self, ruleset_name, rules_content, api_key=None):
        """
        Deploys YARA hunting ruleset to VirusTotal Livehunt (POST /hunting_rulesets).
        """
        headers = self._get_headers(api_key)
        headers["Content-Type"] = "application/json"
        url = f"{BASE_URL}/hunting_rulesets"
        payload = {
            "data": {
                "type": "hunting_ruleset",
                "attributes": {
                    "name": ruleset_name,
                    "rules": rules_content
                }
            }
        }
        resp = self._robust_request("POST", url, headers=headers, json=payload)
        if resp and resp.status_code in [200, 201]:
            return resp.json()
        elif resp:
            raise Exception(f"HTTP {resp.status_code}: {resp.text}")
        return None

    # --- ACTION HANDLERS ---

    def _test_connectivity(self, param):
        """
        Validates API credentials against GTI endpoint.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))
        self.save_progress("Testing connectivity to Google Threat Intelligence...")
        headers = self._get_headers()

        try:
            resp = self._robust_request("GET", f"{BASE_URL}/users/current", headers=headers)
            if resp and resp.status_code == 200:
                user_data = resp.json().get("data", {})
                action_result.add_data(user_data)
                user_id = user_data.get("id", "Authenticated User")
                action_result.update_summary({"user_id": user_id, "status": "Connected"})
                return action_result.set_status(phantom.APP_SUCCESS, SUCC_CONNECTIVITY_TEST)
            elif resp and resp.status_code == 401:
                return action_result.set_status(phantom.APP_ERROR, "Authentication failed. Please verify your GTI API Key.")
            else:
                status_code = resp.status_code if resp else "Unknown"
                return action_result.set_status(phantom.APP_ERROR, f"Connectivity test failed with status code {status_code}.")
        except Exception as e:
            return action_result.set_status(phantom.APP_ERROR, f"Connectivity error: {str(e)}")

    def _handle_analyse_ioc(self, param):
        """
        Universal Action: Accepts any IOC (Hash, Domain, IP, URL, MITRE TTP, Actor/Campaign)
        auto-detects type or uses provided type, enriches with Mandiant GTI assessment,
        communicating infrastructure, and optional Gemini AI Risk Report.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))
        raw_ioc = param.get("ioc", "").strip()
        ioc_type = param.get("ioc_type", "").strip().lower()
        include_relationships = param.get("include_relationships", True)
        generate_ai_report = param.get("generate_ai_report", False)
        deploy_yara = param.get("deploy_yara", False)
        gemini_api_key = param.get("gemini_api_key") or self._gemini_api_key

        if not raw_ioc:
            return action_result.set_status(phantom.APP_ERROR, "Parameter 'ioc' is required.")

        if not ioc_type or ioc_type == "auto":
            ioc_type = self._detect_ioc_type(raw_ioc)

        self.save_progress(f"Analyzing IOC: {raw_ioc} (Type: {ioc_type})")
        api_key = self._api_key
        headers = self._get_headers()

        final_output = {
            "target": raw_ioc,
            "ioc_type": ioc_type,
            "analysis_date": datetime.utcnow().isoformat() + "Z",
            "verdict": "Unknown (Not found)",
            "positives": 0,
            "total_scans": 0,
            "tags": [],
            "names": [],
            "gti_assessment": None,
            "threat_actors": [],
            "campaigns": [],
            "crowdsourced_yara": []
        }

        try:
            if ioc_type == "file":
                file_hash = raw_ioc
                final_output["file_hash"] = file_hash
                resp = self._robust_request("GET", f"{BASE_URL}/files/{file_hash}", headers=headers)
                if resp and resp.status_code == 200:
                    attrs = resp.json().get("data", {}).get("attributes", {})
                    self._parse_common_attributes(attrs, final_output)

                    # Code Insights
                    insights = attrs.get("codeinsights_reports") or attrs.get("codeinsights")
                    if not insights:
                        for item in attrs.get("crowdsourced_ai_results", []):
                            if item.get("category") == "code_insight" and item.get("analysis"):
                                insights = {"summary": item["analysis"], "description": "Retrieved from AI Results"}
                                break
                    if insights:
                        final_output["code_insights"] = insights

                    if include_relationships:
                        self._fetch_relationships("files", file_hash, final_output)

            elif ioc_type == "domain":
                domain = raw_ioc
                final_output["domain"] = domain
                resp = self._robust_request("GET", f"{BASE_URL}/domains/{domain}", headers=headers)
                domain_data = resp.json().get("data", {}).get("attributes", {}) if resp and resp.status_code == 200 else {}
                
                if domain_data:
                    self._parse_common_attributes(domain_data, final_output)
                    self._fetch_favicon_pivot(domain_data, domain, final_output)
                if include_relationships:
                    self._fetch_relationships("domains", domain, final_output)

            elif ioc_type == "url":
                target_url = raw_ioc
                final_output["url"] = target_url
                url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("utf-8").rstrip("=")
                final_output["url_id"] = url_id

                resp = self._robust_request("GET", f"{BASE_URL}/urls/{url_id}", headers=headers)
                url_data = resp.json().get("data", {}).get("attributes", {}) if resp and resp.status_code == 200 else {}

                if not url_data:
                    # Submit for analysis
                    sub_resp = self._robust_request("POST", f"{BASE_URL}/urls", headers=headers, data={"url": target_url})
                    if sub_resp and sub_resp.status_code == 200:
                        anal_id = sub_resp.json().get("data", {}).get("id")
                        if anal_id:
                            anal_result = self._poll_analysis(anal_id)
                            if anal_result:
                                resp = self._robust_request("GET", f"{BASE_URL}/urls/{url_id}", headers=headers)
                                if resp and resp.status_code == 200:
                                    url_data = resp.json().get("data", {}).get("attributes", {})

                if url_data:
                    self._parse_common_attributes(url_data, final_output)
                    self._fetch_favicon_pivot(url_data, target_url, final_output)
                if include_relationships:
                    self._fetch_relationships("urls", url_id, final_output)

            elif ioc_type == "ip":
                ip = raw_ioc
                final_output["ip"] = ip
                resp = self._robust_request("GET", f"{BASE_URL}/ip_addresses/{ip}", headers=headers)
                if resp and resp.status_code == 200:
                    ip_data = resp.json().get("data", {}).get("attributes", {})
                    self._parse_common_attributes(ip_data, final_output)
                if include_relationships:
                    self._fetch_relationships("ip_addresses", ip, final_output)

            elif ioc_type == "mitre_ttp":
                ttp_query = f"behaviour_mitre_trees.technique_id:{raw_ioc}"
                resp = self._robust_request("GET", f"{BASE_URL}/intelligence/search", headers=headers, params={"query": ttp_query, "limit": 15})
                matching_files = []
                contacted_domains = set()
                contacted_ips = set()

                if resp and resp.status_code == 200:
                    for f in resp.json().get("data", []):
                        f_id = f.get("id")
                        if f_id: matching_files.append(f_id)

                for f_hash in matching_files:
                    try:
                        r = self._robust_request("GET", f"{BASE_URL}/files/{f_hash}/contacted_domains", headers=headers, params={"limit": 10})
                        if r and r.status_code == 200:
                            for cd in r.json().get("data", []):
                                if cd.get("id"): contacted_domains.add(cd.get("id"))
                    except Exception: pass

                    try:
                        r = self._robust_request("GET", f"{BASE_URL}/files/{f_hash}/contacted_ips", headers=headers, params={"limit": 10})
                        if r and r.status_code == 200:
                            for ci in r.json().get("data", []):
                                if ci.get("id"): contacted_ips.add(ci.get("id"))
                    except Exception: pass

                final_output["matching_files"] = matching_files
                final_output["behavioral_network_iocs"] = {
                    "domains": sorted(list(contacted_domains)),
                    "ips": sorted(list(contacted_ips))
                }
                final_output["verdict"] = f"Found {len(matching_files)} malicious files utilizing {raw_ioc}."

            elif ioc_type in ["threat_actor", "industry_target"]:
                col_query = raw_ioc.replace("actor:", "").replace("industry:", "").strip()
                collection_ids = []
                col_resp = self._robust_request("GET", f"{BASE_URL}/collections", headers=headers, params={"filter": col_query, "limit": 5})
                if col_resp and col_resp.status_code == 200:
                    for col in col_resp.json().get("data", []):
                        if col.get("id"): collection_ids.append(col.get("id"))

                if not collection_ids:
                    s_resp = self._robust_request("GET", f"{BASE_URL}/intelligence/search", headers=headers, params={"query": f"entity:collection {col_query}", "limit": 5})
                    if s_resp and s_resp.status_code == 200:
                        for col in s_resp.json().get("data", []):
                            if col.get("id"): collection_ids.append(col.get("id"))

                final_output["identified_actors"] = []
                harvested_hashes = set()
                harvested_domains = set()
                harvested_ips = set()

                for col_id in collection_ids:
                    col_name = col_id
                    try:
                        c_info = self._robust_request("GET", f"{BASE_URL}/collections/{col_id}", headers=headers)
                        if c_info and c_info.status_code == 200:
                            c_attrs = c_info.json().get("data", {}).get("attributes", {})
                            col_name = c_attrs.get("title") or c_attrs.get("name") or col_id
                    except Exception: pass

                    final_output["identified_actors"].append({"id": col_id, "name": col_name})

                    try:
                        rf = self._robust_request("GET", f"{BASE_URL}/collections/{col_id}/files", headers=headers, params={"limit": 20})
                        if rf and rf.status_code == 200:
                            for f in rf.json().get("data", []):
                                if f.get("id"): harvested_hashes.add(f.get("id"))
                    except Exception: pass

                    try:
                        rd = self._robust_request("GET", f"{BASE_URL}/collections/{col_id}/domains", headers=headers, params={"limit": 20})
                        if rd and rd.status_code == 200:
                            for d in rd.json().get("data", []):
                                if d.get("id"): harvested_domains.add(d.get("id"))
                    except Exception: pass

                    try:
                        ri = self._robust_request("GET", f"{BASE_URL}/collections/{col_id}/ip_addresses", headers=headers, params={"limit": 20})
                        if ri and ri.status_code == 200:
                            for ip in ri.json().get("data", []):
                                if ip.get("id"): harvested_ips.add(ip.get("id"))
                    except Exception: pass

                final_output["harvested_ioc_stream"] = {
                    "hashes": sorted(list(harvested_hashes)),
                    "domains": sorted(list(harvested_domains)),
                    "ips": sorted(list(harvested_ips))
                }
                final_output["verdict"] = f"Harvested {len(harvested_hashes)} hashes, {len(harvested_domains)} domains, {len(harvested_ips)} IPs for {raw_ioc}."

            # AI Risk Synthesis & YARA Generation
            gemini_report = None
            if generate_ai_report:
                self.save_progress("Generating AI Risk Report via Gemini Flash...")
                report_data_str = json.dumps(final_output, indent=2)
                gemini_report = self._generate_gemini_report(report_data_str, gemini_key=gemini_api_key)
                if gemini_report:
                    final_output["ai_risk_report"] = gemini_report
                    extracted_yara = self._extract_yara_from_markdown(gemini_report)
                    if extracted_yara:
                        final_output["generated_yara_rules"] = extracted_yara
                        if deploy_yara:
                            ruleset_name = f"soar_yara_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
                            self.save_progress(f"Deploying generated YARA ruleset '{ruleset_name}' to VT Livehunt...")
                            deploy_res = self._deploy_yara_rule_to_vt(ruleset_name, extracted_yara)
                            final_output["livehunt_deployment"] = deploy_res

            action_result.add_data(final_output)

            summary = {
                "target": raw_ioc,
                "ioc_type": ioc_type,
                "verdict": final_output.get("verdict"),
                "gti_verdict": final_output.get("gti_verdict", "N/A"),
                "gti_severity": final_output.get("gti_severity", "N/A"),
                "positives": final_output.get("positives", 0),
                "threat_actors_count": len(final_output.get("threat_actors", [])),
                "campaigns_count": len(final_output.get("campaigns", []))
            }
            action_result.update_summary(summary)

            return action_result.set_status(phantom.APP_SUCCESS, f"Successfully analysed {ioc_type}: {raw_ioc}")

        except Exception as e:
            self.error_print("handle_analyse_ioc", str(e))
            return action_result.set_status(phantom.APP_ERROR, f"Analyse IOC failed: {str(e)}")

    def _handle_analyse_file(self, param):
        """
        Action: Analyse File via SHA-256/MD5 hash or Phantom Vault File ID.
        Includes Code Insights binary reverse-engineering fallback.
        """
        action_result = self.add_action_result(ActionResult(dict(param)))
        file_hash = param.get("file_hash", "").strip()
        vault_id = param.get("vault_id", "").strip()
        run_code_insights = param.get("run_code_insights", False)
        include_relationships = param.get("include_relationships", True)

        file_content = None

        # Resolve Vault File if provided
        if vault_id:
            try:
                if PHANTOM_ENV:
                    file_info = Vault.get_file_info(vault_id=vault_id)
                    if file_info and len(file_info) > 0:
                        file_path = file_info[0].get("path")
                        with open(file_path, "rb") as f:
                            file_content = f.read()
                            file_hash = hashlib.sha256(file_content).hexdigest()
                    else:
                        return action_result.set_status(phantom.APP_ERROR, ERR_VAULT_FILE_NOT_FOUND.format(vault_id=vault_id))
            except Exception as e:
                return action_result.set_status(phantom.APP_ERROR, f"Failed reading vault file: {str(e)}")

        if not file_hash:
            return action_result.set_status(phantom.APP_ERROR, "Either 'file_hash' or 'vault_id' must be provided.")

        headers = self._get_headers()
        final_output = {
            "target": file_hash,
            "ioc_type": "file",
            "file_hash": file_hash,
            "analysis_date": datetime.utcnow().isoformat() + "Z",
            "verdict": "Unknown (Not found)",
            "positives": 0,
            "total_scans": 0,
            "code_insights": None,
            "tags": [],
            "names": [],
            "threat_actors": [],
            "campaigns": [],
            "crowdsourced_yara": []
        }

        try:
            # 1. Lookup File Attributes
            resp = self._robust_request("GET", f"{BASE_URL}/files/{file_hash}", headers=headers)
            if resp and resp.status_code == 200:
                file_data = resp.json().get("data", {}).get("attributes", {})
                self._parse_common_attributes(file_data, final_output)

                existing_insights = file_data.get("codeinsights_reports") or file_data.get("codeinsights")
                if not existing_insights:
                    for res in file_data.get("crowdsourced_ai_results", []):
                        if res.get("category") == "code_insight" and res.get("analysis"):
                            existing_insights = {"summary": res["analysis"], "description": "Retrieved from AI Results"}
                            break
                if existing_insights:
                    final_output["code_insights"] = existing_insights

            # 2. Binary Code Insights Submission if binary is available
            if run_code_insights and file_content and not final_output.get("code_insights"):
                self.save_progress("Submitting binary payload to GTI Code Insights for deep reverse-engineering...")
                code_payload = {"data": {"code": base64.b64encode(file_content).decode("utf-8")}}
                ci_resp = self._robust_request("POST", f"{BASE_URL}/codeinsights/analyse-binary", headers=headers, json=code_payload)
                if ci_resp and ci_resp.status_code == 200:
                    insight_data = ci_resp.json().get("data")
                    if isinstance(insight_data, str):
                        try:
                            cleaned = insight_data.replace('-', '+').replace('_', '/')
                            cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
                            insight_data = json.loads(base64.b64decode(cleaned).decode("utf-8"))
                        except Exception: pass
                    final_output["code_insights"] = insight_data

            if include_relationships:
                self._fetch_relationships("files", file_hash, final_output)

            action_result.add_data(final_output)
            summary = {
                "file_hash": file_hash,
                "verdict": final_output.get("verdict"),
                "gti_verdict": final_output.get("gti_verdict", "N/A"),
                "gti_severity": final_output.get("gti_severity", "N/A"),
                "positives": final_output.get("positives", 0),
                "threat_actors_count": len(final_output.get("threat_actors", [])),
                "campaigns_count": len(final_output.get("campaigns", []))
            }
            action_result.update_summary(summary)
            return action_result.set_status(phantom.APP_SUCCESS, f"Successfully analysed file {file_hash}")

        except Exception as e:
            return action_result.set_status(phantom.APP_ERROR, f"Analyse File failed: {str(e)}")

    def _handle_analyse_domain(self, param):
        """
        Action: Analyse Domain, retrieve GTI assessment, DNS resolutions, communicating infra, and favicon pivots.
        """
        param_dict = dict(param)
        param_dict["ioc"] = param.get("domain")
        param_dict["ioc_type"] = "domain"
        return self._handle_analyse_ioc(param_dict)

    def _handle_analyse_url(self, param):
        """
        Action: Analyse URL, trigger re-scan if unknown, retrieve contacted infrastructure.
        """
        param_dict = dict(param)
        param_dict["ioc"] = param.get("url")
        param_dict["ioc_type"] = "url"
        return self._handle_analyse_ioc(param_dict)

    def _handle_analyse_ip(self, param):
        """
        Action: Analyse IP Address, retrieve passive DNS, communicating files, and GTI score.
        """
        param_dict = dict(param)
        param_dict["ioc"] = param.get("ip")
        param_dict["ioc_type"] = "ip"
        return self._handle_analyse_ioc(param_dict)

    def _handle_hunt_ttp(self, param):
        """
        Action: Hunt MITRE ATT&CK TTP in GTI, extract malicious files and behavioral infrastructure.
        """
        param_dict = dict(param)
        param_dict["ioc"] = param.get("mitre_ttp")
        param_dict["ioc_type"] = "mitre_ttp"
        return self._handle_analyse_ioc(param_dict)

    def _handle_harvest_threat_actor(self, param):
        """
        Action: Harvest Threat Actor / Industry campaign collections for live IOC streams.
        """
        param_dict = dict(param)
        param_dict["ioc"] = param.get("actor_or_target")
        param_dict["ioc_type"] = "threat_actor"
        return self._handle_analyse_ioc(param_dict)

    def _handle_deploy_yara_rule(self, param):
        """
        Action: Deploys a YARA ruleset directly to VirusTotal Livehunt (POST /hunting_rulesets).
        """
        action_result = self.add_action_result(ActionResult(dict(param)))
        ruleset_name = param.get("ruleset_name", "").strip()
        rules_content = param.get("rules_content", "").strip()

        if not ruleset_name or not rules_content:
            return action_result.set_status(phantom.APP_ERROR, "Both 'ruleset_name' and 'rules_content' are required.")

        formatted_rules = self._format_yara_indentation(rules_content)
        try:
            res = self._deploy_yara_rule_to_vt(ruleset_name, formatted_rules)
            action_result.add_data(res)
            action_result.update_summary({"ruleset_name": ruleset_name, "status": "Deployed"})
            return action_result.set_status(phantom.APP_SUCCESS, SUCC_YARA_DEPLOYED.format(ruleset_name=ruleset_name))
        except Exception as e:
            return action_result.set_status(phantom.APP_ERROR, f"Failed deploying YARA ruleset: {str(e)}")

    def handle_action(self, param):
        """
        Action dispatcher.
        """
        action_id = self.get_action_identifier()
        self.debug_print("action_id", action_id)

        if action_id == ACTION_ID_TEST_CONNECTIVITY:
            return self._test_connectivity(param)
        elif action_id == ACTION_ID_ANALYSE_IOC:
            return self._handle_analyse_ioc(param)
        elif action_id == ACTION_ID_ANALYSE_FILE:
            return self._handle_analyse_file(param)
        elif action_id == ACTION_ID_ANALYSE_DOMAIN:
            return self._handle_analyse_domain(param)
        elif action_id == ACTION_ID_ANALYSE_URL:
            return self._handle_analyse_url(param)
        elif action_id == ACTION_ID_ANALYSE_IP:
            return self._handle_analyse_ip(param)
        elif action_id == ACTION_ID_HUNT_TTP:
            return self._handle_hunt_ttp(param)
        elif action_id == ACTION_ID_HARVEST_ACTOR:
            return self._handle_harvest_threat_actor(param)
        elif action_id == ACTION_ID_DEPLOY_YARA:
            return self._handle_deploy_yara_rule(param)
        else:
            return phantom.APP_ERROR

    def get_action_identifier(self):
        """
        Returns the action identifier. Handled internally by Phantom SOAR runtime.
        """
        return getattr(self, "_action_id", ACTION_ID_TEST_CONNECTIVITY)


if __name__ == "__main__":
    # Standalone CLI / Quick test runner
    import argparse
    parser = argparse.ArgumentParser(description="Test Analyse-Lite Phantom Connector")
    parser.add_argument("target", help="IOC to test (hash, domain, ip, url, TTP, actor)")
    parser.add_argument("--key", help="GTI API Key")
    parser.add_argument("--gemini-key", help="Gemini API Key")
    parser.add_argument("--gemini", action="store_true", help="Run Gemini AI Risk Report")
    args = parser.parse_args()

    connector = AnalyseLiteConnector()
    connector.set_config({
        "api_key": args.key or os.environ.get("GTI_API_KEY", ""),
        "gemini_api_key": args.gemini_key or os.environ.get("GEMINI_API_KEY", ""),
        "verify_server_cert": True
    })
    connector.initialize()
    connector._action_id = ACTION_ID_ANALYSE_IOC

    res = connector.handle_action({
        "ioc": args.target,
        "generate_ai_report": args.gemini,
        "include_relationships": True
    })
    connector.finalize()
    print(json.dumps(connector._action_results[0].get_data(), indent=2))
