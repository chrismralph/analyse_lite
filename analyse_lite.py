#!/usr/bin/env python3
"""
Standalone GTI File/Domain Analysis Tool (analyse-lite)

This script provides a lightweight, standalone interface for analyzing files and domains 
using the Google Threat Intelligence (GTI) API (VirusTotal v3). It includes features 
for local caching, automated report generation, and AI-powered code insights.

Usage:
    python3 analyse_lite.py <target> [options]
"""

import sys
import argparse
import base64
import requests
import hashlib
import os
import json
import time
import re
import urllib.parse
import concurrent.futures
import ipaddress
from datetime import datetime
from pathlib import Path
from getpass import getpass

try:
    from google import genai
    HAS_GENAI = True
except ImportError:
    HAS_GENAI = False

# --- CONSTANTS ---
# Base URL for the VirusTotal v3 API
BASE_URL = "https://www.virustotal.com/api/v3"

# Default filename for the credentials stored locally
CREDENTIALS_FILE = "googleti-api-credentials.json"

# Default directory for storing API credentials
DEFAULT_CREDENTIALS_DIR = ".api-credentials"

# Directory where analysis results are cached to minimize API calls
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(SCRIPT_DIR, "cache")


# --- UTILITIES ---

_original_get = requests.get
_original_post = requests.post

def robust_get(url, **kwargs):
    max_retries = 5
    backoff_base = 2.0
    for attempt in range(max_retries + 1):
        try:
            resp = _original_get(url, **kwargs)
            if resp.status_code == 429:
                if attempt < max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    if retry_after and retry_after.isdigit():
                        sleep_time = float(retry_after)
                    else:
                        sleep_time = backoff_base * (2 ** attempt)
                    sys.stderr.write(f"⚠️ HTTP 429 Rate Limit Exceeded for {url}. Backing off for {sleep_time:.1f}s (Attempt {attempt+1}/{max_retries})...\n")
                    time.sleep(sleep_time)
                    continue
            elif resp.status_code in (500, 502, 503, 504):
                if attempt < max_retries:
                    sleep_time = backoff_base * (2 ** attempt)
                    sys.stderr.write(f"⚠️ HTTP {resp.status_code} Server Error for {url}. Retrying in {sleep_time:.1f}s...\n")
                    time.sleep(sleep_time)
                    continue
            return resp
        except (requests.exceptions.RequestException, Exception) as e:
            if attempt < max_retries:
                sleep_time = backoff_base * (2 ** attempt)
                sys.stderr.write(f"⚠️ Request exception '{e}'. Retrying in {sleep_time:.1f}s...\n")
                time.sleep(sleep_time)
            else:
                raise
    return resp

def robust_post(url, **kwargs):
    max_retries = 5
    backoff_base = 2.0
    for attempt in range(max_retries + 1):
        try:
            resp = _original_post(url, **kwargs)
            if resp.status_code == 429:
                if attempt < max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    if retry_after and retry_after.isdigit():
                        sleep_time = float(retry_after)
                    else:
                        sleep_time = backoff_base * (2 ** attempt)
                    sys.stderr.write(f"⚠️ HTTP 429 Rate Limit Exceeded for {url}. Backing off for {sleep_time:.1f}s (Attempt {attempt+1}/{max_retries})...\n")
                    time.sleep(sleep_time)
                    continue
            elif resp.status_code in (500, 502, 503, 504):
                if attempt < max_retries:
                    sleep_time = backoff_base * (2 ** attempt)
                    sys.stderr.write(f"⚠️ HTTP {resp.status_code} Server Error for {url}. Retrying in {sleep_time:.1f}s...\n")
                    time.sleep(sleep_time)
                    continue
            return resp
        except (requests.exceptions.RequestException, Exception) as e:
            if attempt < max_retries:
                sleep_time = backoff_base * (2 ** attempt)
                sys.stderr.write(f"⚠️ Request exception '{e}'. Retrying in {sleep_time:.1f}s...\n")
                time.sleep(sleep_time)
            else:
                raise
    return resp

requests.get = robust_get
requests.post = robust_post


def get_yes_no(question, default="yes"):
    """
    Prompts the user for a yes/no answer via standard error.
    
    Args:
        question (str): The question to display to the user.
        default (str): The default answer if the user presses Enter ('yes', 'no', or None).
        
    Returns:
        bool: True for yes/y, False for no/n.
    """
    valid = {"yes": True, "y": True, "ye": True, "no": False, "n": False}
    if default == "yes":
        prompt = " [Y/n] "
    elif default == "no":
        prompt = " [y/N] "
    else:
        prompt = " [y/n] "

    while True:
        sys.stderr.write(f"{question}{prompt}")
        choice = input().lower()
        if default is not None and choice == '':
            return valid[default]
        elif choice in valid:
            return valid[choice]
        else:
            sys.stderr.write("Please respond with 'yes' or 'no' (or 'y' or 'n').\n")


def extract_iocs(file_path):
    """
    Reads a file and extracts all URLs, IP addresses, file hashes, domains, MITRE TTPs,
    threat actors (actor:<name>), and industry targets (industry:<name>).
    """
    urls = set()
    ips = set()
    hashes = set()
    domains = set()
    mitre_ttps = set()
    threat_actors = set()
    industry_targets = set()

    # Regex patterns
    url_pattern = re.compile(r'https?://[a-zA-Z0-9][-a-zA-Z0-9._~:/?#\[\]@!$&\'()*+,;=%]*')
    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    hash_pattern = re.compile(r'\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b')
    domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')
    mitre_pattern = re.compile(r'\bT\d{4}(?:\.\d{3})?\b', re.IGNORECASE)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        # Extract prefix-based queries (e.g. actor:Lazarus, industry:technology) line by line
        for line in content.splitlines():
            line_str = line.strip()
            if line_str.lower().startswith("actor:"):
                val = line_str[6:].strip()
                if val:
                    threat_actors.add(val)
            elif line_str.lower().startswith("industry:"):
                val = line_str[9:].strip()
                if val:
                    industry_targets.add(val)

        # Remove prefix-based queries from the main content to avoid matching parts as domains/hashes
        content_sans_prefixes = content
        for val in threat_actors:
            content_sans_prefixes = content_sans_prefixes.replace(f"actor:{val}", " ")
            content_sans_prefixes = content_sans_prefixes.replace(f"actor: {val}", " ")
        for val in industry_targets:
            content_sans_prefixes = content_sans_prefixes.replace(f"industry:{val}", " ")
            content_sans_prefixes = content_sans_prefixes.replace(f"industry: {val}", " ")

        # 1. Extract URLs
        for match in url_pattern.findall(content_sans_prefixes):
            url = match
            while url and url[-1] in '.,;:)!?]\'"':
                url = url[:-1]
            if url:
                urls.add(url)

        # Remove URLs to avoid matching domain/IP/hash within URLs
        content_sans_urls = content_sans_prefixes
        for url in urls:
            content_sans_urls = content_sans_urls.replace(url, ' ')

        # 2. Extract MITRE ATT&CK TTPs
        for match in mitre_pattern.findall(content_sans_urls):
            mitre_ttps.add(match.upper())

        # Remove TTPs from content to avoid overlap
        content_sans_ttps = content_sans_urls
        for ttp in mitre_ttps:
            content_sans_ttps = content_sans_ttps.replace(ttp, ' ')

        # 3. Extract IP Addresses
        for match in ip_pattern.findall(content_sans_ttps):
            try:
                ipaddress.ip_address(match)
                ips.add(match)
            except ValueError:
                pass

        # 4. Extract Hashes
        for match in hash_pattern.findall(content_sans_ttps):
            hashes.add(match.lower())

        # Remove hashes from content to prevent matching segments of them as domains/IPs
        content_sans_hashes = content_sans_ttps
        for h in hashes:
            content_sans_hashes = content_sans_hashes.replace(h, ' ')

        # 5. Extract Domains
        for match in domain_pattern.findall(content_sans_hashes):
            try:
                ipaddress.ip_address(match)
                continue
            except ValueError:
                pass
            
            if match.lower() in ['e.g.', 'i.e.', 'vs.']:
                continue
            
            # Exclude filenames with common non-TLD extensions
            if any(match.lower().endswith(ext) for ext in ['.txt', '.log', '.json', '.xml', '.csv', '.pdf', '.png', '.jpg', '.gif', '.tar', '.gz', '.mp3', '.mp4', '.avi', '.exe', '.dll', '.sys', '.py', '.js', '.css', '.html', '.md']):
                continue
            
            domains.add(match.lower())

    except Exception as e:
        sys.stderr.write(f"Error reading IOC file '{file_path}': {e}\n")
        sys.exit(1)

    return {
        "urls": list(urls),
        "ips": list(ips),
        "hashes": list(hashes),
        "domains": list(domains),
        "mitre_ttps": list(mitre_ttps),
        "threat_actors": list(threat_actors),
        "industry_targets": list(industry_targets)
    }


def extract_hashes(file_path):
    """
    Reads a file and extracts all MD5, SHA-1, and SHA-256 hashes, deduplicating them.
    (Redefined to use extract_iocs)
    """
    return extract_iocs(file_path)["hashes"]


def display_json(data, raw=False):
    """
    Displays the provided data as a formatted JSON string to standard output.
    
    Args:
        data (dict/list): The data to be displayed.
        raw (bool): If True, outputs compact JSON (NDJSON style for lists).
    """
    if raw:
        # Extract data field if it's a standard VT response wrapper
        target = data.get('data') if isinstance(data, dict) and 'data' in data else data
        if isinstance(target, list):
            for item in target:
                print(json.dumps(item))
        else:
            print(json.dumps(data))
    else:
        # Pretty print with indentation
        print(json.dumps(data, indent=2))


# --- AUTHENTICATION ---

def load_credentials(credentials_dir=DEFAULT_CREDENTIALS_DIR, api_key_override=None):
    """
    Loads API credentials from override, environment, or local file. 
    Prompts user if no key is found.
    
    Args:
        credentials_dir (str): Relative or absolute path to the credentials folder.
        api_key_override (str): An API key provided directly via CLI.
        
    Returns:
        str: The validated GTI/VT API key.
    """
    # 1. Check CLI Override
    if api_key_override:
        return api_key_override.strip()

    # 2. Check Environment Variable
    env_key = os.environ.get("GTI_API_KEY")
    if env_key:
        return env_key.strip()

    # 3. Check Local Credentials File
    home_dir = Path.home()
    full_creds_dir = Path(credentials_dir) if os.path.isabs(credentials_dir) else home_dir / credentials_dir
    credentials_path = full_creds_dir / CREDENTIALS_FILE

    try:
        if credentials_path.exists():
            with open(credentials_path, 'r') as f:
                creds = json.load(f)
                return creds['googleti_api_key'].strip()
    except (FileNotFoundError, KeyError, json.JSONDecodeError):
        pass

    # 4. Interactive Prompt fallback
    if get_yes_no("API Key not found in environment or credentials file. Enter one now?"):
        googleti_api_key = getpass("Enter Google Threat Intelligence API key: ").strip()
        if googleti_api_key:
            # Create directory and save for future use
            full_creds_dir.mkdir(parents=True, exist_ok=True)
            with open(credentials_path, "w") as f:
                json.dump({'googleti_api_key': googleti_api_key}, f)
            try:
                credentials_path.chmod(0o600)  # Restrict permissions
                sys.stderr.write(f"Securely saved credentials to {credentials_path}\n")
            except Exception:
                pass
            return googleti_api_key

    # Exit if no credentials obtained
    sys.exit("API credentials are required. Set GTI_API_KEY or provide --key.")


def get_cache_id(target, target_type):
    """
    Generates a sanitized, unique filesystem-safe cache key for a target based on its type.
    """
    if target_type == "file":
        return target.lower()
    elif target_type == "domain":
        return target.lower()
    elif target_type == "ip":
        return target.replace(':', '_')
    elif target_type == "url":
        import hashlib
        return f"url_{hashlib.sha256(target.encode('utf-8')).hexdigest()}"
    elif target_type == "mitre_ttp":
        return f"mitre_{target.lower()}"
    elif target_type in ["threat_actor", "industry_target"]:
        clean = re.sub(r'[^a-zA-Z0-9_-]', '_', target.lower())
        return f"{target_type}_{clean}"
    return target


def get_cache_path(target_id):
    """
    Generates the absolute path for a cached JSON result.
    
    Args:
        target_id (str): The unique identifier (file hash or domain).
        
    Returns:
        str: Absolute path to the cache file.
    """
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, f"{target_id}.json")


def fetch_and_cache_screenshot(target, target_type, cache_id, api_key, debug=False):
    """
    Fetches the screenshot of a URL or Domain from VirusTotal API and saves it as a PNG file in the cache directory.
    """
    headers = {"X-Apikey": api_key, "x-tool": "vt-ui-main-cli"}
    os.makedirs(CACHE_DIR, exist_ok=True)
    screenshot_path = os.path.join(CACHE_DIR, f"{cache_id}_screenshot.png")
    
    # If already cached, skip fetching
    if os.path.exists(screenshot_path):
        return True
        
    url_ids_to_try = []
    
    if target_type == "url":
        url_id = base64.b64encode(target.encode('utf-8')).decode('utf-8').rstrip('=')
        url_ids_to_try.append(url_id)
    elif target_type == "domain":
        # Construct http and https versions
        for scheme in ["https", "http"]:
            test_url = f"{scheme}://{target}/"
            url_id = base64.b64encode(test_url.encode('utf-8')).decode('utf-8').rstrip('=')
            url_ids_to_try.append(url_id)
            
    for uid in url_ids_to_try:
        endpoint = f"{BASE_URL}/urls/{uid}/screenshot"
        if debug:
            sys.stderr.write(f"DEBUG: Fetching screenshot from {endpoint}\n")
        try:
            resp = requests.get(endpoint, headers=headers)
            if resp.status_code == 200:
                # Save PNG bytes to cache
                with open(screenshot_path, "wb") as f:
                    f.write(resp.content)
                if debug:
                    sys.stderr.write(f"DEBUG: Screenshot saved for {target} to {screenshot_path}\n")
                return True
            else:
                if debug:
                    sys.stderr.write(f"DEBUG: Failed to get screenshot for URL ID {uid} (HTTP {resp.status_code})\n")
        except Exception as e:
            if debug:
                sys.stderr.write(f"DEBUG: Exception fetching screenshot for URL ID {uid}: {e}\n")
                
    return False


def download_file_from_vt(file_hash, api_key, debug=False):
    """
    Downloads a binary or document file from VirusTotal Enterprise API (GET /files/{hash}/download).
    Saves to cache/downloads/{file_hash}
    """
    download_dir = os.path.join(CACHE_DIR, "downloads")
    os.makedirs(download_dir, exist_ok=True)
    
    # Check if already downloaded
    for fname in os.listdir(download_dir):
        if fname.startswith(file_hash):
            existing_path = os.path.join(download_dir, fname)
            if os.path.getsize(existing_path) > 0:
                if debug:
                    sys.stderr.write(f"DEBUG: Using cached download: {existing_path}\n")
                return existing_path

    url = f"{BASE_URL}/files/{file_hash}/download"
    headers = {"X-Apikey": api_key}
    try:
        if debug:
            sys.stderr.write(f"DEBUG: Downloading file {file_hash} from VT...\n")
        resp = requests.get(url, headers=headers, stream=True)
        if resp.status_code == 200:
            content_type = resp.headers.get("Content-Type", "")
            ext = ".pdf" if "pdf" in content_type else ".bin"
            target_path = os.path.join(download_dir, f"{file_hash}{ext}")
            with open(target_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=8192):
                    f.write(chunk)
            sys.stderr.write(f"📥 File successfully downloaded from VT: {target_path}\n")
            return target_path
        elif resp.status_code in [401, 403]:
            sys.stderr.write(f"⚠️ VT File Download requires Enterprise API key (HTTP {resp.status_code})\n")
        else:
            if debug:
                sys.stderr.write(f"DEBUG: VT File Download returned HTTP {resp.status_code}: {resp.text[:100]}\n")
    except Exception as e:
        if debug:
            sys.stderr.write(f"DEBUG: Exception during file download: {e}\n")
    return None




def load_cache(target_id):
    """
    Loads a cached analysis result if it exists.
    
    Args:
        target_id (str): The unique identifier for the target.
        
    Returns:
        dict: The cached data, or None if not found/corrupt.
    """
    path = get_cache_path(target_id)
    if os.path.exists(path):
        try:
            with open(path, 'r') as f:
                return json.load(f)
        except Exception:
            pass
    return None


def save_cache(target_id, data):
    """
    Saves analysis data to the local cache.
    
    Args:
        target_id (str): The unique identifier for the target.
        data (dict): The analysis result to save.
    """
    path = get_cache_path(target_id)
    try:
        with open(path, 'w') as f:
            json.dump(data, f, indent=4)
    except Exception:
        pass


# --- CORE API INTERACTION ---

def poll_analysis(analysis_id, api_key, debug=False, raw=False, timeout=60):
    """
    Polls the VT API for the completion of an analysis task.
    
    Args:
        analysis_id (str): The ID of the analysis to check.
        api_key (str): GTI API Key.
        debug (bool): Enable debug logging.
        raw (bool): Silent polling for machine-readable output.
        timeout (int): Maximum seconds to poll.
        
    Returns:
        dict: The completed analysis data, or None on failure/timeout.
    """
    headers = {"X-Apikey": api_key, "Accept": "application/json"}
    url = f"{BASE_URL}/analyses/{analysis_id}"
    start_time = datetime.now()

    if not raw:
        sys.stderr.write(f"Waiting for analysis to complete (ID: {analysis_id})...")
        sys.stderr.flush()

    while (datetime.now() - start_time).total_seconds() < timeout:
        try:
            resp = requests.get(url, headers=headers)
            if resp.status_code == 200:
                result = resp.json()
                status = result.get("data", {}).get("attributes", {}).get("status")
                
                if status == "completed":
                    if not raw: sys.stderr.write(" Done!\n")
                    display_json(result, raw=raw)
                    return result
                
                # Still in progress
                if not raw:
                    sys.stderr.write(".")
                    sys.stderr.flush()
                time.sleep(5)
            else:
                if not raw: sys.stderr.write(f"\nPolling failed: HTTP {resp.status_code}\n")
                return None
        except Exception as e:
            if not raw: sys.stderr.write(f"\nError during polling: {e}\n")
            return None
            
    if not raw: sys.stderr.write(f"\nPolling timed out after {timeout}s.\n")
    return None


def analyse_domain(domain, api_key, debug=False, raw=False):
    """
    Triggers a re-analysis for a domain.
    
    Args:
        domain (str): The domain to analyze.
        api_key (str): GTI API Key.
        
    Returns:
        dict: The analysis result.
    """
    headers = {"X-Apikey": api_key, "Accept": "application/json"}
    url = f"{BASE_URL}/domains/{domain}/analyse"
    
    if debug: sys.stderr.write(f"DEBUG: POST {url}\n")
    try:
        resp = requests.post(url, headers=headers)
        if resp.status_code == 200:
            result = resp.json()
            analysis_id = result.get("data", {}).get("id")
            if analysis_id:
                # Domains require polling for the latest results
                return poll_analysis(analysis_id, api_key, debug=debug, raw=raw)
            else:
                display_json(result, raw=raw)
                return result
        else:
            sys.stderr.write(f"FAILED: HTTP {resp.status_code} - {resp.text}\n")
            return None
    except Exception as e:
        sys.stderr.write(f"ERROR: {e}\n")
        return None


def analyse_url(target_url, api_key, debug=False, raw=False):
    """
    Triggers a re-analysis for a URL.
    """
    headers = {"X-Apikey": api_key, "Accept": "application/json"}
    url = f"{BASE_URL}/urls"
    data = {"url": target_url}
    
    if debug: sys.stderr.write(f"DEBUG: POST {url} with data {data}\n")
    try:
        resp = requests.post(url, headers=headers, data=data)
        if resp.status_code == 200:
            result = resp.json()
            analysis_id = result.get("data", {}).get("id")
            if analysis_id:
                return poll_analysis(analysis_id, api_key, debug=debug, raw=raw)
            else:
                display_json(result, raw=raw)
                return result
        else:
            sys.stderr.write(f"FAILED: HTTP {resp.status_code} - {resp.text}\n")
            return None
    except Exception as e:
        sys.stderr.write(f"ERROR: {e}\n")
        return None


def is_search_query(target_str):
    """
    Determines if a target string is a VirusTotal Intelligence search query based on syntax.
    """
    if not isinstance(target_str, str):
        return False
    target_str = target_str.strip()
    if target_str.lower().startswith(("search:", "query:")):
        return True
    
    # Common VT Intelligence search modifiers
    vt_modifiers = [
        "submitter:", "type:", "fs:", "ls:", "size:", "tag:", "content:",
        "entity:", "p:", "positives:", "have:", "engines:", "sources:",
        "similar_to:", "main_icon_dhash:", "main_icon_md5:", "crowdsourced_yara_rule:",
        "behavior_network:", "itw:", "lang:", "country:", "city:", "signature:",
        "androguard:", "symantec:", "kaspersky:", "sophos:", "microsoft:"
    ]
    for mod in vt_modifiers:
        if mod in target_str.lower():
            return True
            
    # Boolean logic with parentheses or multiple terms with operators
    if any(op in target_str for op in [" AND ", " OR ", " NOT "]) and ("(" in target_str or ":" in target_str):
        return True
        
    return False


def search_gti(query, api_key, limit=20, debug=False):
    """
    Executes a VirusTotal / GTI Intelligence Search query and returns a list of target tuples:
    [(target_id, target_type, attributes), ...]
    """
    if query.lower().startswith("search:"):
        query = query[7:].strip()
    elif query.lower().startswith("query:"):
        query = query[6:].strip()

    headers = {"X-Apikey": api_key, "x-tool": "vt-ui-main-cli"}
    search_url = f"{BASE_URL}/intelligence/search"
    results = []
    cursor = None
    remaining = limit

    if debug:
        sys.stderr.write(f"DEBUG: Executing GTI Search query: '{query}' (limit={limit})\n")
    else:
        sys.stderr.write(f"🔍 Executing GTI Intelligence Search: '{query}' (limit: {limit})...\n")

    while remaining > 0:
        page_limit = min(remaining, 40)
        params = {"query": query, "limit": page_limit}
        if cursor:
            params["cursor"] = cursor

        try:
            resp = requests.get(search_url, headers=headers, params=params)
            if resp.status_code != 200:
                sys.stderr.write(f"❌ GTI Search request failed: HTTP {resp.status_code} - {resp.text}\n")
                break

            data = resp.json()
            items = data.get("data", [])
            if not items:
                break

            for item in items:
                item_id = item.get("id")
                raw_type = item.get("type", "file")
                attrs = item.get("attributes", {})

                # Normalize type
                if raw_type == "file":
                    t_type = "file"
                elif raw_type == "domain":
                    t_type = "domain"
                elif raw_type == "ip_address":
                    t_type = "ip"
                elif raw_type == "url":
                    t_type = "url"
                    item_id = attrs.get("url") or item_id
                elif raw_type == "collection":
                    t_type = "threat_actor"
                else:
                    t_type = "file"

                if item_id:
                    results.append((item_id, t_type, attrs))

            remaining -= len(items)
            cursor = data.get("meta", {}).get("cursor")
            if not cursor or len(items) < page_limit:
                break
        except Exception as e:
            sys.stderr.write(f"❌ Error during GTI Search query '{query}': {e}\n")
            break

    return results


# --- REPORT GENERATION & PROMPT MANAGEMENT ---

def load_prompt_template(profile_or_path=None, custom_prompt=None, prompt_file=None):
    """
    Loads a prompt template from an external file, prompt profile name, or inline string.
    Searches in standard prompts/ directory if a profile name is supplied.
    """
    # 1. If inline custom prompt string is provided
    if custom_prompt:
        return custom_prompt

    # 2. If explicit file path is provided
    if prompt_file:
        if os.path.exists(prompt_file):
            try:
                with open(prompt_file, 'r', encoding='utf-8') as f:
                    return f.read().strip()
            except Exception as e:
                sys.stderr.write(f"Warning: Failed to read prompt file '{prompt_file}': {e}\n")
        else:
            sys.stderr.write(f"Warning: Prompt file '{prompt_file}' not found.\n")

    # 3. If profile / template name is supplied (e.g. 'saudi_energy', 'data_leak', 'threat_report')
    if profile_or_path:
        if os.path.exists(profile_or_path):
            try:
                with open(profile_or_path, 'r', encoding='utf-8') as f:
                    return f.read().strip()
            except Exception:
                pass
        
        slug = profile_or_path.lower().replace("-", "_")
        script_dir = os.path.dirname(os.path.abspath(__file__))
        search_paths = [
            os.path.join(script_dir, "prompts", f"{slug}.txt"),
            os.path.join(script_dir, "prompts", f"{slug}.md"),
            os.path.join(os.getcwd(), "prompts", f"{slug}.txt"),
            os.path.join(os.getcwd(), "prompts", f"{slug}.md"),
        ]
        for p in search_paths:
            if os.path.exists(p):
                try:
                    with open(p, 'r', encoding='utf-8') as f:
                        return f.read().strip()
                except Exception:
                    pass

    # 4. Fallback Default CTI Threat Report Prompt
    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_prompt_file = os.path.join(script_dir, "prompts", "threat_report.txt")
    if os.path.exists(default_prompt_file):
        try:
            with open(default_prompt_file, 'r', encoding='utf-8') as f:
                return f.read().strip()
        except Exception:
            pass

    return (
        "You are a Senior Cyber Threat Intelligence Analyst. "
        "Review the aggregated threat intelligence data from VirusTotal/GTI and produce a highly detailed, comprehensive Executive Risk Report.\n\n"
        "Your report must follow this exact structure:\n"
        "I. Executive Summary: A detailed high-level overview of the findings and trends.\n"
        "II. Threat Actors and Campaigns: Explicitly list and deeply analyze any Threat Actors and Campaigns found.\n"
        "III. Actionable Summary: Provide clear, prioritized remediation steps. Crucially, generate draft YARA rules syntax (inside ```yara code blocks, with standard 4-space indentation for meta:, strings:, and condition: sections) for any identified malicious files. Also list network blocklist candidates (malicious IPs and domains).\n"
        "IV. Key Threats Identified: Detailed analysis of malicious files, heavily categorized by severity.\n"
        "V. Undetected/Benign Observations: Discuss notable benign or undetected files and their purpose.\n\n"
        "CRITICAL FORMATTING INSTRUCTION: Whenever you mention a specific File Hash, Threat Actor, or Campaign, you MUST STRICTLY PRESERVE its exact markdown hyperlink (e.g., [Name](URL)) provided in the DATA. Do NOT output plain text names if a URL was provided in the source data. Weave the links natively into your analysis.\n\n"
        "DATA:\n{report_text}"
    )


def generate_gemini_report(gemini_key, report_text, custom_prompt=None, prompt_file=None, focus_mode=None, model_name='gemini-flash-latest', attached_files=None):
    """
    Calls Gemini (default: gemini-flash-latest) to synthesize a threat risk or data leak report based on VT summaries.
    Optionally attaches raw document bytes (PDF/binary) for multimodal visual inspection.
    """
    if not HAS_GENAI:
        sys.stderr.write("Warning: 'google-genai' package is not installed. Gemini Risk Report skipped.\n")
        return None
    try:
        raw_template = load_prompt_template(
            profile_or_path=focus_mode,
            custom_prompt=custom_prompt,
            prompt_file=prompt_file
        )

        if "{report_text}" in raw_template:
            prompt = raw_template.format(report_text=report_text)
        elif "DATA:" in raw_template:
            prompt = f"{raw_template}\n\n{report_text}"
        else:
            prompt = (
                f"You are a Senior Cyber Threat Intelligence Analyst.\n\n"
                f"ANALYST INSTRUCTIONS / FOCUS:\n{raw_template}\n\n"
                f"CRITICAL FORMATTING INSTRUCTION: Whenever you mention a specific File Hash, Threat Actor, Campaign, or Entity, you MUST STRICTLY PRESERVE its exact markdown hyperlink (e.g., [Name](URL) or [Hash](https://www.virustotal.com/gui/file/...)) provided in the DATA. Do NOT output plain text names if a URL was provided in the source data. Weave the links natively into your analysis.\n\n"
                f"If generating YARA rules, ensure standard 4-space indentation inside ```yara code blocks.\n\n"
                f"DATA:\n{report_text}"
            )

        # Build contents payload (Prompt text + optional multimodal file attachments)
        contents = [prompt]
        if attached_files:
            for fpath in attached_files:
                if fpath and os.path.exists(fpath):
                    mime = "application/pdf" if fpath.lower().endswith(".pdf") else "application/octet-stream"
                    try:
                        with open(fpath, "rb") as bf:
                            file_bytes = bf.read()
                        contents.append(types.Part.from_bytes(data=file_bytes, mime_type=mime))
                        sys.stderr.write(f"👁️ Attached multimodal file for visual Gemini inspection: {os.path.basename(fpath)} ({len(file_bytes)} bytes)\n")
                    except Exception as e:
                        sys.stderr.write(f"Warning: Failed to attach file bytes for multimodal analysis: {e}\n")

        # Client initialization
        http_opts = {'headers': {'Referer': 'https://unified-feed-ui-689056354051.us-central1.run.app/'}}
        if not gemini_key:
            gemini_key = os.environ.get("GEMINI_API_KEY")
        if gemini_key:
            client = genai.Client(api_key=gemini_key, http_options=http_opts)
        else:
            client = genai.Client(http_options=http_opts)
        
        target_model = model_name or 'gemini-flash-latest'
        sys.stderr.write(f"Generating AI Risk Report via Gemini ({target_model})...\n")
        response = client.models.generate_content(
            model=target_model,
            contents=contents,
        )
        return response.text
    except Exception as e:
        sys.stderr.write(f"Error generating Gemini Report: {e}\n")
        return None


def get_target_sort_key(data):
    """
    Sort key helper to prioritize positive/found results over unknown/not-found targets:
    Rank 0: Malicious / Critical / High severity
    Rank 1: Suspicious / Medium severity
    Rank 2: Found targets in VT (Positive results: names present, gti_assessment present, vendor detections)
    Rank 3: Unknown / Not Found targets
    """
    verdict = str(data.get("verdict", "")).upper()
    assessment = data.get("gti_assessment") or {}
    assess_verdict = str(assessment.get("verdict", {}).get("value", "") if isinstance(assessment, dict) else "").upper()
    severity = str(assessment.get("severity", {}).get("value", "") if isinstance(assessment, dict) else "").upper()
    names = data.get("names", [])
    
    is_not_found = ("UNKNOWN" in verdict and not names and not assessment) or "NOT FOUND" in verdict
    
    if "MALICIOUS" in verdict or "MALICIOUS" in assess_verdict or "HIGH" in severity or "CRITICAL" in severity:
        rank = 0
    elif "SUSPICIOUS" in verdict or "SUSPICIOUS" in assess_verdict or "MEDIUM" in severity:
        rank = 1
    elif not is_not_found:
        rank = 2  # Found target (positive result in VT database)
    else:
        rank = 3  # Not found target
        
    target_name = (names[0] if names else data.get("target", "")).lower()
    return (rank, target_name)


def generate_report(cache_dir, output_file, target_id=None, use_gemini=False, gemini_key=None, custom_prompt=None, prompt_file=None, focus_mode=None, model_name='gemini-flash-latest'):
    """
    Aggregates cached JSON analyses into a formatted Markdown report.
    
    Args:
        cache_dir (str): Path to the cache directory.
        output_file (str): Path to save the Markdown report.
        target_id (str): If provided, filters the report to only this target.
    """
    if not os.path.exists(cache_dir):
        sys.stderr.write(f"Error: Cache directory {cache_dir} does not exist.\n")
        return

    report_lines = []
    # Dynamic header based on whether we filtered or aggregated
    title = "GTI Analysis Report" if target_id else "Aggregated GTI Analysis Report"
    report_lines.append(f"# {title}")
    report_lines.append(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # Filter files in cache
    files = [f for f in os.listdir(cache_dir) if f.endswith('.json')]
    if target_id:
        if isinstance(target_id, str):
            target_ids = [target_id]
        else:
            target_ids = target_id
            
        target_filenames = set(f"{t}.json" for t in target_ids)
        files = [f for f in files if f in target_filenames]
        
        if not files:
            sys.stderr.write(f"Warning: No cached results found for provided target(s).\n")
    
    if not files:
        report_lines.append("No cached reports found.")
    else:
        loaded_data = []
        for filename in files:
            path = os.path.join(cache_dir, filename)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    loaded_data.append((filename, data))
            except Exception:
                pass

        # Sort targets so positive/found results appear at top of report
        loaded_data.sort(key=lambda x: get_target_sort_key(x[1]))

        for filename, data in loaded_data:
            try:
                # Extract descriptive fields
                ioc_type = data.get("type", "file")
                target = data.get("target", filename.replace('.json', ''))
                analysis_file_hash = data.get("file_hash")
                names = data.get("names", [])
                
                # Determine primary title
                if ioc_type == "file":
                    primary_title = names[0] if names else analysis_file_hash or target
                else:
                    primary_title = target
                
                verdict = data.get("verdict", "Unknown")
                
                # GTI Assessment Details
                assessment = data.get("gti_assessment", {})
                severity = "N/A"
                assess_verdict = "N/A"
                if isinstance(assessment, dict) and assessment:
                    severity = assessment.get("severity", {}).get("value", "N/A")
                    assess_verdict = assessment.get("verdict", {}).get("value", "N/A")
                
                severity = severity.replace("SEVERITY_", "")
                assess_verdict = assess_verdict.replace("VERDICT_", "")
                
                # Extract AI Code Insight summary
                insights = data.get("code_insights", {})
                summary = ""
                if isinstance(insights, dict):
                    summary = insights.get("summary", "")
                elif isinstance(insights, str):
                     summary = insights
                summary = summary.strip()

                # Determine GTI URL for title hyperlink
                gti_url = None
                if ioc_type == "file":
                    target_hash = analysis_file_hash or (primary_title if re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', primary_title) else target)
                    if target_hash and re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', target_hash):
                        gti_url = f"https://www.virustotal.com/gui/file/{target_hash}"
                elif ioc_type == "domain":
                    gti_url = f"https://www.virustotal.com/gui/domain/{primary_title}"
                elif ioc_type == "ip":
                    gti_url = f"https://www.virustotal.com/gui/ip-address/{primary_title}"
                elif ioc_type == "url":
                    u_id = data.get("url_id") or base64.b64encode(primary_title.encode('utf-8')).decode('utf-8').rstrip('=')
                    gti_url = f"https://www.virustotal.com/gui/url/{u_id}"

                # Build Markdown section
                if gti_url:
                    report_lines.append(f"## Target ({ioc_type.upper()}): [{primary_title}]({gti_url})")
                else:
                    report_lines.append(f"## Target ({ioc_type.upper()}): `{primary_title}`")

                if ioc_type == "file" and analysis_file_hash:
                    report_lines.append(f"- **Hash (VT Link)**: [{analysis_file_hash}](https://www.virustotal.com/gui/file/{analysis_file_hash})")
                
                report_lines.append(f"- **Verdict**: {verdict}")
                if isinstance(assessment, dict) and assessment and assess_verdict != "N/A":
                    report_lines.append(f"- **Assessment Verdict**: {assess_verdict}")
                
                if severity != "N/A":
                    report_lines.append(f"- **Severity**: {severity}")
                
                threat_actors = data.get("threat_actors", [])
                if threat_actors:
                    parsed_actors = []
                    for act in threat_actors:
                        if isinstance(act, dict) and 'id' in act and 'name' in act:
                            act_uuid = act['id'].replace('threat-actor--', '')
                            parsed_actors.append(f"[{act['name']}](https://www.virustotal.com/gui/collection/threat-actor--{act_uuid})")
                        elif isinstance(act, str):
                            safe_search = urllib.parse.quote(f'threat_actor:"{act}"')
                            parsed_actors.append(f"[{act}](https://www.virustotal.com/gui/search/{safe_search})")
                    if parsed_actors:
                        report_lines.append(f"- **Threat Actors**: {', '.join(parsed_actors)}")
                        
                campaigns = data.get("campaigns", [])
                if campaigns:
                    parsed_campaigns = []
                    for cmp in campaigns:
                        if isinstance(cmp, dict) and 'id' in cmp and 'name' in cmp:
                            cmp_uuid = cmp['id'].replace('campaign--', '')
                            parsed_campaigns.append(f"[{cmp['name']}](https://www.virustotal.com/gui/collection/campaign--{cmp_uuid})")
                        elif isinstance(cmp, str):
                            safe_search = urllib.parse.quote(f'campaign:"{cmp}"')
                            parsed_campaigns.append(f"[{cmp}](https://www.virustotal.com/gui/search/{safe_search})")
                    if parsed_campaigns:
                        report_lines.append(f"- **Campaigns**: {', '.join(parsed_campaigns)}")

                # Crowdsourced YARA Rules Matches
                crowdsourced_yara = data.get("crowdsourced_yara", [])
                if crowdsourced_yara:
                    report_lines.append("- **Matched Crowdsourced YARA Rules**:")
                    for cy in crowdsourced_yara:
                        desc = f" ({cy['description']})" if cy.get("description") else ""
                        ruleset_str = f" in ruleset '{cy['ruleset_name']}'" if cy.get("ruleset_name") else ""
                        report_lines.append(f"  - `{cy['rule_name']}`{ruleset_str}{desc} (Source: {cy.get('source', 'N/A')})")
                    
                # Lookalike Sites sharing Favicon
                correlated_icons = data.get("correlated_icons", [])
                if correlated_icons:
                    report_lines.append("- **Correlated Lookalike Sites (Same Favicon)**:")
                    for ci in correlated_icons:
                        report_lines.append(f"  - [{ci['target']}](https://www.virustotal.com/gui/{ci['type']}/{ci['target']}) (Type: {ci['type'].upper()})")

                # MITRE ATT&CK TTP Pivot results
                behavioral_network = data.get("behavioral_network_iocs", {})
                if behavioral_network:
                    matching_files = data.get("matching_files", [])
                    if matching_files:
                        report_lines.append("- **Malicious Files Utilizing TTP**:")
                        for mf in matching_files[:5]:
                            report_lines.append(f"  - [{mf}](https://www.virustotal.com/gui/file/{mf})")
                        if len(matching_files) > 5:
                            report_lines.append(f"  - ... and {len(matching_files) - 5} more files.")
                            
                    domains = behavioral_network.get("domains", [])
                    if domains:
                        report_lines.append("- **Harvested Contacted Domains**:")
                        for d in domains:
                            report_lines.append(f"  - [{d}](https://www.virustotal.com/gui/domain/{d})")
                    ips = behavioral_network.get("ips", [])
                    if ips:
                        report_lines.append("- **Harvested Contacted IPs**:")
                        for ip in ips:
                            report_lines.append(f"  - [{ip}](https://www.virustotal.com/gui/ip-address/{ip})")

                # Threat Actor Industry Target/Campaign Indicator harvesting
                harvested_ioc_stream = data.get("harvested_ioc_stream", {})
                if harvested_ioc_stream:
                    identified_actors = data.get("identified_actors", [])
                    if identified_actors:
                        report_lines.append("- **Identified Threat Actors**:")
                        for ia in identified_actors:
                            report_lines.append(f"  - [{ia['name']}](https://www.virustotal.com/gui/collection/{ia['id']})")
                            
                    hashes = harvested_ioc_stream.get("hashes", [])
                    if hashes:
                        report_lines.append("- **Harvested File Hashes**:")
                        for h in hashes[:10]:
                            report_lines.append(f"  - [{h}](https://www.virustotal.com/gui/file/{h})")
                        if len(hashes) > 10:
                            report_lines.append(f"  - ... and {len(hashes) - 10} more hashes.")
                            
                    domains = harvested_ioc_stream.get("domains", [])
                    if domains:
                        report_lines.append("- **Harvested Domains**:")
                        for d in domains[:10]:
                            report_lines.append(f"  - [{d}](https://www.virustotal.com/gui/domain/{d})")
                        if len(domains) > 10:
                            report_lines.append(f"  - ... and {len(domains) - 10} more domains.")
                            
                    ips = harvested_ioc_stream.get("ips", [])
                    if ips:
                        report_lines.append("- **Harvested IPs**:")
                        for ip in ips[:10]:
                            report_lines.append(f"  - [{ip}](https://www.virustotal.com/gui/ip-address/{ip})")
                        if len(ips) > 10:
                            report_lines.append(f"  - ... and {len(ips) - 10} more IPs.")
                    
                # Communicating Infrastructure & Relationships
                comm_infra = data.get("communicating_infrastructure", {})
                if comm_infra and any(comm_infra.values()):
                    report_lines.append("\n### 🌐 Communicating Infrastructure & Relationships")
                    
                    c_domains = comm_infra.get("contacted_domains", [])
                    if c_domains:
                        report_lines.append("- **Contacted Domains**:")
                        for item in c_domains[:15]:
                            report_lines.append(f"  - [{item['domain']}]({item['gti_link']}) *(Verdict: {item['verdict']})*")
                            
                    c_ips = comm_infra.get("contacted_ips", [])
                    if c_ips:
                        report_lines.append("- **Contacted IP Addresses**:")
                        for item in c_ips[:15]:
                            report_lines.append(f"  - [{item['ip']}]({item['gti_link']}) *(Verdict: {item['verdict']})*")
                            
                    c_urls = comm_infra.get("contacted_urls", []) or comm_infra.get("urls", [])
                    if c_urls:
                        report_lines.append("- **Contacted / Associated URLs**:")
                        for item in c_urls[:15]:
                            report_lines.append(f"  - [{item['url']}]({item['gti_link']}) *(Verdict: {item['verdict']})*")

                    itw_urls = comm_infra.get("itw_urls", [])
                    if itw_urls:
                        report_lines.append("- **In-The-Wild (ITW) URLs**:")
                        for item in itw_urls[:10]:
                            report_lines.append(f"  - [{item['url']}]({item['gti_link']}) *(Verdict: {item['verdict']})*")

                    c_files = comm_infra.get("communicating_files", [])
                    if c_files:
                        report_lines.append("- **Communicating Malicious Files**:")
                        for item in c_files[:15]:
                            report_lines.append(f"  - [{item['name']} ({item['file_hash'][:12]}...)]({item['gti_link']}) *(Verdict: {item['verdict']})*")

                    p_files = comm_infra.get("execution_parents", [])
                    if p_files:
                        report_lines.append("- **Execution Parent Binaries**:")
                        for item in p_files[:10]:
                            report_lines.append(f"  - [{item['name']} ({item['file_hash'][:12]}...)]({item['gti_link']}) *(Verdict: {item['verdict']})*")

                    res = comm_infra.get("resolutions", [])
                    if res:
                        report_lines.append("- **IP / Domain Resolutions**:")
                        for item in res[:15]:
                            ent = item.get("domain") or item.get("ip") or item.get("entity")
                            report_lines.append(f"  - [{ent}]({item['gti_link']}) *(Date: {item.get('date', 'N/A')})*")

                    subs = comm_infra.get("subdomains", [])
                    if subs:
                        report_lines.append("- **Subdomains**:")
                        for item in subs[:15]:
                            report_lines.append(f"  - [{item['domain']}]({item['gti_link']})")

                if summary and summary != "No insights found." and summary != "No summary found.":
                    report_lines.append(f"- **Analysis Summary**:\n  {summary}\n")
                report_lines.append("---")
                
            except Exception as e:
                report_lines.append(f"## File: `{filename}`")
                report_lines.append(f"- **Error**: Failed to parse - {str(e)}\n")
                report_lines.append("---")

    report_text = '\n'.join(report_lines)
    
    # Optional Gemini Summary
    gemini_summary = ""
    if use_gemini or gemini_key:
        attached_files = []
        dl_dir = os.path.join(cache_dir, "downloads")
        if os.path.exists(dl_dir):
            for f in os.listdir(dl_dir):
                attached_files.append(os.path.join(dl_dir, f))
        if target_id and os.path.exists(target_id) and os.path.isfile(target_id):
            attached_files.append(target_id)

        gemini_summary = generate_gemini_report(
            gemini_key=gemini_key,
            report_text=report_text,
            custom_prompt=custom_prompt,
            prompt_file=prompt_file,
            focus_mode=focus_mode,
            model_name=model_name,
            attached_files=attached_files
        )
        if gemini_summary:
            report_lines.insert(2, "\n## Executive AI Risk Report (Gemini)\n" + gemini_summary + "\n\n---\n")
            report_text = '\n'.join(report_lines)

    # Write final report to disk
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(report_text)

    sys.stderr.write(f"\n✅ Report generated successfully at: {output_file}\n")
    return gemini_summary


def generate_pdf_report(cache_dir, output_file, target_id=None, use_gemini=False, gemini_key=None, gemini_summary_override="", custom_prompt=None, prompt_file=None, focus_mode=None, model_name='gemini-flash-latest'):
    """
    Aggregates cached JSON analyses into a formatted PDF report using ReportLab.
    """
    if not os.path.exists(cache_dir):
        sys.stderr.write(f"Error: Cache directory {cache_dir} does not exist.\n")
        return ""

    title = "GTI Analysis Report" if target_id else "Aggregated GTI Analysis Report"
    
    files = [f for f in os.listdir(cache_dir) if f.endswith('.json')]
    if target_id:
        if isinstance(target_id, str):
            target_ids = [target_id]
        else:
            target_ids = target_id
            
        target_filenames = set(f"{t}.json" for t in target_ids)
        files = [f for f in files if f in target_filenames]
        
        if not files:
            sys.stderr.write(f"Warning: No cached results found for provided target(s) for PDF generation.\n")
            return ""
            
    if not files:
        sys.stderr.write("No cached reports found for PDF generation.\n")
        return ""
        
    analyses_list = []
    report_lines_for_gemini = [f"# {title}", f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"]
    
    loaded_data = []
    for filename in files:
        path = os.path.join(cache_dir, filename)
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                loaded_data.append((filename, data))
        except Exception:
            pass

    # Sort targets so positive/found results appear at top of report
    loaded_data.sort(key=lambda x: get_target_sort_key(x[1]))

    for filename, data in loaded_data:
        try:
            ioc_type = data.get("type", "file")
            target = data.get("target", filename.replace('.json', ''))
            analysis_file_hash = data.get("file_hash") or data.get("target")
            if not (analysis_file_hash and re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', str(analysis_file_hash))):
                analysis_file_hash = ""
            names = data.get("names", [])
            if ioc_type == "file":
                primary_title = names[0] if names else analysis_file_hash or target
            else:
                primary_title = target
            verdict = data.get("verdict", "Unknown")
            
            assessment = data.get("gti_assessment", {})
            severity = "N/A"
            assess_verdict = "N/A"
            if isinstance(assessment, dict) and assessment:
                severity = str(assessment.get("severity", {}).get("value", "N/A")).replace("SEVERITY_", "")
                assess_verdict = str(assessment.get("verdict", {}).get("value", "N/A")).replace("VERDICT_", "")
                
            insights = data.get("code_insights", {})
            summary = ""
            if isinstance(insights, dict):
                summary = insights.get("summary", "")
            elif isinstance(insights, str):
                summary = insights
            summary = str(summary or "").strip()
            
            threat_actors = data.get("threat_actors", [])
            actor_names = []
            if threat_actors:
                for act in threat_actors:
                    if isinstance(act, dict) and 'name' in act:
                        actor_names.append(act['name'])
                    elif isinstance(act, str):
                        actor_names.append(act)
                        
            campaigns = data.get("campaigns", [])
            campaign_names = []
            if campaigns:
                for cmp in campaigns:
                    if isinstance(cmp, dict) and 'name' in cmp:
                        campaign_names.append(cmp['name'])
                    elif isinstance(cmp, str):
                        campaign_names.append(cmp)
                        
            cache_id = filename.replace('.json', '')
            screenshot_file = os.path.join(cache_dir, f"{cache_id}_screenshot.png")
            screenshot_path = screenshot_file if os.path.exists(screenshot_file) else None

            analyses_list.append({
                "type": ioc_type,
                "primary_title": primary_title,
                "file_hash": analysis_file_hash or "",
                "verdict": verdict,
                "assess_verdict": assess_verdict,
                "severity": severity,
                "summary": summary,
                "threat_actor_names": actor_names,
                "campaign_names": campaign_names,
                "correlated_icons": data.get("correlated_icons", []),
                "behavioral_network_iocs": data.get("behavioral_network_iocs", {}),
                "harvested_ioc_stream": data.get("harvested_ioc_stream", {}),
                "identified_actors": data.get("identified_actors", []),
                "crowdsourced_yara": data.get("crowdsourced_yara", []),
                "communicating_infrastructure": data.get("communicating_infrastructure", {}),
                "screenshot_path": screenshot_path
            })
            
            report_lines_for_gemini.append(f"Target: {primary_title} | Verdict: {verdict} | Severity: {severity} | Summary: {summary}")
        except Exception as e:
            sys.stderr.write(f"Warning: Failed to parse {filename} for PDF: {e}\n")
            
    gemini_summary = gemini_summary_override
    if (use_gemini or gemini_key) and not gemini_summary:
        attached_files = []
        dl_dir = os.path.join(cache_dir, "downloads")
        if os.path.exists(dl_dir):
            for f in os.listdir(dl_dir):
                attached_files.append(os.path.join(dl_dir, f))
        if target_id and os.path.exists(target_id) and os.path.isfile(target_id):
            attached_files.append(target_id)

        gemini_summary = generate_gemini_report(
            gemini_key=gemini_key,
            report_text='\n'.join(report_lines_for_gemini),
            custom_prompt=custom_prompt,
            prompt_file=prompt_file,
            focus_mode=focus_mode,
            model_name=model_name,
            attached_files=attached_files
        )
        
    try:
        from pdf_generator import generate_analyse_pdf_report
        pdf_buffer = generate_analyse_pdf_report(analyses_list, title, gemini_summary=gemini_summary or "")
        
        if output_file.endswith(".md"):
            pdf_path = output_file[:-3] + ".pdf"
        elif not output_file.endswith(".pdf"):
            pdf_path = output_file + ".pdf"
        else:
            pdf_path = output_file
            
        with open(pdf_path, "wb") as f:
            f.write(pdf_buffer.getvalue())
        sys.stderr.write(f"\n✅ PDF Report generated successfully at: {pdf_path}\n")
        return gemini_summary
    except Exception as e:
        sys.stderr.write(f"\n❌ Error rendering PDF Report: {e}\n")
        return ""


def handle_reports(args, target_id=None):
    if not getattr(args, 'report', False) and not getattr(args, 'pdf', False):
        return ""
    
    focus_mode = getattr(args, 'prompt_profile', None) or getattr(args, 'prompt_focus', None)
    if not focus_mode and getattr(args, 'saudi_energy', False):
        focus_mode = "saudi_energy"
    elif not focus_mode and getattr(args, 'data_leak', False):
        focus_mode = "data_leak"
        
    custom_prompt = getattr(args, 'prompt', None)
    prompt_file = getattr(args, 'prompt_file', None)
    model_name = getattr(args, 'model', 'gemini-flash-latest')

    gemini_sum = ""
    if getattr(args, 'report', False):
        gemini_sum = generate_report(
            CACHE_DIR,
            args.report_path,
            target_id=target_id,
            use_gemini=args.gemini,
            gemini_key=args.gemini_key,
            custom_prompt=custom_prompt,
            prompt_file=prompt_file,
            focus_mode=focus_mode,
            model_name=model_name
        )
    if getattr(args, 'pdf', False):
        pdf_sum = generate_pdf_report(
            CACHE_DIR,
            args.report_path,
            target_id=target_id,
            use_gemini=args.gemini,
            gemini_key=args.gemini_key,
            gemini_summary_override=gemini_sum,
            custom_prompt=custom_prompt,
            prompt_file=prompt_file,
            focus_mode=focus_mode,
            model_name=model_name
        )
        if not gemini_sum:
            gemini_sum = pdf_sum
    return gemini_sum


def is_ip_address(val):
    """
    Checks if a string is a valid IPv4 or IPv6 address.
    """
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def process_ioc(ioc, ioc_type, api_key, args):
    """
    Concurrently processes lookups and pivots for files, domains, URLs, IPs, TTPs, and threat actors.
    """
    headers = {"X-Apikey": api_key, "x-tool": "vt-ui-main-cli"}
    cache_id = get_cache_id(ioc, ioc_type)
    
    result = None
    if not getattr(args, 'no_cache', False):
        result = load_cache(cache_id)
        
    if result and not getattr(args, 'force', False):
        result["_source"] = "local_cache"
        if ioc_type in ["domain", "url"]:
            fetch_and_cache_screenshot(ioc, ioc_type, cache_id, api_key, debug=getattr(args, 'debug', False))
        return ioc, result, "local_cache"
        
    # Baseline final output
    final_output = {
        "type": ioc_type,
        "target": ioc,
        "file_hash": ioc if ioc_type == "file" else None,
        "analysis_date": datetime.now().isoformat(),
        "verdict": "Unknown (Not found)",
        "code_insights": None,
        "tags": [],
        "names": [],
        "gti_assessment": None,
        "threat_actors": [],
        "campaigns": [],
        "crowdsourced_yara": []
    }
    
    # Helper to parse assessment and verdict for files, domains, urls, ips
    def parse_common_attributes(attributes):
        stats = attributes.get("last_analysis_stats", {})
        if stats:
            total = sum(stats.values())
            malicious = stats.get("malicious", 0)
            final_output["verdict"] = f"{malicious}/{total} security vendors flagged this."
        
        final_output["tags"] = attributes.get("tags", [])
        final_output["names"] = attributes.get("names", [])
        if "gti_assessment" in attributes:
            final_output["gti_assessment"] = attributes["gti_assessment"]
            
        # Parse crowdsourced YARA if present
        yara_results = attributes.get("crowdsourced_yara_results", [])
        for yr in yara_results:
            final_output["crowdsourced_yara"].append({
                "rule_name": yr.get("rule_name"),
                "ruleset_name": yr.get("ruleset_name"),
                "description": yr.get("description"),
                "source": yr.get("source")
            })

    # Helper to fetch actors/campaigns and communicating infrastructure
    def fetch_relationships(base_path, key):
        # Fetch Threat Actors
        try:
            actor_resp = requests.get(f"{BASE_URL}/{base_path}/{key}/threat_actors", headers=headers)
            if actor_resp.status_code == 200:
                actors = []
                for x in actor_resp.json().get("data", []):
                    name = x.get("attributes", {}).get("name")
                    act_id = x.get("id")
                    if name and act_id: actors.append({"name": name, "id": act_id})
                    elif name: actors.append(name)
                if actors:
                    final_output["threat_actors"] = actors
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: Failed to fetch threat actors - {e}\n")
            
        # Fetch Campaigns
        try:
            camp_resp = requests.get(f"{BASE_URL}/{base_path}/{key}/campaigns", headers=headers)
            if camp_resp.status_code == 200:
                campaign_list = []
                for x in camp_resp.json().get("data", []):
                    name = x.get("attributes", {}).get("name")
                    cmp_id = x.get("id")
                    if name and cmp_id: campaign_list.append({"name": name, "id": cmp_id})
                    elif name: campaign_list.append(name)
                if campaign_list:
                    final_output["campaigns"] = campaign_list
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: Failed to fetch campaigns - {e}\n")

        # Fetch Communicating Infrastructure & Relationships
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

        def get_verdict_str(attrs):
            stats = attrs.get("last_analysis_stats", {})
            if stats:
                mal = stats.get("malicious", 0)
                tot = sum(stats.values())
                if tot > 0:
                    return f"{mal}/{tot} malicious"
            return "Undetected"

        if base_path == "files":
            try:
                r = requests.get(f"{BASE_URL}/files/{key}/contacted_domains", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        d_id = x.get("id")
                        if d_id:
                            attrs = x.get("attributes", {})
                            comm_infra["contacted_domains"].append({
                                "domain": d_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/domain/{d_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/files/{key}/contacted_ips", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        ip_id = x.get("id")
                        if ip_id:
                            attrs = x.get("attributes", {})
                            comm_infra["contacted_ips"].append({
                                "ip": ip_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/files/{key}/contacted_urls", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["contacted_urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/files/{key}/itw_urls", headers=headers, params={"limit": 10})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["itw_urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/files/{key}/execution_parents", headers=headers, params={"limit": 10})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        p_hash = x.get("id")
                        attrs = x.get("attributes", {})
                        p_name = (attrs.get("names") or ["Parent Binary"])[0]
                        if p_hash:
                            comm_infra["execution_parents"].append({
                                "file_hash": p_hash,
                                "name": p_name,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/file/{p_hash}"
                            })
            except Exception: pass

        elif base_path == "domains":
            try:
                r = requests.get(f"{BASE_URL}/domains/{key}/resolutions", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        ip_addr = attrs.get("ip_address")
                        date_val = attrs.get("date")
                        date_str = datetime.fromtimestamp(date_val).strftime("%Y-%m-%d") if date_val else "N/A"
                        if ip_addr:
                            comm_infra["resolutions"].append({
                                "ip": ip_addr,
                                "date": date_str,
                                "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_addr}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/domains/{key}/subdomains", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        sub_id = x.get("id")
                        if sub_id:
                            comm_infra["subdomains"].append({
                                "domain": sub_id,
                                "gti_link": f"https://www.virustotal.com/gui/domain/{sub_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/domains/{key}/communicating_files", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        f_hash = x.get("id")
                        attrs = x.get("attributes", {})
                        f_name = (attrs.get("names") or [f_hash[:12]])[0]
                        if f_hash:
                            comm_infra["communicating_files"].append({
                                "file_hash": f_hash,
                                "name": f_name,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/file/{f_hash}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/domains/{key}/urls", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

        elif base_path == "ip_addresses":
            try:
                r = requests.get(f"{BASE_URL}/ip_addresses/{key}/resolutions", headers=headers, params={"limit": 15})
                if r.status_code == 200:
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
                r = requests.get(f"{BASE_URL}/ip_addresses/{key}/communicating_files", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        f_hash = x.get("id")
                        attrs = x.get("attributes", {})
                        f_name = (attrs.get("names") or [f_hash[:12]])[0]
                        if f_hash:
                            comm_infra["communicating_files"].append({
                                "file_hash": f_hash,
                                "name": f_name,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/file/{f_hash}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/ip_addresses/{key}/urls", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        attrs = x.get("attributes", {})
                        u_str = attrs.get("url") or x.get("id")
                        u_id = x.get("id")
                        if u_str:
                            comm_infra["urls"].append({
                                "url": u_str,
                                "url_id": u_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/url/{u_id}"
                            })
            except Exception: pass

        elif base_path == "urls":
            try:
                r = requests.get(f"{BASE_URL}/urls/{key}/contacted_domains", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        d_id = x.get("id")
                        if d_id:
                            attrs = x.get("attributes", {})
                            comm_infra["contacted_domains"].append({
                                "domain": d_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/domain/{d_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/urls/{key}/contacted_ips", headers=headers, params={"limit": 15})
                if r.status_code == 200:
                    for x in r.json().get("data", []):
                        ip_id = x.get("id")
                        if ip_id:
                            attrs = x.get("attributes", {})
                            comm_infra["contacted_ips"].append({
                                "ip": ip_id,
                                "verdict": get_verdict_str(attrs),
                                "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_id}"
                            })
            except Exception: pass

            try:
                r = requests.get(f"{BASE_URL}/urls/{key}/last_serving_ip_address", headers=headers)
                if r.status_code == 200:
                    x = r.json().get("data", {})
                    ip_id = x.get("id")
                    if ip_id:
                        attrs = x.get("attributes", {})
                        comm_infra["contacted_ips"].append({
                            "ip": ip_id,
                            "verdict": get_verdict_str(attrs),
                            "gti_link": f"https://www.virustotal.com/gui/ip-address/{ip_id}"
                        })
            except Exception: pass

        if any(comm_infra.values()):
            final_output["communicating_infrastructure"] = comm_infra

    # Helper for Favicon pivot
    def fetch_favicon_pivot(attributes):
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
            search_url = f"{BASE_URL}/intelligence/search"
            search_resp = requests.get(search_url, headers=headers, params={"query": search_query, "limit": 20})
            if search_resp.status_code == 200:
                lookalikes = []
                for x in search_resp.json().get("data", []):
                    target_val = x.get("id")
                    t_type = x.get("type")
                    if target_val and target_val != ioc:
                        lookalikes.append({"target": target_val, "type": t_type})
                if lookalikes:
                    final_output["correlated_icons"] = lookalikes
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: Favicon pivot search failed - {e}\n")

    # --- DISPATCH TYPE LOOKUP ---
    if ioc_type == "file":
        try:
            file_url = f"{BASE_URL}/files/{ioc}"
            file_resp = requests.get(file_url, headers=headers)
            if file_resp.status_code == 200:
                file_data = file_resp.json().get("data", {}).get("attributes", {})
                parse_common_attributes(file_data)
                
                # Fetch Code Insights
                existing = file_data.get("codeinsights_reports") or file_data.get("codeinsights")
                if not existing:
                    for res in file_data.get("crowdsourced_ai_results", []):
                        if res.get("category") == "code_insight" and res.get("analysis"):
                            existing = {"summary": res["analysis"], "description": "Retrieved from AI Results"}
                            break
                if existing:
                    final_output["code_insights"] = existing
                
                # Optionally download raw file for multimodal visual analysis
                if getattr(args, 'download', False):
                    dl_path = download_file_from_vt(ioc, api_key, debug=getattr(args, 'debug', False))
                    if dl_path:
                        final_output["downloaded_file_path"] = dl_path

                # Fetch relationships & communicating infrastructure
                gti_assessment = file_data.get("gti_assessment", {})
                assess_verdict = gti_assessment.get("verdict", {}).get("value", "") if isinstance(gti_assessment, dict) else ""
                if "MALICIOUS" in assess_verdict.upper() or "MALICIOUS" in final_output["verdict"].upper() or getattr(args, 'relationship_report', False) or getattr(args, 'report', False) or getattr(args, 'pdf', False):
                    fetch_relationships("files", ioc)
            else:
                if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: VT File Lookup status code {file_resp.status_code}\n")
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: File Lookup Error - {e}\n")

    elif ioc_type == "domain":
        try:
            domain_url = f"{BASE_URL}/domains/{ioc}"
            dom_resp = requests.get(domain_url, headers=headers)
            domain_data = None
            if dom_resp.status_code == 200:
                domain_data = dom_resp.json().get("data", {}).get("attributes", {})
            
            if (not domain_data or getattr(args, 'force', False)):
                anal_res = analyse_domain(ioc, api_key, debug=getattr(args, 'debug', False), raw=getattr(args, 'raw', False))
                if anal_res:
                    dom_resp = requests.get(domain_url, headers=headers)
                    if dom_resp.status_code == 200:
                        domain_data = dom_resp.json().get("data", {}).get("attributes", {})
                        
            if domain_data:
                parse_common_attributes(domain_data)
                gti_assessment = domain_data.get("gti_assessment", {})
                assess_verdict = gti_assessment.get("verdict", {}).get("value", "") if isinstance(gti_assessment, dict) else ""
                if "MALICIOUS" in assess_verdict.upper() or "MALICIOUS" in final_output["verdict"].upper() or getattr(args, 'relationship_report', False) or getattr(args, 'report', False) or getattr(args, 'pdf', False):
                    fetch_relationships("domains", ioc)
                fetch_favicon_pivot(domain_data)
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: Domain Lookup Error - {e}\n")

    elif ioc_type == "url":
        try:
            url_id = base64.b64encode(ioc.encode('utf-8')).decode('utf-8').rstrip('=')
            url_endpoint = f"{BASE_URL}/urls/{url_id}"
            url_resp = requests.get(url_endpoint, headers=headers)
            url_data = None
            if url_resp.status_code == 200:
                url_data = url_resp.json().get("data", {}).get("attributes", {})
                
            if (not url_data or getattr(args, 'force', False)):
                anal_res = analyse_url(ioc, api_key, debug=getattr(args, 'debug', False), raw=getattr(args, 'raw', False))
                if anal_res:
                    url_resp = requests.get(url_endpoint, headers=headers)
                    if url_resp.status_code == 200:
                        url_data = url_resp.json().get("data", {}).get("attributes", {})
            
            if url_data:
                parse_common_attributes(url_data)
                gti_assessment = url_data.get("gti_assessment", {})
                assess_verdict = gti_assessment.get("verdict", {}).get("value", "") if isinstance(gti_assessment, dict) else ""
                if "MALICIOUS" in assess_verdict.upper() or "MALICIOUS" in final_output["verdict"].upper() or getattr(args, 'relationship_report', False) or getattr(args, 'report', False) or getattr(args, 'pdf', False):
                    fetch_relationships("urls", url_id)
                fetch_favicon_pivot(url_data)
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: URL Lookup Error - {e}\n")

    elif ioc_type == "ip":
        try:
            ip_url = f"{BASE_URL}/ip_addresses/{ioc}"
            ip_resp = requests.get(ip_url, headers=headers)
            if ip_resp.status_code == 200:
                ip_data = ip_resp.json().get("data", {}).get("attributes", {})
                parse_common_attributes(ip_data)
                gti_assessment = ip_data.get("gti_assessment", {})
                assess_verdict = gti_assessment.get("verdict", {}).get("value", "") if isinstance(gti_assessment, dict) else ""
                if "MALICIOUS" in assess_verdict.upper() or "MALICIOUS" in final_output["verdict"].upper() or getattr(args, 'relationship_report', False) or getattr(args, 'report', False) or getattr(args, 'pdf', False):
                    fetch_relationships("ip_addresses", ioc)
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: IP Lookup Error - {e}\n")

    elif ioc_type == "mitre_ttp":
        try:
            search_query = f"entity:file tag:{ioc} p:5+"
            search_url = f"{BASE_URL}/intelligence/search"
            search_resp = requests.get(search_url, headers=headers, params={"query": search_query, "limit": 10})
            
            matching_files = []
            contacted_domains = set()
            contacted_ips = set()
            
            if search_resp.status_code == 200:
                for x in search_resp.json().get("data", []):
                    f_hash = x.get("id")
                    if f_hash:
                        matching_files.append(f_hash)
                        
                for f_hash in matching_files:
                    try:
                        cd_resp = requests.get(f"{BASE_URL}/files/{f_hash}/contacted_domains", headers=headers, params={"limit": 10})
                        if cd_resp.status_code == 200:
                            for cd in cd_resp.json().get("data", []):
                                d_id = cd.get("id")
                                if d_id: contacted_domains.add(d_id)
                    except Exception: pass
                    
                    try:
                        ci_resp = requests.get(f"{BASE_URL}/files/{f_hash}/contacted_ips", headers=headers, params={"limit": 10})
                        if ci_resp.status_code == 200:
                            for ci in ci_resp.json().get("data", []):
                                ip_id = ci.get("id")
                                if ip_id: contacted_ips.add(ip_id)
                    except Exception: pass
                    
            final_output["matching_files"] = matching_files
            final_output["behavioral_network_iocs"] = {
                "domains": sorted(list(contacted_domains)),
                "ips": sorted(list(contacted_ips))
            }
            final_output["verdict"] = f"Found {len(matching_files)} malicious files utilizing {ioc}."
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: MITRE TTP lookup failed - {e}\n")

    elif ioc_type in ["threat_actor", "industry_target"]:
        try:
            collection_ids = []
            col_search_resp = requests.get(f"{BASE_URL}/collections", headers=headers, params={"filter": ioc, "limit": 5})
            if col_search_resp.status_code == 200:
                for col in col_search_resp.json().get("data", []):
                    c_id = col.get("id")
                    if c_id: collection_ids.append(c_id)
            
            if not collection_ids:
                search_query = f'entity:collection {ioc}'
                search_resp = requests.get(f"{BASE_URL}/intelligence/search", headers=headers, params={"query": search_query, "limit": 5})
                if search_resp.status_code == 200:
                    for col in search_resp.json().get("data", []):
                        c_id = col.get("id")
                        if c_id: collection_ids.append(c_id)

            final_output["identified_actors"] = []
            harvested_hashes = set()
            harvested_domains = set()
            harvested_ips = set()

            for col_id in collection_ids:
                col_name = col_id
                try:
                    c_info = requests.get(f"{BASE_URL}/collections/{col_id}", headers=headers)
                    if c_info.status_code == 200:
                        c_attrs = c_info.json().get("data", {}).get("attributes", {})
                        col_name = c_attrs.get("title") or c_attrs.get("name") or col_id
                except Exception:
                    pass

                final_output["identified_actors"].append({"id": col_id, "name": col_name})

                # Harvest files
                try:
                    rf = requests.get(f"{BASE_URL}/collections/{col_id}/files", headers=headers, params={"limit": 20})
                    if rf.status_code == 200:
                        for f in rf.json().get("data", []):
                            if f.get("id"): harvested_hashes.add(f.get("id"))
                except Exception: pass

                # Harvest domains
                try:
                    rd = requests.get(f"{BASE_URL}/collections/{col_id}/domains", headers=headers, params={"limit": 20})
                    if rd.status_code == 200:
                        for d in rd.json().get("data", []):
                            if d.get("id"): harvested_domains.add(d.get("id"))
                except Exception: pass

                # Harvest IPs
                try:
                    ri = requests.get(f"{BASE_URL}/collections/{col_id}/ip_addresses", headers=headers, params={"limit": 20})
                    if ri.status_code == 200:
                        for ip in ri.json().get("data", []):
                            if ip.get("id"): harvested_ips.add(ip.get("id"))
                except Exception: pass

            final_output["harvested_ioc_stream"] = {
                "hashes": sorted(list(harvested_hashes)),
                "domains": sorted(list(harvested_domains)),
                "ips": sorted(list(harvested_ips))
            }
            final_output["verdict"] = f"Harvested {len(harvested_hashes)} hashes, {len(harvested_domains)} domains, {len(harvested_ips)} IPs for {ioc}."
        except Exception as e:
            if getattr(args, 'debug', False): sys.stderr.write(f"DEBUG: Adversary Harvesting lookup failed - {e}\n")

    if ioc_type in ["domain", "url"]:
        fetch_and_cache_screenshot(ioc, ioc_type, cache_id, api_key, debug=getattr(args, 'debug', False))
    save_cache(cache_id, final_output)
    return ioc, final_output, "api"


def format_yara_indentation(yara_code):
    """
    Ensures standard 4-space YARA syntax indentation for meta, strings, and condition sections.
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


def extract_yara_from_markdown(markdown_text):
    """
    Parses a markdown string to extract all text blocks inside yara code blocks and formats their indentation.
    """
    pattern = re.compile(r'```yara\s*(.*?)\s*```', re.DOTALL | re.IGNORECASE)
    rules = pattern.findall(markdown_text)
    raw = "\n\n".join(rules).strip()
    return format_yara_indentation(raw) if raw else ""


def deploy_yara_ruleset(ruleset_name, rules_content, api_key):
    """
    Deploys a YARA ruleset to VirusTotal Livehunt via POST /hunting_rulesets.
    """
    headers = {
        "X-Apikey": api_key,
        "Content-Type": "application/json",
        "Accept": "application/json"
    }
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
    
    try:
        resp = requests.post(url, headers=headers, json=payload)
        if resp.status_code in [200, 201]:
            sys.stderr.write(f"✅ Successfully deployed YARA ruleset '{ruleset_name}' to VT Livehunt.\n")
            return resp.json()
        else:
            sys.stderr.write(f"❌ Failed to deploy YARA ruleset to VT Livehunt: HTTP {resp.status_code} - {resp.text}\n")
            return None
    except Exception as e:
        sys.stderr.write(f"❌ Exception deploying YARA ruleset: {e}\n")
        return None


# --- MAIN EXECUTION ---

def main():
    """
    Main entry point for command-line execution.
    Handles argument parsing, target identification, search ingestion, and workflow dispatching.
    """
    parser = argparse.ArgumentParser(description="Standalone GTI File/Domain Analysis & Intelligence Search Tool")
    parser.add_argument("target", nargs='?', help="Domain, file path, IP, URL, MITRE ID, or VT Intelligence Search query to analyse")
    parser.add_argument("--search", "-s", "--query", dest="search_query", help="VirusTotal / GTI Intelligence Search query (e.g., 'submitter:SA (type:doc or type:docx or type:xls or type:xlsx or type:ppt or type:pptx or type:pdf) fs:30d+')")
    parser.add_argument("--limit", type=int, default=20, help="Maximum number of search results to ingest and analyze (default: 20)")
    parser.add_argument("--hash-file", help="Path to a text file containing file hashes (MD5, SHA-1, SHA-256) to analyse")
    parser.add_argument("--bulk-file", help="Path to a text file containing mixed IOCs (hashes, domains, IPs, URLs, TTPs, actors) to analyse")
    parser.add_argument("--prompt", help="Custom instructions or inline prompt for Gemini AI analysis")
    parser.add_argument("--prompt-file", help="Path to an external text/markdown file containing custom prompt instructions")
    parser.add_argument("--prompt-profile", "--prompt-template", dest="prompt_profile", help="Select prompt template file from prompts/ directory (e.g. saudi_energy, data_leak, threat_report)")
    parser.add_argument("--saudi-energy", "--data-leak", dest="saudi_energy", action="store_true", help="Shortcut for --prompt-profile saudi_energy")
    parser.add_argument("--model", default="gemini-flash-latest", help="Gemini model to use for AI synthesis (default: gemini-flash-latest)")
    parser.add_argument("--key", help="GTI API Key (overrides env GTI_API_KEY)")
    parser.add_argument("--credspath", help="Path to credentials directory")
    parser.add_argument("--raw", action="store_true", help="Output raw NDJSON/compact JSON")
    parser.add_argument("--debug", action="store_true", help="Show debug information")
    parser.add_argument("--no-cache", action="store_true", help="Ignore local cache")
    parser.add_argument("--force", action="store_true", help="Force new analysis")
    parser.add_argument("--report", "--markdown", dest="report", action="store_true", help="Generate an aggregated markdown report from cache")
    parser.add_argument("--pdf", action="store_true", help="Generate an aggregated print-friendly PDF report from cache")
    parser.add_argument("--gemini", action="store_true", help="Generate an AI Risk Report using Gemini")
    parser.add_argument("--gemini-key", help="Gemini API Key (or set GEMINI_API_KEY via env)")
    parser.add_argument("--deploy-yara", action="store_true", help="Automatically deploy generated YARA rules to VT Livehunt")
    parser.add_argument("--download", action="store_true", help="Download raw file content from VT Enterprise for deep multimodal visual inspection with Gemini")
    parser.add_argument("--relationship-report", "-r", "--relationships", dest="relationship_report", action="store_true", help="Generate a comprehensive relationship report detailing communicating infrastructure with GTI hyperlinks")
    parser.add_argument("--report-path", help="Path to save the generated report (default: <target>_analysis_report.md or gti_analysis_report.md)")
    args = parser.parse_args()

    if args.relationship_report:
        args.report = True
        args.pdf = True

    if args.saudi_energy or args.prompt or args.prompt_file:
        args.report = True

    # Detect search query passed as positional target
    search_q = args.search_query
    if not search_q and args.target and not os.path.exists(args.target) and is_search_query(args.target):
        search_q = args.target.strip()
        args.target = None

    if search_q:
        args.report = True

    if args.gemini and not args.gemini_key and not os.environ.get("GEMINI_API_KEY"):
        args.gemini_key = getpass("Enter Gemini API Key (Obfuscated): ").strip()
        if not args.gemini_key:
            sys.stderr.write("Error: Gemini API key is required when using --gemini.\n")
            sys.exit(1)

    # Determine default report path based on target if not manually specified
    if not args.report_path:
        if search_q:
            clean_q = re.sub(r'[^a-zA-Z0-9_-]', '_', search_q)[:40].strip('_')
            args.report_path = f"search_{clean_q}_analysis_report.md"
        elif args.target:
            # Create a sanitized filename component from the target
            clean_target = os.path.basename(args.target).replace("/", "_").replace("\\", "_")
            args.report_path = f"{clean_target}_analysis_report.md"
        elif args.hash_file:
            clean_target = os.path.basename(args.hash_file).replace("/", "_").replace("\\", "_")
            args.report_path = f"{clean_target}_analysis_report.md"
        elif getattr(args, 'bulk_file', None):
            clean_target = os.path.basename(args.bulk_file).replace("/", "_").replace("\\", "_")
            args.report_path = f"{clean_target}_analysis_report.md"
        else:
            args.report_path = "gti_analysis_report.md"

    # CASE: Generate report only (no new analysis)
    if (args.report or args.pdf) and not args.target and not search_q and not args.hash_file and not getattr(args, 'bulk_file', None):
        handle_reports(args)
        return

    # Ensure a target was provided if we aren't just generating an aggregated report
    if not args.target and not search_q and not args.hash_file and not getattr(args, 'bulk_file', None):
        parser.print_help()
        sys.exit(1)

    # Load authentication
    api_key = load_credentials(
        credentials_dir=args.credspath if args.credspath else DEFAULT_CREDENTIALS_DIR,
        api_key_override=args.key
    )

    # FLOW: Search, Bulk File, Hash File, or non-local Single Target Input
    all_targets = []
    
    # 1. Check if search query is provided
    if search_q:
        search_items = search_gti(search_q, api_key, limit=args.limit, debug=args.debug)
        if not search_items:
            sys.stderr.write(f"ℹ️ No items found matching search query: '{search_q}'.\n")
            return
        sys.stderr.write(f"✅ Found {len(search_items)} matching target(s) for search query.\n")
        for item_id, t_type, _ in search_items:
            all_targets.append((item_id, t_type))

    # 2. Check if bulk file is provided
    elif getattr(args, 'bulk_file', None):
        iocs_dict = extract_iocs(args.bulk_file)
        # Map back to target list
        type_mapping = {
            "urls": "url",
            "ips": "ip",
            "hashes": "file",
            "domains": "domain",
            "mitre_ttps": "mitre_ttp",
            "threat_actors": "threat_actor",
            "industry_targets": "industry_target"
        }
        for k, v in iocs_dict.items():
            t_type = type_mapping.get(k)
            if t_type:
                for val in v:
                    all_targets.append((val, t_type))
                    
    # 3. Check if hash file is provided
    elif args.hash_file:
        hashes = extract_hashes(args.hash_file)
        for h in hashes:
            all_targets.append((h, "file"))
            
    # 4. Check if target positional arg is provided (and is not a local file)
    elif args.target:
        is_local_file = os.path.exists(args.target)
        if not is_local_file:
            target = args.target.strip()
            # Heuristics
            if target.startswith(("http://", "https://")):
                all_targets.append((target, "url"))
            elif is_ip_address(target):
                all_targets.append((target, "ip"))
            elif re.match(r'^T\d{4}(?:\.\d{3})?$', target, re.IGNORECASE):
                all_targets.append((target, "mitre_ttp"))
            elif target.lower().startswith("actor:"):
                all_targets.append((target[6:].strip(), "threat_actor"))
            elif target.lower().startswith("industry:"):
                all_targets.append((target[9:].strip(), "industry_target"))
            elif re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', target):
                all_targets.append((target, "file"))
            else:
                all_targets.append((target, "domain"))

    # If we have targets for the bulk/unified flow, run it!
    if all_targets:
        completed = 0
        total = len(all_targets)
        cache_ids = []
        
        sys.stderr.write(f"Processing {total} target(s)...\n")
        
        def worker(target_item):
            val, ioc_type = target_item
            return process_ioc(val, ioc_type, api_key, args)
            
        max_workers = min(10, total)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_target = {executor.submit(worker, item): item for item in all_targets}
            for future in concurrent.futures.as_completed(future_to_target):
                val, ioc_type = future_to_target[future]
                completed += 1
                try:
                    target_val, final_out, source = future.result()
                    c_id = get_cache_id(target_val, ioc_type)
                    cache_ids.append(c_id)
                    
                    if not args.raw:
                        sys.stderr.write(f"[{completed}/{total}] Processed {ioc_type.upper()}: {target_val} (source: {source})\n")
                    display_json(final_out, raw=args.raw)
                except Exception as exc:
                    sys.stderr.write(f"[{completed}/{total}] Target {val} ({ioc_type}) generated an exception: {exc}\n")
                    
        # Generate reports
        gemini_summary = ""
        if args.report or args.pdf:
            gemini_summary = handle_reports(args, target_id=cache_ids)
            
        # YARA extraction & deployment step
        if gemini_summary:
            yara_content = extract_yara_from_markdown(gemini_summary)
            if yara_content:
                # Write to disk
                yara_file = "gti_generated_rules.yar"
                with open(yara_file, "w") as f:
                    f.write(yara_content)
                sys.stderr.write(f"✅ Generated YARA rules saved to: {yara_file}\n")
                
                if args.deploy_yara:
                    ruleset_name = f"analyse_lite_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                    deploy_yara_ruleset(ruleset_name, yara_content, api_key)
            elif args.deploy_yara:
                sys.stderr.write("⚠️ No YARA rules found in Gemini report to deploy.\n")
        elif args.deploy_yara:
            sys.stderr.write("⚠️ YARA rules deployment requires --gemini reporting.\n")
            
        return

    # FLOW: Local File Analysis (Fallback if target is a local file path)
    if args.target:
        try:
            with open(args.target, "rb") as f:
                file_content = f.read()
        except Exception as e:
            sys.stderr.write(f"Error reading file '{args.target}': {e}\n")
            sys.exit(1)
    
        file_hash = hashlib.sha256(file_content).hexdigest()
        result = None
        
        # 1. Attempt Cache Load
        if not args.no_cache:
            result = load_cache(file_hash)
            if result:
                if args.debug: sys.stderr.write(f"DEBUG: Found cached results for {file_hash}\n")
                result["_source"] = "local_cache"
                display_json(result, raw=args.raw)
                handle_reports(args, target_id=file_hash)
                return
    
        # Submission Setup
        headers = {"X-Apikey": api_key, "x-tool": "vt-ui-main-cli"}
        api_url = f"{BASE_URL}/codeinsights/analyse-binary"
        payload = {"data": {"code": base64.b64encode(file_content).decode("utf-8")}}
        
        final_output = {
            "type": "file",
            "target": file_hash,
            "file_hash": file_hash,
            "analysis_date": datetime.now().isoformat(),
            "verdict": "Unknown (Not found)",
            "code_insights": None,
            "tags": [],
            "names": []
        }
    
        # 2. File Lookup (Metadata, Verdicts, Assessment)
        try:
            file_url = f"{BASE_URL}/files/{file_hash}"
            file_resp = requests.get(file_url, headers=headers)
            if file_resp.status_code == 200:
                file_data = file_resp.json().get("data", {}).get("attributes", {})
                
                stats = file_data.get("last_analysis_stats", {})
                if stats:
                    total = sum(stats.values())
                    malicious = stats.get("malicious", 0)
                    final_output["verdict"] = f"{malicious}/{total} security vendors flagged this file."
                
                final_output["tags"] = file_data.get("tags", [])
                
                for key in ["gti_assessment", "names"]:
                    if key in file_data:
                        final_output[key] = file_data[key]
                
                existing = file_data.get("codeinsights_reports") or file_data.get("codeinsights")
                if not existing:
                    for res in file_data.get("crowdsourced_ai_results", []):
                        if res.get("category") == "code_insight" and res.get("analysis"):
                            existing = {"summary": res["analysis"], "description": "Retrieved from AI Results"}
                            break
                
                if existing and not args.force:
                    final_output["code_insights"] = existing
                    save_cache(file_hash, final_output)
                    display_json(final_output, raw=args.raw)
                    handle_reports(args, target_id=file_hash)
                    return
        except Exception:
            pass
    
        # 3. New Analysis Submission (AI Code Insights)
        if args.debug: sys.stderr.write(f"DEBUG: POST {api_url}\n")
        try:
            resp = requests.post(api_url, headers=headers, json=payload)
            if resp.status_code == 200:
                insight_data = resp.json().get("data")
                if isinstance(insight_data, str):
                    try:
                        cleaned = insight_data.replace('-', '+').replace('_', '/')
                        cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
                        insight_data = json.loads(base64.b64decode(cleaned).decode("utf-8"))
                    except Exception: pass
                
                final_output["code_insights"] = insight_data
                save_cache(file_hash, final_output)
                display_json(final_output, raw=args.raw)
                
                gemini_sum = handle_reports(args, target_id=file_hash)
                
                # YARA extraction & deployment step
                if gemini_sum:
                    yara_content = extract_yara_from_markdown(gemini_sum)
                    if yara_content:
                        # Write to disk
                        yara_file = "gti_generated_rules.yar"
                        with open(yara_file, "w") as f:
                            f.write(yara_content)
                        sys.stderr.write(f"✅ Generated YARA rules saved to: {yara_file}\n")
                        
                        if args.deploy_yara:
                            ruleset_name = f"analyse_lite_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                            deploy_yara_ruleset(ruleset_name, yara_content, api_key)
                    elif args.deploy_yara:
                        sys.stderr.write("⚠️ No YARA rules found in Gemini report to deploy.\n")
                elif args.deploy_yara:
                    sys.stderr.write("⚠️ YARA rules deployment requires --gemini reporting.\n")
            else:
                sys.stderr.write(f"FAILED: HTTP {resp.status_code} - {resp.text}\n")
                if final_output["verdict"] != "Unknown (Not found)":
                    display_json(final_output, raw=args.raw)
                handle_reports(args, target_id=file_hash)
                sys.exit(1)
        except Exception as e:
            sys.stderr.write(f"ERROR: {e}\n")
            sys.exit(1)


if __name__ == "__main__":
    main()
