import requests
import os
files = "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c"
headers = {"X-Apikey": os.environ.get("GTI_API_KEY", "")}
if not headers["X-Apikey"]:
    # try reading from creds
    import json
    with open(os.path.expanduser("~/.api-credentials/googleti-api-credentials.json")) as f:
        headers["X-Apikey"] = json.load(f)["googleti_api_key"]
res = requests.get(f"https://www.virustotal.com/api/v3/files/{files}/threat_actors", headers=headers)
print(res.json())
