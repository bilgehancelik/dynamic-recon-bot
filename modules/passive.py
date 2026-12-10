"""
modules/passive.py - Passive Subdomain Gathering Module

This module collects subdomains for a target domain from passive third-party sources:
1. crt.sh (SSL/TLS certificates transparency logs)
2. HackerTarget (passive DNS lookup API)
3. AlienVault OTX (passive DNS records)
4. Wayback Machine (archive subdomains)
"""

import httpx
from modules.http_utils import get_with_retry


def _is_subdomain_of(name: str, domain: str) -> bool:
    """Returns True only if name is the target domain itself or a real subdomain of it."""
    return name == domain or name.endswith("." + domain)


async def fetch_crtsh(client, domain): # Fetches subdomains from crt.sh
    try:
        params = {"q": f"%.{domain}", "output": "json"} # URL Parameters: q is the query, output is the format
        response = await get_with_retry(client, "https://crt.sh", params=params) # GET request to crt.sh with params
        response.raise_for_status() # Response Control: 200 Success, 4xx or 5xx raise exception
        data = response.json()
        # data: list of dicts, each with a "name_value" field containing newline-separated domain names
        subdomains = set()
        for entry in data:
            for name in entry.get("name_value", "").split("\n"):  # name_value can contain multiple domains separated by \n
                name = name.strip().lower().lstrip("*.").rstrip(".")  # remove whitespace, uppercase, wildcard prefix
                if _is_subdomain_of(name, domain):        # only keep target domain and its subdomains
                    subdomains.add(name)
        # Output: {"target.com", "sub.target.com", "www.target.com"}
        return subdomains
    except httpx.TimeoutException:
        print("[crt.sh] Timeout — Request timed out")
        return set()
    except httpx.HTTPStatusError as e:
        print(f"[crt.sh] HTTP Error: {e.response.status_code}")
        return set()
    except httpx.RequestError as e:
        print(f"[crt.sh] Connection Error: {e}")
        return set()
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"[crt.sh] Parsing Error: {e}")
        return set()

async def fetch_hackertarget(client, domain): # Fetches subdomains from hackertarget
    try:
        response = await get_with_retry(client, f"https://api.hackertarget.com/hostsearch/?q={domain}")
        response.raise_for_status()
        body = response.text.strip()
        if not body:
            return set()
        if "," not in body:
            print(f"[hackertarget] Warning: {body.splitlines()[0][:120]}")
            return set()
        data = body.splitlines()
        # data: list of "subdomain,ip" lines as plain text
        subdomains = set()
        for line in data:
            if "," not in line:      # Skip empty or invalid lines
                continue
            name = line.split(",")[0]  # Extract subdomain part
            name = name.strip().lower().lstrip("*.").rstrip(".")
            if _is_subdomain_of(name, domain):
                subdomains.add(name)
        # Output: {"target.com", "sub.target.com", "www.target.com"}
        return subdomains
    except httpx.TimeoutException:
        print("[hackertarget] Timeout — Request timed out")
        return set()
    except httpx.HTTPStatusError as e:
        print(f"[hackertarget] HTTP Error: {e.response.status_code}")
        return set()
    except httpx.RequestError as e:
        print(f"[hackertarget] Connection Error: {e}")
        return set()

async def fetch_alienvault(client, domain, api_key=None): # Fetches subdomains from alienvault
    try:
        # Add authentication header if OTX API key is configured
        headers = {}
        if api_key and api_key != "your_alienvault_api_key_here":
            headers["X-OTX-API-KEY"] = api_key
            
        response = await get_with_retry(client, f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", headers=headers)
        response.raise_for_status()
        data = response.json()
        # data: { "passive_dns": [ { "hostname": str, "address": str } ] }
        subdomains = set()
        for entry in data.get("passive_dns", []):
            hostname = entry.get("hostname")
            if not hostname:
                continue
            for name in hostname.split("\n"): 
                name = name.strip().lower().lstrip("*.").rstrip(".")
                if _is_subdomain_of(name, domain):                        
                    subdomains.add(name)
        # Output: {"target.com", "sub.target.com", "www.target.com"}
        return subdomains
    except httpx.TimeoutException:
        print("[alienvault] Timeout — Request timed out")
        return set()
    except httpx.HTTPStatusError as e:
        print(f"[alienvault] HTTP Error: {e.response.status_code}")
        return set()
    except httpx.RequestError as e:
        print(f"[alienvault] Connection Error: {e}")
        return set()
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"[alienvault] Parsing Error: {e}")
        return set()

async def fetch_wayback(client, domain): # Fetches subdomains from wayback machine
    try:
        url = f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
        response = await get_with_retry(client, url, timeout=120.0) # Wayback can be slow sometimes
        response.raise_for_status()
        data = response.json()
        
        # data: list of single-element lists, where the first list is the header ["original"]
        # Example: [["original"], ["https://sub.target.com/page"]]
        
        subdomains = set()
        if not data or len(data) < 2:
            return subdomains
            
        # Skip the first element as it contains column headers
        for entry in data[1:]:
            if entry:
                original_url = entry[0] # Only the "original" column is requested via fl=original
                # Simple extraction: split by / and get the domain part
                parts = original_url.replace("http://", "").replace("https://", "").split("/")
                if parts:
                    name = parts[0].split(":")[0] # Remove port if any
                    name = name.strip().lower().lstrip("*.").rstrip(".")
                    if _is_subdomain_of(name, domain):
                        subdomains.add(name)
        
        return subdomains
    except httpx.TimeoutException:
        print("[wayback] Timeout — Request timed out")
        return set()
    except httpx.HTTPStatusError as e:
        print(f"[wayback] HTTP Error: {e.response.status_code}")
        return set()
    except httpx.RequestError as e:
        print(f"[wayback] Connection Error: {e}")
        return set()
    except (ValueError, KeyError, TypeError, IndexError) as e:
        print(f"[wayback] Parsing Error: {e}")
        return set()