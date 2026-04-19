import os
import requests
import logging
import time
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

class ThreatIntel:
    def __init__(self):
        # USER: Enter your real API keys here, or set them as environment variables
        self.vt_api_key = os.environ.get("VT_API_KEY", "ENTER_YOUR_VIRUSTOTAL_KEY_HERE")
        self.urlscan_api_key = os.environ.get("URLSCAN_API_KEY", "ENTER_YOUR_URLSCAN_KEY_HERE")
        self.abuseipdb_api_key = os.environ.get("ABUSEIPDB_API_KEY", "ENTER_YOUR_ABUSEIPDB_KEY_HERE")
        
    def analyze_iocs(self, iocs):
        results = {
            "ips": {},
            "domains": {},
            "urls": {},
            "hashes": {},
            "summary_risk": 0
        }
        
        # In a real environment, we would batch these or use async requests.
        # Here we loop through a subset to prevent API rate limiting issues.
        
        for ip in iocs.get("ips", [])[:5]:
            results["ips"][ip] = self._check_abuseipdb(ip)
            
        for domain in iocs.get("domains", [])[:5]:
            results["domains"][domain] = self._check_vt_domain(domain)
            
        for url in iocs.get("urls", [])[:5]:
            results["urls"][url] = self._check_urlscan(url)
            
        for hash_val in iocs.get("hashes", [])[:5]:
            results["hashes"][hash_val] = self._check_vt_hash(hash_val)

        # Aggregate risk from intel
        for k, items in results.items():
            if k == "summary_risk": continue
            for _, intel in items.items():
                if intel.get("malicious", False):
                    results["summary_risk"] += 20
                if intel.get("suspicious", False):
                    results["summary_risk"] += 10
                    
        return results

    def _check_abuseipdb(self, ip):
        if not self.abuseipdb_api_key or self.abuseipdb_api_key == "ENTER_YOUR_ABUSEIPDB_KEY_HERE":
            return {"error": "Missing API Key", "source": "AbuseIPDB"}
            
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Accept": "application/json", "Key": self.abuseipdb_api_key}
        
        for attempt in range(3):
            try:
                response = requests.get(url, headers=headers, params={"ipAddress": ip, "maxAgeInDays": "90"}, timeout=5)
                if response.status_code == 200:
                    score = response.json()["data"]["abuseConfidenceScore"]
                    return {
                        "malicious": score > 50, 
                        "suspicious": score > 20, 
                        "score": score, 
                        "source": "AbuseIPDB"
                    }
                elif response.status_code == 429:
                    logger.warning(f"AbuseIPDB Rate limit hit. Retrying in {2 ** attempt}s...")
                    time.sleep(2 ** attempt)
                    continue
                else:
                    return {"error": f"HTTP {response.status_code}", "source": "AbuseIPDB"}
            except Exception as e:
                logger.error(f"AbuseIPDB error: {e}")
                time.sleep(2 ** attempt)
        return {"error": "Failed to check after retries", "source": "AbuseIPDB"}

    def _check_vt_domain(self, domain):
        if not self.vt_api_key or self.vt_api_key == "ENTER_YOUR_VIRUSTOTAL_KEY_HERE":
            return {"error": "Missing API Key", "source": "VirusTotal"}
            
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": self.vt_api_key}
        
        for attempt in range(3):
            try:
                response = requests.get(url, headers=headers, timeout=5)
                if response.status_code == 200:
                    stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious = stats.get("malicious", 0)
                    suspicious = stats.get("suspicious", 0)
                    return {
                        "malicious": malicious > 0,
                        "suspicious": suspicious > 0,
                        "malicious_count": malicious,
                        "suspicious_count": suspicious,
                        "source": "VirusTotal"
                    }
                elif response.status_code == 401:
                    return {"error": "Invalid API Key", "source": "VirusTotal"}
                elif response.status_code == 429:
                    logger.warning(f"VT URL Rate limit hit. Retrying in {2 ** attempt}s...")
                    time.sleep(2 ** attempt)
                    continue
                else:
                    return {"error": f"HTTP {response.status_code}", "source": "VirusTotal"}
            except Exception as e:
                logger.error(f"VT Domain error: {e}")
                time.sleep(2 ** attempt)
        return {"error": "Failed to check after retries", "source": "VirusTotal"}

    def _check_vt_hash(self, hash_val):
        if not self.vt_api_key or self.vt_api_key == "ENTER_YOUR_VIRUSTOTAL_KEY_HERE":
            return {"error": "Missing API Key", "source": "VirusTotal"}
            
        try:
            url = f"https://www.virustotal.com/api/v3/files/{hash_val}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=5)
            if response.status_code == 200:
                stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                return {
                    "malicious": malicious > 0,
                    "malicious_count": malicious,
                    "source": "VirusTotal"
                }
        except Exception as e:
            logger.error(f"VT Hash error: {e}")
        return {"error": "Failed to check", "source": "VirusTotal"}

    def _check_urlscan(self, url):
        # We perform a search on URLScan to see if the domain/URL has been seen maliciously
        # Submitting an active scan requires POST and takes time to resolve, which breaks synchronous analysis flow
        if not self.urlscan_api_key or self.urlscan_api_key == "ENTER_YOUR_URLSCAN_KEY_HERE":
             return {"error": "Missing API Key", "source": "URLScan.io"}
             
        try:
            parsed = urlparse(url).netloc
            if not parsed:
                return {"error": "Invalid URL", "source": "URLScan.io"}
                
            search_url = f"https://urlscan.io/api/v1/search/?q=domain:{parsed}"
            headers = {"API-Key": self.urlscan_api_key}
            response = requests.get(search_url, headers=headers, timeout=5)
            if response.status_code == 200:
                results = response.json().get("results", [])
                total_hits = len(results)
                # Just checking if it exists in the URLScan database as a heuristic for this example
                if total_hits > 0:
                    return {
                        "malicious": False, 
                        "suspicious": True, 
                        "note": f"Found {total_hits} previous scans", 
                        "source": "URLScan.io"
                    }
                return {"malicious": False, "suspicious": False, "source": "URLScan.io"}
        except Exception as e:
            logger.error(f"URLScan error: {e}")
        return {"error": "Failed to check", "source": "URLScan.io"}
