import re
from urllib.parse import urlparse

class IOCExtractor:
    def __init__(self, text):
        self.text = text
        self.iocs = {
            "urls": [],
            "domains": [],
            "ips": [],
            "emails": [],
            "hashes": []
        }
        
    def extract(self):
        self._extract_urls()
        self._extract_ips()
        self._extract_emails()
        self._extract_hashes()
        self._process_urls()
        
        # Deduplicate
        for k in self.iocs:
            self.iocs[k] = list(set(self.iocs[k]))
            
        return self.iocs

    def _extract_urls(self):
        # Comprehensive URL regex
        url_pattern = re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*')
        self.iocs["urls"] = url_pattern.findall(self.text)

    def _extract_ips(self):
        ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        ips = ip_pattern.findall(self.text)
        # Basic validation
        valid_ips = []
        for ip in ips:
            parts = ip.split('.')
            if all(0 <= int(part) <= 255 for part in parts):
                valid_ips.append(ip)
        self.iocs["ips"] = valid_ips

    def _extract_emails(self):
        email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        self.iocs["emails"] = email_pattern.findall(self.text)

    def _extract_hashes(self):
        # MD5, SHA1, SHA256
        hash_pattern = re.compile(r'\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b')
        self.iocs["hashes"] = hash_pattern.findall(self.text)

    def _process_urls(self):
        shorteners = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "ow.ly", "buff.ly", "shorte.st"]
        suspicious_tlds = [".xyz", ".top", ".info", ".buzz", ".work", ".click", ".link"]
        
        extracted_domains = []
        for u in self.iocs["urls"]:
            try:
                parsed = urlparse(u)
                domain = parsed.netloc
                if not domain: continue
                # Remove basic auth or port if present
                domain = domain.split("@")[-1].split(":")[0]
                extracted_domains.append(domain)
                
            except:
                pass
                
        self.iocs["domains"] = extracted_domains
        self.iocs["suspicious_flags"] = []
        
        for d in extracted_domains:
            if any(d.endswith(s) for s in shorteners):
                self.iocs["suspicious_flags"].append(f"URL Shortener found: {d}")
            if any(d.endswith(t) for t in suspicious_tlds):
                self.iocs["suspicious_flags"].append(f"Suspicious TLD found: {d}")
            if "xn--" in d:
                self.iocs["suspicious_flags"].append(f"Punycode domain found: {d}")
