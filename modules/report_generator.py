import json
from datetime import datetime
import os

class ReportGenerator:
    def __init__(self, analysis_data):
        self.data = analysis_data
        self.data["timestamp"] = datetime.utcnow().isoformat() + "Z"
        
    def generate_json(self):
        return json.dumps(self.data, indent=4)
        
    def generate_txt(self):
        lines = []
        lines.append("=========================================")
        lines.append(" PHISHING EMAIL ANALYSIS REPORT")
        lines.append("=========================================")
        lines.append(f"Date: {self.data['timestamp']}")
        lines.append(f"Classification: {self.data.get('risk_assessment', {}).get('classification', 'Unknown')}")
        lines.append(f"Risk Score: {self.data.get('risk_assessment', {}).get('score', 0)} / 100")
        lines.append("")
        
        lines.append("--- SUMMARY ---")
        meta = self.data.get("metadata", {})
        lines.append(f"Subject: {meta.get('subject')}")
        lines.append(f"From: {meta.get('from')}")
        lines.append(f"To: {meta.get('to')}")
        lines.append(f"Date: {meta.get('date')}")
        lines.append("")
        
        lines.append("--- REASONS ---")
        for r in self.data.get("risk_assessment", {}).get("reasons", []):
            lines.append(f"- {r}")
        lines.append("")
            
        lines.append("--- HEADERS ---")
        auth = self.data.get("headers", {}).get("authentication", {})
        lines.append(f"SPF: {auth.get('spf')}")
        lines.append(f"DKIM: {auth.get('dkim')}")
        lines.append(f"DMARC: {auth.get('dmarc')}")
        lines.append("")
        
        lines.append("--- INDICATORS OF COMPROMISE ---")
        iocs = self.data.get("iocs", {})
        lines.append(f"URLs Found: {len(iocs.get('urls', []))}")
        lines.append(f"IPs Found: {len(iocs.get('ips', []))}")
        lines.append(f"Domains Found: {len(iocs.get('domains', []))}")
        
        return "\n".join(lines)
