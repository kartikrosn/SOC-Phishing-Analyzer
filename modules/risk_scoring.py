class RiskScorer:
    def __init__(self, header_results, ioc_results, threat_intel_results):
        self.header_results = header_results
        self.ioc_results = ioc_results
        self.threat_intel_results = threat_intel_results
        self.total_score = 0
        self.reasons = []
        
    def calculate(self):
        # Base scoring off headers
        score_mod = self.header_results.get("risk_score_modifier", 0)
        if score_mod > 0:
            self.total_score += score_mod
            self.reasons.append(f"Header anomalies detected (Modifiers: +{score_mod})")
            
        # Scoring off IOCs
        suspicious_flags = self.ioc_results.get("suspicious_flags", [])
        if suspicious_flags:
            self.total_score += len(suspicious_flags) * 15
            self.reasons.append(f"Suspicious URL patterns detected ({len(suspicious_flags)} flags)")
            
        # Scoring off Intel
        ti_score = self.threat_intel_results.get("summary_risk", 0)
        if ti_score > 0:
            self.total_score += ti_score
            self.reasons.append(f"Threat Intelligence found malicious/suspicious indicators (Score: +{ti_score})")
            
        # Cap score at 100
        self.total_score = min(self.total_score, 100)
        
        # Classification
        classification = "Safe"
        if self.total_score >= 70:
            classification = "Phishing"
        elif self.total_score >= 30:
            classification = "Suspicious"
            
        return {
            "score": self.total_score,
            "classification": classification,
            "reasons": self.reasons
        }
