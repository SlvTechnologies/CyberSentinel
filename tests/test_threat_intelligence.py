from app.services.threat_intelligence_service import (
    classify_indicator_type, detect_threat_type, calculate_threat_confidence,
    determine_severity, enrich_indicator, score_vulnerability
)

def test_classify_ip():
    assert classify_indicator_type("192.168.1.1") == "ip"
    assert classify_indicator_type("10.0.0.1") == "ip"

def test_classify_domain():
    assert classify_indicator_type("malicious-domain.ru") == "domain"

def test_classify_md5():
    assert classify_indicator_type("d41d8cd98f00b204e9800998ecf8427e") == "md5_hash"

def test_classify_sha256():
    sha256 = "a" * 64
    assert classify_indicator_type(sha256) == "sha256_hash"

def test_classify_url():
    assert classify_indicator_type("http://evil.com/payload") == "url"

def test_classify_email():
    assert classify_indicator_type("phisher@evil.com") == "email"

def test_detect_ransomware():
    assert detect_threat_type("lockbit-c2.onion", "ransom payment required") == "ransomware"

def test_detect_phishing():
    assert detect_threat_type("secure-login-verify.com", "credential harvesting") == "phishing"

def test_detect_c2():
    assert detect_threat_type("beacon.attacker.com", "c2 callback server") == "c2"

def test_high_risk_country_boosts_confidence():
    low_risk = calculate_threat_confidence({"geo_country": "US"})
    high_risk = calculate_threat_confidence({"geo_country": "KP"})
    assert high_risk > low_risk

def test_enrich_indicator_complete():
    result = enrich_indicator({"value": "192.168.100.1", "description": "ransomware c2 server"})
    assert "indicator_type" in result
    assert "severity" in result
    assert "confidence_score" in result
    assert "mitre_tactics" in result
    assert result["indicator_type"] == "ip"

def test_severity_critical_for_high_confidence_c2():
    sev = determine_severity(85.0, "c2")
    assert sev == "CRITICAL"

def test_severity_low_for_unknown():
    sev = determine_severity(40.0, "unknown")
    assert sev == "LOW"

def test_vuln_scoring_critical_with_exploit():
    result = score_vulnerability(9.8, exploit_available=True, patch_available=False)
    assert result["severity"] == "CRITICAL"
    assert result["priority"] == "IMMEDIATE"
    assert result["risk_score"] > 90

def test_vuln_scoring_medium():
    result = score_vulnerability(5.5, exploit_available=False, patch_available=True)
    assert result["severity"] == "MEDIUM"

def test_vuln_score_zero():
    result = score_vulnerability(0.0, exploit_available=False, patch_available=True)
    assert result["severity"] == "NONE"
