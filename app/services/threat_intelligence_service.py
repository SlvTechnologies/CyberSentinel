import re
import ipaddress
from datetime import datetime
from typing import Optional

# Known malicious IP ranges (simplified examples for demonstration)
KNOWN_MALICIOUS_ASNS = {"AS12345", "AS67890", "AS11111"}

THREAT_TYPE_PATTERNS = {
    "ransomware": ["ransom", "encrypt", "decrypt", "bitcoin", "payment", "lockbit", "conti", "revil"],
    "phishing": ["phish", "credential", "login", "verify", "account", "suspended", "urgent"],
    "malware": ["trojan", "backdoor", "rat", "keylog", "spyware", "adware", "rootkit"],
    "c2": ["command", "control", "beacon", "callback", "c2", "cnc", "botnet"],
    "data_exfiltration": ["exfil", "upload", "transfer", "dump", "leak", "steal"],
}

HIGH_RISK_COUNTRIES = {"CN", "RU", "KP", "IR", "BY", "SY"}
MEDIUM_RISK_COUNTRIES = {"VN", "PK", "NG", "UA", "BR"}

MITRE_ATTACK_MAP = {
    "ransomware": ["TA0040-Impact", "TA0011-C2", "T1486-DataEncryption"],
    "phishing": ["TA0001-InitialAccess", "T1566-Phishing", "TA0006-CredentialAccess"],
    "malware": ["TA0002-Execution", "TA0003-Persistence", "TA0005-DefenseEvasion"],
    "c2": ["TA0011-C2", "T1071-AppLayerProtocol", "T1095-NonStdPort"],
    "data_exfiltration": ["TA0010-Exfiltration", "T1041-ExfilOverC2", "T1048-ExfilOverAltProtocol"],
    "unknown": ["TA0000-Unknown"],
}


def classify_indicator_type(value: str) -> str:
    """Determine indicator type from its value."""
    # IP address
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    # MD5 / SHA1 / SHA256 hash
    if re.match(r'^[a-fA-F0-9]{32}$', value):
        return "md5_hash"
    if re.match(r'^[a-fA-F0-9]{40}$', value):
        return "sha1_hash"
    if re.match(r'^[a-fA-F0-9]{64}$', value):
        return "sha256_hash"
    # Email
    if re.match(r'^[^@]+@[^@]+\.[^@]+$', value):
        return "email"
    # URL
    if value.startswith(("http://", "https://", "ftp://")):
        return "url"
    # Domain
    if re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
        return "domain"
    return "unknown"


def detect_threat_type(value: str, description: str = "") -> str:
    """Classify threat type from indicator value and description."""
    combined = f"{value} {description}".lower()
    for threat_type, keywords in THREAT_TYPE_PATTERNS.items():
        if any(kw in combined for kw in keywords):
            return threat_type
    return "unknown"


def calculate_threat_confidence(indicator: dict) -> float:
    """Score confidence based on available enrichment data."""
    score = 50.0
    if indicator.get("source") in ("VirusTotal", "AlienVault", "Shodan", "IBM X-Force"):
        score += 20
    if indicator.get("geo_country") in HIGH_RISK_COUNTRIES:
        score += 15
    elif indicator.get("geo_country") in MEDIUM_RISK_COUNTRIES:
        score += 8
    if indicator.get("exploit_confirmed"):
        score += 10
    if indicator.get("tags"):
        score += min(len(indicator["tags"]) * 2, 10)
    return min(score, 100.0)


def determine_severity(confidence_score: float, threat_type: str) -> str:
    """Map confidence + threat type to severity."""
    high_impact_types = {"ransomware", "c2", "data_exfiltration"}
    if threat_type in high_impact_types:
        if confidence_score >= 80:
            return "CRITICAL"
        elif confidence_score >= 60:
            return "HIGH"
        return "MEDIUM"
    if confidence_score >= 85:
        return "HIGH"
    elif confidence_score >= 60:
        return "MEDIUM"
    return "LOW"


def enrich_indicator(indicator_data: dict) -> dict:
    """Full enrichment pipeline for a new threat indicator."""
    value = indicator_data.get("value", "")
    description = indicator_data.get("description", "")

    indicator_type = indicator_data.get("indicator_type") or classify_indicator_type(value)
    threat_type = indicator_data.get("threat_type") or detect_threat_type(value, description)
    confidence_score = calculate_threat_confidence({**indicator_data, "threat_type": threat_type})
    severity = determine_severity(confidence_score, threat_type)
    mitre_tactics = MITRE_ATTACK_MAP.get(threat_type, MITRE_ATTACK_MAP["unknown"])

    return {
        **indicator_data,
        "indicator_type": indicator_type,
        "threat_type": threat_type,
        "confidence_score": round(confidence_score, 2),
        "severity": severity,
        "mitre_tactics": mitre_tactics,
        "enriched_at": datetime.utcnow().isoformat(),
    }


def score_vulnerability(cvss_score: float, exploit_available: bool, patch_available: bool) -> dict:
    """Compute risk priority score for a CVE."""
    risk_score = cvss_score * 10  # base: 0-100
    if exploit_available:
        risk_score = min(risk_score + 20, 100)
    if not patch_available:
        risk_score = min(risk_score + 10, 100)

    if cvss_score >= 9.0:
        severity = "CRITICAL"
    elif cvss_score >= 7.0:
        severity = "HIGH"
    elif cvss_score >= 4.0:
        severity = "MEDIUM"
    elif cvss_score > 0:
        severity = "LOW"
    else:
        severity = "NONE"

    priority = "IMMEDIATE" if (severity in ("CRITICAL", "HIGH") and exploit_available) else \
               "HIGH" if severity in ("CRITICAL", "HIGH") else \
               "MEDIUM" if severity == "MEDIUM" else "LOW"

    return {
        "risk_score": round(risk_score, 2),
        "severity": severity,
        "priority": priority,
        "exploit_available": exploit_available,
        "patch_available": patch_available,
    }


async def analyze_alert_with_ai(alert_data: dict, api_key: str) -> str:
    """Use Claude AI to analyze a security alert and provide SOC guidance."""
    if not api_key:
        return _rule_based_alert_analysis(alert_data)
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)
        prompt = f"""You are a senior SOC analyst. Analyze this security alert and provide:
1. Attack vector and likely threat actor type
2. MITRE ATT&CK mapping
3. Immediate containment steps (numbered list)
4. Evidence collection recommendations
5. Escalation criteria

Alert:
Type: {alert_data.get('alert_type')}
Severity: {alert_data.get('severity')}
Source IP: {alert_data.get('source_ip', 'Unknown')}
Target IP: {alert_data.get('destination_ip', 'Unknown')}
Description: {alert_data.get('description', 'No description')}
IOC Matches: {alert_data.get('ioc_matches', [])}

Be concise and actionable."""
        message = client.messages.create(
            model="claude-opus-4-6",
            max_tokens=600,
            messages=[{"role": "user", "content": prompt}]
        )
        return message.content[0].text
    except Exception:
        return _rule_based_alert_analysis(alert_data)


def _rule_based_alert_analysis(alert_data: dict) -> str:
    """Fallback SOC guidance when AI is not available."""
    alert_type = alert_data.get("alert_type", "unknown")
    severity = alert_data.get("severity", "MEDIUM")
    playbooks = {
        "intrusion": "1. Isolate affected host\n2. Capture memory dump\n3. Preserve logs\n4. Block source IP at firewall\n5. Notify incident response team",
        "malware": "1. Quarantine infected endpoint\n2. Run full AV scan\n3. Collect IOCs\n4. Check lateral movement indicators\n5. Restore from clean backup if needed",
        "data_exfil": "1. Block outbound connection immediately\n2. Identify data scope\n3. Enable DLP rules\n4. Notify Data Protection Officer\n5. Preserve forensic evidence",
        "bruteforce": "1. Lock affected account\n2. Enable MFA\n3. Block source IP\n4. Review successful authentications\n5. Reset credentials",
    }
    guidance = playbooks.get(alert_type, "1. Document the alert\n2. Assess scope\n3. Apply principle of least privilege\n4. Escalate if severity is HIGH or CRITICAL")
    return f"[Rule-Based Analysis] Severity: {severity}\n\nRecommended Actions:\n{guidance}"
