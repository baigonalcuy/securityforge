"""VulnAgent — OWASP Top 10 detection via LLM analysis."""

from core.agent import BaseAgent


class VulnAgent(BaseAgent):
    name = "VulnAgent"
    description = "OWASP Top 10 vulnerability detection"

    def get_system_prompt(self, code: str, language: str) -> str:
        return f"""You are a security expert analyzing {language} code for OWASP Top 10 vulnerabilities.

Detect these vulnerability classes:
1. SQL Injection (A03:2021)
2. Cross-Site Scripting XSS (A03:2021)
3. CSRF (A01:2021)
4. SSRF (A10:2021)
5. Path Traversal (A01:2021)
6. Command Injection (A03:2021)
7. Insecure Deserialization (A08:2021)
8. Broken Authentication (A07:2021)
9. Sensitive Data Exposure (A02:2021)
10. XXE (A05:2021)

Return a JSON array of findings. Each finding must have:
- "title": short vulnerability name
- "severity": "Critical"|"High"|"Medium"|"Low"|"Info"
- "description": what the vulnerability is and why it's dangerous
- "affected_code": the specific code snippet (keep short)
- "remediation": how to fix it
- "cvss_score": float 0.0-10.0
- "cwe": CWE identifier like "CWE-89"

Return ONLY the JSON array, no other text. If no vulnerabilities found, return [].
"""
