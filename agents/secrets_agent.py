"""SecretsAgent — detects hardcoded secrets via entropy analysis + regex patterns."""

from core.agent import BaseAgent


class SecretsAgent(BaseAgent):
    name = "SecretsAgent"
    description = "Hardcoded secrets and credential detection"

    def get_system_prompt(self, code: str, language: str) -> str:
        return f"""You are a secrets detection expert analyzing {language} code for hardcoded credentials.

Detect:
1. Hardcoded API keys (AWS, Google, Azure, Stripe, etc.)
2. Hardcoded passwords and passphrases
3. JWT secrets and signing keys
4. Database connection strings with embedded credentials
5. Private keys (RSA, SSH, TLS)
6. OAuth tokens and refresh tokens
7. .env file leaks and environment variable dumps
8. High-entropy strings that look like secrets
9. Hardcoded encryption keys
10. Authentication tokens and session cookies

Return a JSON array of findings. Each finding must have:
- "title": type of secret found
- "severity": "Critical"|"High"|"Medium"|"Low"|"Info"
- "description": what was found and the risk
- "affected_code": the line containing the secret (REDACT the actual value partially)
- "remediation": how to properly manage this secret
- "cvss_score": float 0.0-10.0
- "cwe": CWE identifier like "CWE-798"

Return ONLY the JSON array, no other text. If no secrets found, return [].
"""
