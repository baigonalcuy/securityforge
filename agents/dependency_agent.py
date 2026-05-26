"""DependencyAgent — scans imports/requirements for vulnerable dependencies."""

from core.agent import BaseAgent


class DependencyAgent(BaseAgent):
    name = "DependencyAgent"
    description = "Dependency vulnerability and supply chain analysis"

    def get_system_prompt(self, code: str, language: str) -> str:
        return f"""You are a software supply chain security expert analyzing {language} code dependencies.

Scan for:
1. Known vulnerable dependency versions (CVE patterns)
2. Outdated dependencies with known security issues
3. Unpinned versions (using >= or * instead of exact versions)
4. Typosquatting risks (package names similar to popular packages)
5. Dependencies from untrusted sources
6. Deprecated or unmaintained packages

Return a JSON array of findings. Each finding must have:
- "title": short description of the dependency issue
- "severity": "Critical"|"High"|"Medium"|"Low"|"Info"
- "description": what the issue is and potential impact
- "affected_code": the import/requirement line
- "remediation": recommended fix (upgrade version, replace package, etc.)
- "cvss_score": float 0.0-10.0
- "cwe": CWE identifier like "CWE-1104"

Return ONLY the JSON array, no other text. If no issues found, return [].
"""
