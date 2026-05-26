"""Base agent class for security analysis agents."""

import json
import re
from abc import ABC, abstractmethod
from typing import Any

from core.mimo_client import mimo_client


class Finding:
    """Single security finding."""

    def __init__(
        self,
        title: str,
        severity: str,
        description: str,
        affected_code: str = "",
        remediation: str = "",
        cvss_score: float = 0.0,
        cwe: str = "",
    ):
        self.title = title
        self.severity = severity  # Critical, High, Medium, Low, Info
        self.description = description
        self.affected_code = affected_code
        self.remediation = remediation
        self.cvss_score = cvss_score
        self.cwe = cwe

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "affected_code": self.affected_code,
            "remediation": self.remediation,
            "cvss_score": self.cvss_score,
            "cwe": self.cwe,
        }


class AgentResult:
    """Result from a security agent analysis."""

    def __init__(self, agent_name: str, findings: list[Finding], summary: str = ""):
        self.agent_name = agent_name
        self.findings = findings
        self.summary = summary

    def to_dict(self) -> dict:
        return {
            "agent": self.agent_name,
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary,
            "finding_count": len(self.findings),
        }


class BaseAgent(ABC):
    """Base class for all security analysis agents."""

    name: str = "BaseAgent"
    description: str = ""

    @abstractmethod
    def get_system_prompt(self, code: str, language: str) -> str:
        """Return the system prompt for this agent."""
        ...

    async def analyze(self, code: str, language: str) -> AgentResult:
        """Run analysis using MiMo API."""
        system = self.get_system_prompt(code, language)
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": f"Analyze this {language} code for security vulnerabilities:\n\n```\n{code}\n```"},
        ]

        response = await mimo_client.complete(messages, temperature=0.2, max_tokens=4096)
        findings = self._parse_findings(response)
        return AgentResult(agent_name=self.name, findings=findings, summary=response[:500])

    def _parse_findings(self, response: str) -> list[Finding]:
        """Parse findings from LLM response — attempts JSON extraction first, then falls back to text parsing."""
        findings = []

        # Try JSON extraction
        json_match = re.search(r"\[[\s\S]*\]", response)
        if json_match:
            try:
                items = json.loads(json_match.group())
                for item in items:
                    findings.append(Finding(
                        title=item.get("title", "Unknown"),
                        severity=item.get("severity", "Medium"),
                        description=item.get("description", ""),
                        affected_code=item.get("affected_code", ""),
                        remediation=item.get("remediation", ""),
                        cvss_score=float(item.get("cvss_score", 5.0)),
                        cwe=item.get("cwe", ""),
                    ))
                if findings:
                    return findings
            except (json.JSONDecodeError, ValueError):
                pass

        # Fallback: text-based parsing
        sections = re.split(r"\n(?=\d+[\.\)]\s|(?:##|###)\s)", response)
        for section in sections:
            section = section.strip()
            if not section:
                continue

            severity = "Medium"
            for sev in ["Critical", "High", "Medium", "Low", "Info"]:
                if sev.lower() in section.lower():
                    severity = sev
                    break

            title_match = re.match(r"(?:\d+[\.\)]\s*)?(.+?)(?:\n|$)", section)
            title = title_match.group(1).strip() if title_match else section[:80]

            # Extract CVSS
            cvss_match = re.search(r"CVSS[:\s]*(\d+\.?\d*)", section, re.IGNORECASE)
            cvss = float(cvss_match.group(1)) if cvss_match else 5.0

            findings.append(Finding(
                title=title[:120],
                severity=severity,
                description=section[:500],
                cvss_score=cvss,
            ))

        return findings
