"""Synthesis compiler — merges all agent outputs into unified security report."""

import re
from typing import Any

from core.agent import AgentResult


SEVERITY_WEIGHTS = {
    "Critical": 10.0,
    "High": 7.5,
    "Medium": 5.0,
    "Low": 2.5,
    "Info": 0.5,
}


def calculate_grade(score: float) -> str:
    """Convert numeric risk score (0-100) to letter grade."""
    if score <= 10:
        return "A"
    elif score <= 25:
        return "B"
    elif score <= 45:
        return "C"
    elif score <= 70:
        return "D"
    else:
        return "F"


def grade_color(grade: str) -> str:
    """Return hex color for grade."""
    colors = {"A": "#10b981", "B": "#22d3ee", "C": "#f59e0b", "D": "#ef4444", "F": "#ef4444"}
    return colors.get(grade, "#9394a1")


def synthesize(results: list[AgentResult]) -> dict[str, Any]:
    """Merge all agent results into unified report."""
    all_findings: list[dict] = []
    agent_summaries: dict[str, Any] = {}
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}

    for result in results:
        agent_summaries[result.agent_name] = {
            "finding_count": len(result.findings),
            "summary": result.summary,
        }
        for f in result.findings:
            d = f.to_dict()
            d["source_agent"] = result.agent_name
            all_findings.append(d)
            sev = f.severity if f.severity in severity_counts else "Medium"
            severity_counts[sev] += 1

    # Sort by severity priority
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    all_findings.sort(key=lambda f: sev_order.get(f.get("severity", "Medium"), 2))

    # Compute risk score
    total_weight = sum(
        SEVERITY_WEIGHTS.get(f.get("severity", "Medium"), 5.0) for f in all_findings
    )
    max_possible = len(all_findings) * 10.0 if all_findings else 1.0
    risk_score = min(100.0, (total_weight / max_possible) * 100.0) if all_findings else 0.0

    grade = calculate_grade(risk_score)

    return {
        "grade": grade,
        "grade_color": grade_color(grade),
        "risk_score": round(risk_score, 1),
        "total_findings": len(all_findings),
        "severity_counts": severity_counts,
        "agent_summaries": agent_summaries,
        "findings": all_findings,
    }
