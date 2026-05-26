"""LLM-as-judge quality scorer for security findings."""

from typing import Any


async def score_report(report: dict[str, Any], code: str, language: str) -> dict[str, Any]:
    """Score a security report for quality using heuristic metrics.

    Returns quality metrics without calling LLM (offline scoring).
    """
    findings = report.get("findings", [])
    total = len(findings)

    # Coverage: are all severity levels represented if issues exist?
    severities_present = set(f.get("severity") for f in findings)
    coverage_score = min(10.0, len(severities_present) * 2.0) if total > 0 else 0.0

    # Specificity: do findings reference actual code?
    code_refs = sum(1 for f in findings if f.get("affected_code", "").strip())
    specificity = (code_refs / total * 10.0) if total > 0 else 0.0

    # Actionability: do findings have remediation?
    has_fix = sum(1 for f in findings if f.get("remediation", "").strip())
    actionability = (has_fix / total * 10.0) if total > 0 else 0.0

    # CVSS consistency: are CVSS scores in valid range?
    valid_cvss = sum(1 for f in findings if 0.0 <= f.get("cvss_score", 0) <= 10.0)
    cvss_valid = (valid_cvss / total * 10.0) if total > 0 else 0.0

    overall = (coverage_score + specificity + actionability + cvss_valid) / 4.0

    return {
        "coverage_score": round(coverage_score, 1),
        "specificity_score": round(specificity, 1),
        "actionability_score": round(actionability, 1),
        "cvss_validity_score": round(cvss_valid, 1),
        "overall_quality": round(overall, 1),
        "total_findings": total,
    }
