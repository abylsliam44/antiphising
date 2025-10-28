from __future__ import annotations

from typing import List, Tuple

# Placeholder imports for a future LightGBM model
try:
    import lightgbm as lgb  # noqa: F401
except Exception:
    lgb = None  # type: ignore


def _heuristics(url: str | None, text: str | None) -> Tuple[int, List[str]]:
    """Very simple heuristics to bootstrap scoring before the ML model is trained."""
    score = 0
    reasons: List[str] = []

    if url:
        lower = url.lower()
        if any(bad in lower for bad in ["@", "//@", "//-"]):
            score += 15
            reasons.append("URL contains suspicious characters")
        if lower.startswith("http://"):
            score += 10
            reasons.append("URL uses insecure HTTP")
        if any(tld in lower for tld in [".ru", ".tk", ".ml", ".ga", ".cf"]):
            score += 10
            reasons.append("Suspicious TLD detected")
        if lower.count(".") >= 4:
            score += 10
            reasons.append("Unusually many subdomains")
        if any(k in lower for k in ["login", "verify", "update", "secure", "bank"]):
            score += 10
            reasons.append("Sensitive keywords in URL")

    if text:
        lower_t = text.lower()
        if any(k in lower_t for k in ["urgent", "immediately", "suspend", "verify", "password"]):
            score += 15
            reasons.append("Urgent or coercive language")
        if any(k in lower_t for k in ["gift", "prize", "lottery", "bitcoin"]):
            score += 10
            reasons.append("Enticement keywords detected")

    score = max(0, min(100, score))
    return score, reasons


def score_url_or_text(url: str | None, text: str | None) -> Tuple[int, List[str]]:
    """Return an integer score (0-100) and reasons.

    Thresholds (business logic):
    - <30 safe, 30–69 suspicious, ≥70 phishing.

    For now, return heuristic-based score as a stub. Later, combine with LightGBM SHAP reasons.
    """
    score, reasons = _heuristics(url, text)
    # Ensure at least one reason exists
    if not reasons:
        reasons.append("No strong phishing indicators detected")
    return int(score), reasons
