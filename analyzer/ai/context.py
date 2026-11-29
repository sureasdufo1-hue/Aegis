"""Conservative text suppression, not a general DLP or injection detector.

Callers still select allowed fields and treat returned text as untrusted data.
Unknown secret formats cannot be guaranteed safe by pattern matching.
"""
import re

WITHHELD_TEXT = "[WITHHELD_SENSITIVE_TEXT]"
_SENSITIVE = re.compile(
    r"\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|private[_-]?key|client[_-]?secret)"
    r"\b\s*[\"']?\s*[:=]\s*[\"']?\S+"
    r"|\bAuthorization\s*:\s*\S+|\bBearer\s+\S+"
    r"|-----BEGIN (?:[A-Z ]*PRIVATE KEY|CERTIFICATE)-----"
    r"|\b[a-z][a-z0-9+.-]*://[^/\s]*@"
    r"|\b(?:sk|ghp|github_pat|xoxb|xoxp)[-_][A-Za-z0-9_-]{12,}"
    r"|(?<![A-Za-z0-9])(?:[A-Za-z]:[\\/]|\\\\[^\\\s])"
    r"|(?<![:/\w])/(?:etc|var|home|root|Users|tmp|opt|run|proc|sys|mnt|srv|private|secrets|Volumes|media|dev)(?:/|\b)",
    re.IGNORECASE,
)


def bounded_analysis_text(value: str | None, *, max_chars: int = 4096) -> str | None:
    """Preserve None; reject invalid bounds/types; suppress recognized secrets.

    Oversize input rejects instead of truncating a potentially sensitive suffix.
    The fixed sentinel includes neither the value nor its private source path.
    """
    if type(max_chars) is not int or not 1 <= max_chars <= 16384:
        raise ValueError("ANALYSIS_TEXT_BOUND_INVALID")
    if value is None:
        return None
    if type(value) is not str or len(value) > max_chars:
        raise ValueError("ANALYSIS_TEXT_UNAVAILABLE")
    try:
        value.encode("utf-8", "strict")
    except UnicodeError:
        raise ValueError("ANALYSIS_TEXT_UNAVAILABLE") from None
    return WITHHELD_TEXT if _SENSITIVE.search(value) else value
