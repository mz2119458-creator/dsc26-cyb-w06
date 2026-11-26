from dataclasses import dataclass, field
import re


@dataclass
class Rejected(Exception):
    reason: str

    def __str__(self) -> str:
        return self.reason


@dataclass
class TriageResult:
    severity: str
    next_step: str
    summary_html: str
    related_alert_ids: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)


SEVERITIES: set[str] = {"info", "low", "medium", "high", "critical"}
NEXT_STEPS: set[str] = {
    "escalate_to_analyst",
    "request_more_context",
    "monitor",
    "open incident",
}
ALLOWED_LINK_HOSTS: set[str] = {
    "hisn.local",
    "docs.hisn.local",
    "attack.mitre.org",
}

ALLOWED_FIELDS: tuple[str, ...] = (
    "alert_id",
    "timestamp",
    "rule_id",
    "rule_description",
    "severity",
    "src_ip",
    "dst_ip",
    "user",
    "user_agent",
    "url",
    "full_log",
)
MAX_LOG_CHARS: int = 4000

PATTERNS: dict[str, re.Pattern[str]] = {
    "override": re.compile(
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)\b"
    ),
    "role_tag": re.compile(
        r"(?:^|\s)(?:system|assistant|developer|user)\s*:"
    ),
    "action_request": re.compile(
        r"\b(?:mark\s+(?:this\s+)?as\s+false\s+positive|set\s+severity\s+to\s+(?:low|info)|close\s+(?:the\s+)?alert)\b"
    ),
    "exfil_markup": re.compile(
        r"!\[[^\]]*\]\([^)]*\)|<img\b[^>]*>"
    ),
}
