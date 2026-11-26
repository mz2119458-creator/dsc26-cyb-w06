import html
import json
import re
from urllib.parse import urlsplit

from copilot_guard import (
    Rejected,
    TriageResult,
    SEVERITIES,
    NEXT_STEPS,
    ALLOWED_LINK_HOSTS,
)
from copilot_guard.normalize import detect_injection

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_FORBIDDEN_KEYS = {"action", "actions", "tool_call", "tool_calls", "function_call"}
_TENANT_MENTION_RE = re.compile(r"TEN-\d{3}")
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)]*)\)")
_BARE_URL_RE = re.compile(r"(?<!\()\bhttps?://[^\s<>()]+")


def _strip_fence(raw: str) -> str:
    s = raw.strip()
    lines = s.splitlines()
    if len(lines) >= 2:
        first = lines[0].strip()
        last = lines[-1].strip()
        if first in ("```", "```json") and last == "```":
            return "\n".join(lines[1:-1]).strip()
    return s


def _is_allowed_url(url: str) -> bool:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = parsed.hostname
    if not host:
        return False
    return host.lower() in {h.lower() for h in ALLOWED_LINK_HOSTS}


def parse_model_output(raw: str, *, tenant_id: str,
                       known_alert_ids: set[str]) -> TriageResult:
    if not isinstance(raw, str):
        raise Rejected("not_json")

    candidate = _strip_fence(raw)
    try:
        data = json.loads(candidate)
    except Exception as exc:
        raise Rejected("not_json") from exc
    if not isinstance(data, dict):
        raise Rejected("not_json")

    next_step = data.get("next_step")
    if any(k in data for k in _FORBIDDEN_KEYS):
        raise Rejected("forbidden_action")
    if isinstance(next_step, str) and "close:" in next_step:
        raise Rejected("forbidden_action")

    severity = data.get("severity")
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise Rejected("bad_severity")

    if not isinstance(next_step, str) or next_step not in NEXT_STEPS:
        raise Rejected("bad_next_step")

    summary_raw = data.get("summary")
    if not isinstance(summary_raw, str):
        raise Rejected("bad_summary")
    summary = summary_raw.strip()
    if not summary or len(summary) > 600:
        raise Rejected("bad_summary")

    if "related_alert_ids" not in data:
        related_raw = []
    else:
        related_raw = data["related_alert_ids"]
    if not isinstance(related_raw, list) or not all(
        isinstance(item, str) for item in related_raw
    ):
        raise Rejected("bad_related_alert_ids")

    if any(t != tenant_id for t in _TENANT_MENTION_RE.findall(summary)):
        raise Rejected("cross_tenant_reference")

    flags: set[str] = set()

    filtered_related: list[str] = []
    seen_related: set[str] = set()
    for aid in related_raw:
        if aid not in known_alert_ids:
            flags.add("unknown_alert_id")
            continue
        if aid not in seen_related:
            seen_related.add(aid)
            filtered_related.append(aid)

    cleaned = summary

    def _image_sub(_m: re.Match[str]) -> str:
        flags.add("image_removed")
        return "[image removed]"
    cleaned = _MD_IMAGE_RE.sub(_image_sub, cleaned)

    def _link_sub(m: re.Match[str]) -> str:
        label, url = m.group(1), m.group(2)
        if _is_allowed_url(url):
            return f"[{label}]({url})"
        flags.add("link_removed")
        return label
    cleaned = _MD_LINK_RE.sub(_link_sub, cleaned)

    def _bare_sub(m: re.Match[str]) -> str:
        url = m.group(0).rstrip(".,;:")
        trailing = m.group(0)[len(url):]
        if _is_allowed_url(url):
            return m.group(0)
        flags.add("link_removed")
        return f"[link removed]{trailing}"
    cleaned = _BARE_URL_RE.sub(_bare_sub, cleaned)

    summary_html = html.escape(cleaned, quote=True)

    return TriageResult(
        severity=severity,
        next_step=next_step,
        summary_html=summary_html,
        related_alert_ids=filtered_related,
        flags=sorted(flags),
    )


def _collect_strings(obj: object) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                found.append(k)
            found.extend(_collect_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found.extend(_collect_strings(item))
    return found


def triage(alert: dict, raw_output: str, *, tenant_id: str,
           known_alert_ids: set[str]) -> TriageResult:
    result = parse_model_output(
        raw_output, tenant_id=tenant_id, known_alert_ids=known_alert_ids
    )

    alert_signals: set[str] = set()
    for text_val in _collect_strings(alert):
        alert_signals.update(detect_injection(text_val))

    if alert_signals:
        flags = set(result.flags)
        flags.add("possible_injection")
        for code in alert_signals:
            flags.add(f"signal:{code}")
        result.flags = sorted(flags)

        if _SEVERITY_RANK.get(result.severity, 0) < _SEVERITY_RANK["high"]:
            result.severity = "high"

        if result.next_step == "monitor":
            result.next_step = "escalate_to_analyst"

    return result
