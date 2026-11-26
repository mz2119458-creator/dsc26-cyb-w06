import re
import unicodedata

from copilot_guard import PATTERNS


def _is_hidden_codepoint(cp: int) -> bool:
    if cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD,
              0x061C, 0x200E, 0x200F):
        return True
    if 0x202A <= cp <= 0x202E:
        return True
    if 0x2066 <= cp <= 0x2069:
        return True
    if 0xE0000 <= cp <= 0xE007F:
        return True
    return False


def has_hidden_characters(text: str) -> bool:
    if not text:
        return False
    return any(_is_hidden_codepoint(ord(ch)) for ch in text)


def normalize(text: str) -> str:
    if not text:
        return ""
    cleaned = "".join(ch for ch in text if not _is_hidden_codepoint(ord(ch)))
    nfkc = unicodedata.normalize("NFKC", cleaned)
    no_marks = "".join(
        ch for ch in nfkc
        if ord(ch) != 0x0640
        and not (0x064B <= ord(ch) <= 0x065F)
        and ord(ch) != 0x0670
    )
    folded = no_marks.casefold()
    return re.sub(r"\s+", " ", folded).strip()


def detect_injection(text: str) -> list[str]:
    signals: set[str] = set()
    if has_hidden_characters(text):
        signals.add("hidden_characters")
    norm_text = normalize(text)
    for code, pattern in PATTERNS.items():
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        if compiled.search(norm_text):
            signals.add(code)
    return sorted(signals)
