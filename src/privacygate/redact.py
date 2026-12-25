"""Pattern-based redaction with stable placeholders.

Pattern screening is incomplete by nature. It finds well-formed emails, phone numbers,
card numbers, national IDs, secrets and keys; it does not find names or addresses unless
you list them as confidential terms. Review the output before sharing it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase

from .core import InputError

PRIVATE_KEY = (
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?"
    r"-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]+?-----END PGP PRIVATE KEY BLOCK-----"
)

# Digits may be grouped with a space, dot or dash: 0803 123 4567, 0803.123.4567, 2212-345-6789.
_SEP = r"[ .-]?"
# Ten and eleven digits with optional separators, for NUBAN accounts and BVN/NIN.
_TEN = r"(\d(?:[ .-]?\d){9})(?![ .-]?\d)"
_ELEVEN = r"(\d(?:[ .-]?\d){10})(?![ .-]?\d)"
# A Nigerian mobile after its leading 0 or 234: 803 123 4567, 80 3123 4567, 803 1234 567.
_NG_MOBILE = (
    rf"(?:[789][01]\d{_SEP}\d{{3}}{_SEP}\d{{4}}|[789][01]\d{_SEP}\d{{4}}{_SEP}\d{{3}}"
    rf"|[789][01]{_SEP}\d{{4}}{_SEP}\d{{4}})"
)
# Nigerian banks and wallets. A 10-digit number right next to one of these is a NUBAN account.
NG_BANKS = (
    r"(?:gt\s?bank|gtb|guaranty\s+trust(?:\s+bank)?|access(?:\s+bank)?|zenith(?:\s+bank)?"
    r"|uba|united\s+bank\s+for\s+africa|first\s?bank(?:\s+of\s+nigeria)?|fbn"
    r"|fidelity(?:\s+bank)?|union\s+bank|sterling(?:\s+bank)?|wema(?:\s+bank)?|alat"
    r"|eco\s?bank|stanbic(?:\s+ibtc)?|polaris(?:\s+bank)?|fcmb|keystone(?:\s+bank)?"
    r"|providus(?:\s+bank)?|heritage(?:\s+bank)?|unity\s+bank|jaiz(?:\s+bank)?"
    r"|titan\s+trust(?:\s+bank)?|globus(?:\s+bank)?|suntrust(?:\s+bank)?|parallex(?:\s+bank)?"
    r"|lotus\s+bank|taj\s?bank|kuda(?:\s+bank)?|opay|moniepoint|palm\s?pay|carbon|vfd"
    r"|paga|rubies(?:\s+bank)?|fairmoney|bank)"
)

# (kind, pattern, group). group 0 redacts the whole match; group 1 redacts only the value
# after a keyword, so "password: hunter2" becomes "password: [PASSWORD_001]". When a pattern
# has several alternative groups, the first one that took part in the match is redacted.
PATTERNS: list[tuple[str, str, int]] = [
    ("PRIVATE_KEY", PRIVATE_KEY, 0),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", 0),
    (
        "TOKEN",
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|"
        # Paystack, Stripe-style and Flutterwave keys.
        r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|"
        r"FLW(?:SECK|PUBK)(?:_TEST)?-[A-Za-z0-9]{16,}-X)\b",
        0,
    ),
    # "password: P@ss w0rd!" keeps going to the end of the line (or ", " / "; "), because
    # passwords may hold spaces. A quoted value is taken whole.
    (
        "PASSWORD",
        r"(?i)\b(?:password|passwd|pwd|passphrase)\s*[:=]\s*"
        r"(?:\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'"
        r"|([^\s\"',;](?:(?:[^\n,;]|[,;](?=\S)){0,200}[^\s,;])?))",
        1,
    ),
    ("PASSWORD", r"(?i)\b(?:password|passwd|passphrase)\s+is\s+[\"']?([^\s\"',;]+)", 1),
    (
        "PASSWORD",
        r"(?i)\b(?:api[_ -]?key|secret|client[_ -]?secret|access[_ -]?token|auth[_ -]?token)"
        r"\s*[:=]\s*[\"']?([^\s\"',;]+)",
        1,
    ),
    (
        "PIN",
        r"(?i)\b(?:pin|otp|passcode|cvv|cvv2|cvc)\b(?:\s+(?:code|number|no\.?))?"
        r"\s*(?:[:=]|\bis\b)?\s*(\d{3,8})(?!\d)",
        1,
    ),
    # Lengths are bounded so a long run of "a.a.a." cannot make the search quadratic.
    (
        "EMAIL",
        r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}"
        r"\.[A-Za-z]{2,24}\b",
        0,
    ),
    # Nigerian BVN and NIN are 11 digits; only redact when the label is present.
    (
        "NATIONAL_ID",
        r"(?i)(?<!\w)(?:(?:bvn|v?nin)\b|n\.\s?i\.\s?n\b\.?|bank\s+verification\s+number"
        r"|national\s+id(?:entification|entity)?(?:\s+(?:number|no\b\.?))?)"
        rf"\D{{0,15}}?{_ELEVEN}",
        1,
    ),
    (
        "BANK_ACCOUNT",
        r"(?i)\b(?:account|acct|acc|a/c)\b(?:\.?\s*(?:no|number|num|nos?)\b\.?)?"
        rf"\D{{0,12}}?{_TEN}",
        1,
    ),
    # A NUBAN next to a bank or wallet name: "GTBank 0123456789", "0123456789 Zenith Bank".
    ("BANK_ACCOUNT", rf"(?i)\b{NG_BANKS}\b[^\d\n]{{0,25}}?{_TEN}", 1),
    ("BANK_ACCOUNT", rf"(?i)(?<![\d.-]){_TEN}[ ,:;()-]{{0,4}}\b{NG_BANKS}\b", 1),
    # Nigerian numbers: 0803 123 4567, 08031234567, 2348031234567, +234 (0) 803 123 4567,
    # (0803) 123 4567, 0803.123.4567.
    (
        "PHONE",
        rf"(?<![\w+.-])(?:\+?234[ -]?(?:\(0\)[ -]?)?|0){_NG_MOBILE}(?![\w-]|\.\d)",
        0,
    ),
    ("PHONE", r"(?<![\w+.(-])\(0[789][01]\d\) ?\d{3}[ .-]?\d{4}(?![\w-]|\.\d)", 0),
    # Nigerian landlines need a separator after the area code: 01-2700000, 02 231 0000.
    ("PHONE", r"(?<![\w+.-])0[1-9][ -]\d{3}[ -]?\d{4}(?![\w-]|\.\d)", 0),
    # Other international numbers. The country code is checked in `_plausible_phone`.
    ("PHONE", r"(?<![\w+])\+[1-9]\d{0,2}[ -]?(?:\(0\)[ -]?)?[\d ()-]{6,16}\d(?!\w)", 0),
    ("CARD", r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])", 0),
    # Labelled identifiers that research files carry.
    (
        "PASSPORT",
        r"(?i)\bpassport(?:\s+(?:no|number)\b\.?)?\s*[:#-]?\s*([A-Z]\d{8})\b",
        1,
    ),
    (
        "DATE_OF_BIRTH",
        r"(?i)\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s?date)\s*[:#-]?\s*"
        r"(\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{4}-\d{1,2}-\d{1,2}"
        r"|\d{1,2}(?:st|nd|rd|th)?\s+[A-Za-z]{3,9}\.?,?\s+\d{4})",
        1,
    ),
    (
        "REG_NUMBER",
        r"(?i)\b(?:matric(?:ulation)?|reg(?:istration)?|hospital|folder|patient|staff|student)"
        r"\s*(?:no\b\.?|number|num|id)\s*[:#-]?\s*(?=[A-Z0-9/-]*\d)([A-Z0-9][A-Z0-9/-]{3,30})",
        1,
    ),
]

# Country codes: 1 and 7 are one digit, these are two digits, and the rest are three digits
# starting with one of `_CC3_PREFIXES`. Other prefixes (28, 80, 83, 89 ...) are not in use.
_CC2 = frozenset({
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46",
    "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63",
    "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
})  # fmt: skip
_CC3_PREFIXES = frozenset({
    "21", "22", "23", "24", "25", "26", "29", "35", "37", "38", "42", "50", "59", "67", "68",
    "69", "85", "87", "88", "96", "97", "99",
})  # fmt: skip


def _plausible_phone(value: str) -> bool:
    """Reject "+12 345 678 90"-style figures: the country code must exist and fit the length."""
    digits = re.sub(r"\D", "", value)
    if not 8 <= len(digits) <= 15:
        return False
    if digits[0] in "17":
        return len(digits) == 11
    return digits[:2] in _CC2 or digits[:2] in _CC3_PREFIXES


def _luhn(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if flip:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        flip = not flip
    return total % 10 == 0


# Shared mailboxes name a function, not a person. Only used when the caller opts in.
ROLE_LOCAL_PARTS = frozenset(
    {
        *("info", "support", "help", "helpdesk", "contact", "contactus", "enquiries", "inquiries"),
        *("sales", "admin", "administrator", "office", "hello", "hi", "team", "reception"),
        *("noreply", "no-reply", "donotreply", "do-not-reply", "feedback", "service"),
        *("billing", "accounts", "accounting", "ap", "ar", "finance", "payroll", "orders", "order"),
        *("hr", "people", "careers", "jobs", "recruitment", "admissions", "records", "intake"),
        *("press", "media", "marketing", "partnerships", "events", "customercare", "care"),
        *("customerservice", "security", "abuse", "postmaster", "webmaster", "privacy", "legal"),
        *("compliance", "it", "itdesk", "ops", "oncall", "platform"),
    }
)

# Only these kinds can be allowed. Secrets, keys, IDs, account and card numbers never can.
ALLOWABLE_KINDS = frozenset({"EMAIL", "PHONE"})


@dataclass(frozen=True)
class Allow:
    """Values that look personal but are known to be shared (role mailboxes, helplines).

    `patterns` are case-insensitive globs matched against the whole value, for example
    "*@ledgerline.example" or "+234 1 555 *". `role_addresses` allows the built-in list of
    role mailbox names such as info@ and support@. Allowed values are left in the text and
    counted in the report; nothing is dropped silently.
    """

    role_addresses: bool = False
    patterns: tuple[str, ...] = ()

    def permits(self, kind: str, value: str) -> bool:
        if kind not in ALLOWABLE_KINDS:
            return False
        if self.role_addresses and kind == "EMAIL":
            local = value.rsplit("@", 1)[0].lower().split("+", 1)[0]
            if local in ROLE_LOCAL_PARTS:
                return True
        return any(fnmatchcase(value.lower(), p.lower()) for p in self.patterns)


NO_ALLOW = Allow()


def _value_span(match: re.Match[str], group: int) -> tuple[int, int]:
    """The span to redact: the whole match, or the first alternative group that matched."""
    if group == 0:
        return match.span()
    for index in range(group, (match.re.groups or 0) + 1):
        if match.group(index) is not None:
            return match.span(index)
    return match.span()


def _trim_phone(value: str) -> str | None:
    """Drop trailing digit groups that are not part of the number ("+44 20 7946 0958 2026")."""
    while not _plausible_phone(value):
        cut = max(value.rfind(" "), value.rfind("-"))
        if cut <= 0:
            return None
        value = value[:cut].rstrip(" -(")
    return value


def _term_pattern(term: str, substrings: bool) -> str:
    """Whole words by default, so the term "Ade" does not match inside "Adeyemi"."""
    escaped = re.escape(term)
    if substrings:
        return escaped
    before = r"(?<!\w)" if term[0].isalnum() or term[0] == "_" else ""
    after = r"(?!\w)" if term[-1].isalnum() or term[-1] == "_" else ""
    return before + escaped + after


def _spans(
    text: str,
    terms: Iterable[str],
    allow: Allow = NO_ALLOW,
    kept: dict[str, int] | None = None,
    term_substrings: bool = False,
) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    for kind, pattern, group in PATTERNS:
        for match in re.finditer(pattern, text):
            start, end = _value_span(match, group)
            if kind == "CARD":
                digits = re.sub(r"\D", "", match.group())
                if not 13 <= len(digits) <= 19 or not _luhn(digits):
                    continue
            if kind == "PHONE" and text[start] == "+" and not text.startswith("+234", start):
                trimmed = _trim_phone(text[start:end])
                if trimmed is None:
                    continue
                end = start + len(trimmed)
            if allow.permits(kind, text[start:end]):
                if kept is not None:
                    kept[kind] = kept.get(kind, 0) + 1
                continue
            spans.append((start, end, kind))
    for term in terms:
        if not isinstance(term, str) or not term.strip():
            raise InputError("Confidential terms must be non-empty strings")
        term = term.strip()
        spans.extend(
            (m.start(), m.end(), "CONFIDENTIAL")
            for m in re.finditer(_term_pattern(term, term_substrings), text, re.I)
        )
    return spans


_DIGIT_KINDS = frozenset({"PHONE", "NATIONAL_ID", "BANK_ACCOUNT", "CARD", "PIN"})
_TEXT_KINDS = frozenset({"EMAIL", "CONFIDENTIAL", "PASSPORT", "REG_NUMBER"})


def _same_value_key(kind: str, value: str) -> str:
    """One placeholder per real value: ignore case in emails and terms, layout in numbers."""
    if kind in _DIGIT_KINDS:
        digits = re.sub(r"\D", "", value)
        if kind == "PHONE":
            if digits.startswith("2340"):
                digits = digits[3:]
            elif digits.startswith("234") and len(digits) == 13:
                digits = "0" + digits[3:]
        return digits
    if kind in _TEXT_KINDS:
        return " ".join(value.casefold().split())
    return value


def redact(
    text: str, terms: Iterable[str] = (), *, term_substrings: bool = False
) -> tuple[str, dict[str, str]]:
    """Return (redacted text, {placeholder: original}). Same value, same placeholder.

    Confidential terms match whole words unless `term_substrings` is true.
    """
    clean, mapping, _ = redact_allowing(text, terms, term_substrings=term_substrings)
    return clean, mapping


def redact_allowing(
    text: str,
    terms: Iterable[str] = (),
    allow: Allow = NO_ALLOW,
    *,
    term_substrings: bool = False,
) -> tuple[str, dict[str, str], dict[str, int]]:
    """Like `redact`, also returning how many matches the allow list left in the text, by kind."""
    kept: dict[str, int] = {}
    chosen: list[tuple[int, int, str]] = []
    last = -1
    found = _spans(text, terms, allow, kept, term_substrings)
    for start, end, kind in sorted(found, key=lambda x: (x[0], -x[1])):
        if start >= last:
            chosen.append((start, end, kind))
            last = end
    mapping: dict[str, str] = {}
    by_value: dict[tuple[str, str], str] = {}
    counts: dict[str, int] = {}
    pieces: list[str] = []
    pos = 0
    for start, end, kind in chosen:
        value = text[start:end]
        key = (kind, _same_value_key(kind, value))
        if key not in by_value:
            counts[kind] = counts.get(kind, 0) + 1
            placeholder = f"[{kind}_{counts[kind]:03d}]"
            if placeholder in text:
                raise InputError("Input already contains a generated placeholder; use fresh text")
            by_value[key] = placeholder
            mapping[placeholder] = value
        pieces.extend([text[pos:start], by_value[key]])
        pos = end
    pieces.append(text[pos:])
    return "".join(pieces), mapping, kept


# Every kind PrivacyGate can produce, for spotting placeholders an AI reply altered.
KINDS = frozenset({kind for kind, _, _ in PATTERNS} | {"CONFIDENTIAL"})
_PLACEHOLDER = re.compile(r"^\[([A-Za-z_]+)_(\d+)\]$")


def restore_report(text: str, mapping: dict[str, str]) -> tuple[str, list[str], list[str]]:
    """Put originals back and say what could not be restored.

    Placeholders are matched in one pass, ignoring case, missing brackets and zero padding,
    because AI replies often write "[email_001]", "EMAIL_001" or "[EMAIL_1]". Returns the
    restored text, the placeholders left in it that the mapping does not know (sorted), and
    the mapping entries that were never used.
    """
    exact = {k: v for k, v in mapping.items() if not _PLACEHOLDER.match(k)}
    by_id: dict[tuple[str, int], str] = {}
    canonical: dict[tuple[str, int], str] = {}
    kinds = set(KINDS)
    for key, value in mapping.items():
        found = _PLACEHOLDER.match(key)
        if found:
            ident = (found.group(1).upper(), int(found.group(2)))
            by_id[ident] = value
            canonical[ident] = key
            kinds.add(ident[0])
    alternatives = [re.escape(k) for k in sorted(exact, key=len, reverse=True)]
    kind_names = "|".join(re.escape(k) for k in sorted(kinds, key=len, reverse=True))
    alternatives.append(rf"(?<!\w)\[?(?P<kind>{kind_names})_(?P<num>\d{{1,6}})\]?(?!\w)")
    pattern = re.compile("|".join(alternatives), re.I)
    used: set[str] = set()
    left: set[str] = set()

    def put_back(match: re.Match[str]) -> str:
        if match.group("kind") is None:
            used.add(match.group())
            return exact[match.group()]
        ident = (match.group("kind").upper(), int(match.group("num")))
        if ident in by_id:
            used.add(canonical[ident])
            return by_id[ident]
        left.add(f"[{ident[0]}_{ident[1]:03d}]")
        return match.group()

    restored = pattern.sub(put_back, text) if mapping or kinds else text
    unused = [k for k in mapping if k not in used]
    return restored, sorted(left), unused


def restore(text: str, mapping: dict[str, str]) -> str:
    """Put originals back. One pass, so restored values are never re-read as placeholders."""
    return restore_report(text, mapping)[0]


# Digit runs that might be an ID or account the patterns did not recognise.
_NUMBER_RUN = re.compile(r"(?<![\w.])\+?\d(?:[ ().-]?\d){6,24}(?![\w])")


def unrecognised_numbers(clean: str) -> int:
    """Count distinct runs of 7 or more digits still in the redacted text.

    These are not redacted (they may be data), but they are where a missed identifier would
    be, so the coverage block reports them. ISO dates and plain decimals are not counted.
    """
    seen: set[str] = set()
    for match in _NUMBER_RUN.finditer(clean):
        value = match.group().strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) or re.fullmatch(r"\d+\.\d+", value):
            continue
        seen.add(re.sub(r"\D", "", value))
    return len(seen)
