"""
title: GDPR / DSGVO PII Anonymizer Filter
author: Niklasnxs
author_url: https://github.com/Niklasnxs/open-webui-gdpr-pii-filter
version: 1.0.0
license: MIT
description: Highly configurable GDPR/DSGVO PII anonymization and live de-anonymization filter (Inlet, Stream & Outlet) for Open WebUI with algorithmic checksum validation (IBAN Mod-97, Luhn, German Steuer-ID), custom regex/denylists, model routing, and optional Microsoft Presidio hybrid mode.
requirements: pydantic
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Literal, Optional, Set, Tuple

from pydantic import BaseModel, Field

logger = logging.getLogger("open_webui_gdpr_pii_filter")

# ---------------------------------------------------------------------------
# Constants & Reference Tables
# ---------------------------------------------------------------------------

# Official ISO 13616 IBAN lengths for common European / SEPA countries
IBAN_COUNTRY_LENGTHS: Dict[str, int] = {
    "AL": 28,
    "AD": 24,
    "AT": 20,
    "BE": 16,
    "BA": 20,
    "BG": 22,
    "CH": 21,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "EE": 20,
    "ES": 24,
    "FI": 18,
    "FR": 27,
    "GB": 22,
    "GI": 23,
    "GR": 27,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IS": 26,
    "IT": 27,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "MC": 27,
    "MT": 31,
    "NL": 18,
    "NO": 15,
    "PL": 28,
    "PT": 25,
    "RO": 24,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
}

# Compiled built-in regex patterns
EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}"
    r"(?![A-Za-z0-9._%+-])"
)

IBAN_PATTERN = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"
)

CREDIT_CARD_PATTERN = re.compile(
    r"(?<!\d)(?:\d{4}[\s-]?){3}\d{3,4}(?!\d)|(?<!\d)\d{4}[\s-]?\d{6}[\s-]?\d{5}(?!\d)"
)

GERMAN_TAX_ID_PATTERN = re.compile(
    r"(?<!\d)(?:"
    r"[1-9]\d[\s/-]?\d{3}[\s/-]?\d{3}[\s/-]?\d{3}"
    r"|"
    r"[1-9]\d{2}[\s/-]?\d{3}[\s/-]?\d{3}[\s/-]?\d{2}"
    r")(?!\d)"
)

VAT_ID_PATTERN = re.compile(
    r"\b(?:"
    r"DE\s?\d{9}"
    r"|ATU\s?\d{8}"
    r"|CHE[- ]?\d{3}\.?\d{3}\.?\d{3}(?:\s?(?:MWST|TVA|IVA))?"
    r")\b",
    re.IGNORECASE,
)

IPV4_PATTERN = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"
)

IPV6_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}"
    r"(?![0-9A-Fa-f:])"
)

URL_PATTERN = re.compile(
    r"\bhttps?://[^\s<>\"')\]}]+",
    re.IGNORECASE,
)

# Common API keys, tokens, and credentials
SECRETS_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # OpenAI / Anthropic / Stripe style keys
    re.compile(r"\bsk-(?:proj-|ant-api\d{2}-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    # GitHub tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    # AWS Access Key IDs
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # Slack tokens
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b"),
    # Google API keys
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    # Authorization Bearer tokens (long opaque strings)
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
)

# DACH & international phone numbers (deliberately excludes dates and short numbers)
PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:"
    r"(?:\+|00)(?:49|43|41|[1-9]\d{0,2})[\s./-]?(?:\(0\)|0)?[\s./-]?\d{2,5}(?:[\s./-]?\d{2,5}){1,4}"
    r"|"
    r"(?:\(0\d{2,5}\)|0\d{2,4})[\s./-]+\d{3,5}(?:[\s./-]?\d{2,5}){0,3}"
    r")(?!\d)"
)

DATE_ONLY_PATTERN = re.compile(
    r"^(?:\d{1,2}\.\d{1,2}\.\d{2,4}|\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})$"
)

# Context-triggered date of birth (German & English)
DOB_PATTERN = re.compile(
    r"(?i)(?:geb(?:oren|\.?|urtsdatum)?(?:\s+am)?|date\s+of\s+birth|dob)\s*[:.]?\s*"
    r"(?P<dob>(?:\d{1,2}\.\d{1,2}\.(?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/(?:19|20)\d{2}))"
)

# German / DACH street + postal code + city heuristic (optional, disabled by default)
GERMAN_ADDRESS_PATTERN = re.compile(
    r"\b[A-ZÄÖÜ][a-zäöüß-]+(?:[\s-][A-ZÄÖÜ][a-zäöüß-]+){0,2}"
    r"(?:[\s-]?(?:[Ss]traße|[Ss]trasse|[Ss]tr\.|[Ww]eg|[Pp]latz|[Aa]llee|[Gg]asse|[Rr]ing|[Dd]amm|[Uu]fer|[Cc]haussee))\s+"
    r"\d{1,4}[a-zA-Z]?(?:\s*[-/]\s*\d{1,4}[a-zA-Z]?)?"
    r"(?:,\s*|\s+)(?:D-|A-|CH-)?\d{4,5}\s+[A-ZÄÖÜ][a-zäöüß-]+(?:\s+[A-ZÄÖÜ][a-zäöüß-]+){0,2}\b"
)

# DACH Social Security & Health Insurance Numbers
GERMAN_SVNR_PATTERN = re.compile(
    r"\b\d{2}[\s/-]?\d{6}[\s/-]?[A-Z][\s/-]?\d{2}[\s/-]?\d\b"
)

AUSTRIAN_SVNR_PATTERN = re.compile(
    r"(?<!\d)[1-9]\d{3}[\s/-]?\d{6}(?!\d)"
)

SWISS_AHV_PATTERN = re.compile(
    r"(?<!\d)756[\s.-]?\d{4}[\s.-]?\d{4}[\s.-]?\d{2}(?!\d)"
)

GERMAN_KVNR_PATTERN = re.compile(
    r"\b[A-Z]\d{9}\b"
)

# Context-triggered insurance policy / contract numbers (Kfz, Haftpflicht, PKV, etc.)
INSURANCE_POLICY_PATTERN = re.compile(
    r"(?i)\b(?:"
    r"versicherungs(?:schein|vertrags)?-?(?:nummer|nr\.?)"
    r"|versicherten-?(?:nummer|nr\.?)"
    r"|policen-?(?:nummer|nr\.?)"
    r"|vsnr|vnr|kvnr|rvnr|svnr"
    r"|policy\s*(?:number|no\.?|#)"
    r")\s*[:#.]?\s*"
    r"(?P<policy>[A-Z0-9][A-Z0-9./-]{4,24}[A-Z0-9])\b"
)

# DACH Vehicle License Plates (DE, AT, CH)
NON_PLATE_PREFIXES: Set[str] = {
    "DIN", "ISO", "RFC", "UTF", "TCP", "UDP", "API", "SDK", "URL", "CPU",
    "GPU", "RAM", "SQL", "SSH", "TLS", "SSL", "JWT", "PDF", "CSV", "XML",
    "PNG", "JPG", "SVG", "ZIP", "EXE", "DLL", "AWS", "GCP", "DNS", "VPN",
    "LLM", "GPT", "RAG", "MCP", "PII", "ENV", "DEV", "PRD", "UAT", "CVE",
    "CWE",
}

AUSTRIAN_PLATE_DISTRICTS: Set[str] = {
    "W", "G", "L", "S", "I", "K", "P", "E", "B",
    "AM", "BA", "BB", "BD", "BG", "BH", "BL", "BM", "BN", "BP", "BR", "BZ",
    "DL", "DO", "EF", "EU", "FB", "FE", "FF", "FK", "FR", "FV", "FW", "GB",
    "GD", "GF", "GM", "GR", "GS", "GU", "HA", "HB", "HE", "HF", "HL", "HO",
    "IL", "IM", "JE", "JO", "JU", "KB", "KF", "KI", "KK", "KL", "KN", "KO",
    "KR", "KS", "KU", "LA", "LB", "LE", "LF", "LI", "LL", "LN", "LZ", "MA",
    "MD", "ME", "MI", "MT", "MU", "MZ", "ND", "NK", "OP", "OW", "PE", "PL",
    "PT", "RA", "RE", "RI", "RO", "SB", "SD", "SE", "SL", "SO", "SP", "SR",
    "ST", "SV", "SW", "SZ", "TA", "TU", "UU", "VB", "VI", "VK", "VL", "VO",
    "WB", "WD", "WE", "WL", "WN", "WO", "WT", "WU", "WY", "WZ", "ZE", "ZT",
    "ZW",
}

DE_LICENSE_PLATE_PATTERN = re.compile(
    r"\b(?P<district>[A-ZÄÖÜ]{1,3})-(?P<letters>[A-Z]{1,2})\s?(?P<digits>[1-9]\d{0,3}[EH]?)\b"
)

AT_LICENSE_PLATE_PATTERN = re.compile(
    r"\b(?P<district>[A-Z]{1,2})-(?P<digits>[1-9]\d{2,4})\s?(?P<letters>[A-Z]{1,2})\b"
)

CH_LICENSE_PLATE_PATTERN = re.compile(
    r"\b(?P<canton>AG|AI|AR|BE|BL|BS|FR|GE|GL|GR|JU|LU|NE|NW|OW|SG|SH|SO|SZ|TG|TI|UR|VD|VS|ZG|ZH)"
    r"[\s-](?P<digits>[1-9]\d{2,5})\b"
)

# Context-triggered German ID Card / Passport Numbers
GERMAN_ID_DOC_PATTERN = re.compile(
    r"(?i)\b(?:"
    r"personalausweis-?(?:nummer|nr\.?)"
    r"|ausweis-?(?:nummer|nr\.?)"
    r"|reisepass-?(?:nummer|nr\.?)"
    r"|pass-?(?:nummer|nr\.?)"
    r"|id-?(?:card|document)\s*(?:number|no\.?|#)"
    r")\s*[:#.]?\s*"
    r"(?P<doc_id>[A-Z0-9]{8,11})\b"
)

# Vehicle Identification Number (VIN / FIN / Fahrgestellnummer)
VIN_CONTEXT_PATTERN = re.compile(
    r"(?i)\b(?:vin|fin|fahrgestell-?(?:nummer|nr\.?)|fahrzeug-?identifikations-?(?:nummer|nr\.?))\s*[:#.]?\s*"
    r"(?P<vin>[A-HJ-NPR-Z0-9]{17})\b"
)

VIN_STANDALONE_PATTERN = re.compile(r"\b[A-HJ-NPR-Z0-9]{17}\b")

VIN_TRANSLITERATION: Dict[str, int] = {
    "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
    "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
    "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
}
VIN_WEIGHTS: Tuple[int, ...] = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)


# ---------------------------------------------------------------------------
# Algorithmic Validators (Minimize False Positives)
# ---------------------------------------------------------------------------


def is_valid_iban(raw: str, strict: bool = True) -> bool:
    """Validate an IBAN using ISO 13616 length rules and Mod-97 checksum."""
    cleaned = re.sub(r"[\s-]", "", raw).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", cleaned):
        return False

    country = cleaned[:2]
    expected_len = IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is not None and len(cleaned) != expected_len:
        return False

    if not strict:
        return True

    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts: List[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - 55))
    return int("".join(numeric_parts)) % 97 == 1


def _has_known_card_prefix(digits: str) -> bool:
    """Check whether digits match a major payment card IIN/BIN prefix."""
    if digits.startswith("4"):  # Visa
        return len(digits) in (13, 16, 19)
    if len(digits) == 16 and (
        ("51" <= digits[:2] <= "55") or ("2221" <= digits[:4] <= "2720")
    ):  # Mastercard
        return True
    if len(digits) == 15 and digits[:2] in ("34", "37"):  # Amex
        return True
    if len(digits) in (16, 19) and (
        digits.startswith("6011")
        or digits.startswith("65")
        or ("644" <= digits[:3] <= "649")
    ):  # Discover
        return True
    if len(digits) in (14, 16) and (
        digits[:2] in ("36", "38") or ("300" <= digits[:3] <= "305")
    ):  # Diners
        return True
    if len(digits) in (16, 19) and ("3528" <= digits[:4] <= "3589"):  # JCB
        return True
    if len(digits) in range(12, 20) and (
        digits.startswith("50") or ("56" <= digits[:2] <= "69")
    ):  # Maestro
        return True
    return False


def is_valid_credit_card(raw: str, strict: bool = True) -> bool:
    """Validate a payment card number via Luhn algorithm and optional IIN prefix check."""
    digits = re.sub(r"[\s-]", "", raw)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    if not strict:
        return True
    if not _has_known_card_prefix(digits):
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def is_valid_german_tax_id(raw: str, strict: bool = True) -> bool:
    """Validate a German Steuer-ID (Steuerliche Identifikationsnummer) via ISO 7064 Mod 11,10."""
    digits = re.sub(r"[\s/-]", "", raw)
    if len(digits) != 11 or not digits.isdigit():
        return False
    if digits[0] == "0":
        return False
    if not strict:
        return True

    first_ten = digits[:10]
    counts = sorted(Counter(first_ten).values())
    if counts not in ([1, 1, 1, 1, 1, 1, 1, 1, 2], [1, 1, 1, 1, 1, 1, 1, 3]):
        return False

    # ISO/IEC 7064, MOD 11,10 check digit
    product = 10
    for ch in first_ten:
        s = (int(ch) + product) % 10
        if s == 0:
            s = 10
        product = (2 * s) % 11

    check = 11 - product
    if check == 10:
        check = 0
    return check == int(digits[10])


def is_valid_ip(raw: str) -> bool:
    """Validate IPv4 or IPv6 using stdlib ipaddress."""
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def is_valid_phone(raw: str) -> bool:
    """Validate candidate phone string to avoid dates, IPs, and short numeric codes."""
    stripped = raw.strip()
    if DATE_ONLY_PATTERN.match(stripped):
        return False
    digits = re.sub(r"\D", "", stripped)
    return 7 <= len(digits) <= 15


def is_valid_german_svnr(raw: str, strict: bool = True) -> bool:
    """Validate a German Sozialversicherungs-/Rentenversicherungsnummer (§ 2 VKVV)."""
    cleaned = re.sub(r"[\s/-]", "", raw).upper()
    if not re.match(r"^\d{8}[A-Z]\d{3}$", cleaned):
        return False
    if cleaned[:2] == "00":
        return False
    day = int(cleaned[2:4])
    month = int(cleaned[4:6])
    if not (0 <= day <= 31 and 0 <= month <= 12):
        return False
    if not strict:
        return True

    letter_pos = ord(cleaned[8]) - ord("A") + 1
    twelve_digits = cleaned[:8] + f"{letter_pos:02d}" + cleaned[9:11]
    weights = (2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1)
    total = 0
    for ch, w in zip(twelve_digits, weights):
        prod = int(ch) * w
        total += (prod // 10) + (prod % 10)
    return (total % 10) == int(cleaned[11])


def is_valid_austrian_svnr(raw: str, strict: bool = True) -> bool:
    """Validate an Austrian Sozialversicherungsnummer (Mod-11 weighted check digit)."""
    digits = re.sub(r"[\s/-]", "", raw)
    if len(digits) != 10 or not digits.isdigit() or digits[0] == "0":
        return False
    day = int(digits[4:6])
    month = int(digits[6:8])
    if not (1 <= day <= 31 and 1 <= month <= 15):
        return False
    if not strict:
        return bool(re.search(r"[\s/-]", raw))

    weights = (3, 7, 9, 0, 5, 8, 4, 2, 1, 6)
    checksum = sum(int(d) * w for d, w in zip(digits, weights)) % 11
    return checksum != 10 and checksum == int(digits[3])


def is_valid_swiss_ahv(raw: str, strict: bool = True) -> bool:
    """Validate a Swiss AHV-13 number (756.XXXX.XXXX.XX) using EAN-13 checksum."""
    digits = re.sub(r"[\s.-]", "", raw)
    if len(digits) != 13 or not digits.isdigit() or not digits.startswith("756"):
        return False
    if not strict:
        return True
    total = sum(int(d) * (1 if i % 2 == 0 else 3) for i, d in enumerate(digits[:12]))
    check = (10 - (total % 10)) % 10
    return check == int(digits[12])


def is_valid_german_kvnr(raw: str, strict: bool = True) -> bool:
    """Validate a German Krankenversicherungsnummer / eGK (§ 290 SGB V)."""
    cleaned = re.sub(r"[\s-]", "", raw).upper()
    if not re.match(r"^[A-Z]\d{9}$", cleaned):
        return False
    if not strict:
        return True

    letter_pos = ord(cleaned[0]) - ord("A") + 1
    ten_digits = f"{letter_pos:02d}" + cleaned[1:9]
    weights = (1, 2, 1, 2, 1, 2, 1, 2, 1, 2)
    total = 0
    for ch, w in zip(ten_digits, weights):
        prod = int(ch) * w
        total += (prod // 10) + (prod % 10)
    return (total % 10) == int(cleaned[9])


def is_valid_iso_vin(raw: str) -> bool:
    """Validate a 17-character VIN using ISO 3779 Mod-11 check digit (position 9)."""
    cleaned = raw.strip().upper()
    if len(cleaned) != 17 or not re.match(r"^[A-HJ-NPR-Z0-9]{17}$", cleaned):
        return False
    if cleaned.isdigit() or cleaned.isalpha():
        return False
    total = 0
    for ch, weight in zip(cleaned, VIN_WEIGHTS):
        val = int(ch) if ch.isdigit() else VIN_TRANSLITERATION.get(ch, -1)
        if val < 0:
            return False
        total += val * weight
    rem = total % 11
    expected = "X" if rem == 10 else str(rem)
    return cleaned[8] == expected


# ---------------------------------------------------------------------------
# Data Structures & Session Vault
# ---------------------------------------------------------------------------


@dataclass
class MatchSpan:
    start: int
    end: int
    entity_type: str
    value: str
    priority: int


@dataclass
class SessionVault:
    """Stores reversible PII <-> Placeholder mappings for a single chat session."""

    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    value_to_placeholder: Dict[Tuple[str, str], str] = field(default_factory=dict)
    placeholder_to_value: Dict[str, str] = field(default_factory=dict)
    entity_counters: Dict[str, int] = field(default_factory=dict)
    stream_buffer: str = ""

    def get_or_create_placeholder(
        self,
        entity_type: str,
        raw_value: str,
        template: str,
    ) -> str:
        normalized_key = (entity_type, raw_value.strip())
        existing = self.value_to_placeholder.get(normalized_key)
        if existing is not None:
            self.updated_at = time.time()
            return existing

        next_idx = self.entity_counters.get(entity_type, 0) + 1
        self.entity_counters[entity_type] = next_idx

        try:
            placeholder = template.format(entity=entity_type, index=next_idx)
        except Exception:
            placeholder = f"[{entity_type}_{next_idx}]"

        self.value_to_placeholder[normalized_key] = placeholder
        self.placeholder_to_value[placeholder] = raw_value
        self.updated_at = time.time()
        return placeholder

    def restore_text(self, text: str) -> str:
        """Replace all known placeholders in text with their original values."""
        if not text or not self.placeholder_to_value:
            return text
        result = text
        # Replace longest placeholders first to avoid prefix collisions
        for placeholder in sorted(
            self.placeholder_to_value.keys(), key=len, reverse=True
        ):
            if placeholder in result:
                result = result.replace(
                    placeholder, self.placeholder_to_value[placeholder]
                )
        return result

    def consume_stream_chunk(self, chunk: str, flush: bool = False) -> str:
        """
        Restore placeholders across arbitrary streaming token boundaries.
        Buffers only a trailing partial prefix of an active placeholder.
        """
        if not self.placeholder_to_value:
            return chunk

        buf = self.stream_buffer + chunk
        if not buf:
            return ""

        buf = self.restore_text(buf)

        if flush:
            self.stream_buffer = ""
            return buf

        placeholders = list(self.placeholder_to_value.keys())
        max_prefix_len = max((len(p) for p in placeholders), default=1) - 1
        hold_len = 0

        if max_prefix_len > 0:
            check_limit = min(len(buf), max_prefix_len)
            for k in range(check_limit, 0, -1):
                suffix = buf[-k:]
                if any(p.startswith(suffix) for p in placeholders):
                    hold_len = k
                    break

        if hold_len > 0:
            self.stream_buffer = buf[-hold_len:]
            return buf[:-hold_len]

        self.stream_buffer = ""
        return buf


class VaultStore:
    """Thread-safe, TTL-expiring, bounded LRU store for per-chat PII vaults."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._vaults: "OrderedDict[str, SessionVault]" = OrderedDict()
        self._last_session_by_user: Dict[str, str] = {}

    def _evict(self, ttl_seconds: int, max_sessions: int) -> None:
        now = time.time()
        expired_keys = [
            k
            for k, v in self._vaults.items()
            if ttl_seconds > 0 and (now - v.updated_at) > ttl_seconds
        ]
        for k in expired_keys:
            self._vaults.pop(k, None)

        while max_sessions > 0 and len(self._vaults) > max_sessions:
            self._vaults.popitem(last=False)

    def get_or_create(
        self,
        session_key: str,
        user_key: str,
        ttl_seconds: int,
        max_sessions: int,
    ) -> SessionVault:
        with self._lock:
            self._evict(ttl_seconds, max_sessions)
            vault = self._vaults.get(session_key)
            if vault is None:
                vault = SessionVault()
                self._vaults[session_key] = vault
            else:
                self._vaults.move_to_end(session_key)
                vault.updated_at = time.time()
            self._last_session_by_user[user_key] = session_key
            return vault

    def get(
        self,
        session_key: Optional[str],
        user_key: str,
        ttl_seconds: int,
        max_sessions: int,
    ) -> Optional[SessionVault]:
        with self._lock:
            self._evict(ttl_seconds, max_sessions)
            target_key = (
                session_key
                if session_key is not None
                else self._last_session_by_user.get(user_key)
            )
            if not target_key:
                return None
            vault = self._vaults.get(target_key)
            if vault is not None:
                self._vaults.move_to_end(target_key)
            return vault

    def clear(self) -> None:
        with self._lock:
            self._vaults.clear()
            self._last_session_by_user.clear()


# ---------------------------------------------------------------------------
# Open WebUI Filter Implementation
# ---------------------------------------------------------------------------


class Filter:
    class Valves(BaseModel):
        # --- Core Mode & Routing ---
        enabled: bool = Field(
            default=True,
            description="Master switch to enable or disable the GDPR/DSGVO PII filter globally.",
        )
        priority: int = Field(
            default=0,
            description="Open WebUI filter execution priority (lower values run earlier).",
        )
        mode: Literal["pseudonymize", "redact", "block", "audit_only"] = Field(
            default="pseudonymize",
            description=(
                "Handling mode: "
                "'pseudonymize' replaces PII with reversible placeholders (e.g. [EMAIL_1]) and restores them in responses; "
                "'redact' permanently masks PII (irreversible); "
                "'block' rejects the request when PII is detected; "
                "'audit_only' logs entity counts without modifying text."
            ),
        )
        engine: Literal["regex", "presidio", "hybrid"] = Field(
            default="regex",
            description=(
                "Detection engine: "
                "'regex' (zero external dependencies, fast, checksum-validated); "
                "'presidio' (uses external Microsoft Presidio Analyzer HTTP API); "
                "'hybrid' (combines built-in DACH regex/checksums with Presidio NER)."
            ),
        )
        scope: Literal["last_user_message", "all_user_messages", "all_messages"] = Field(
            default="all_user_messages",
            description="Which messages in the conversation history to scan during inlet.",
        )

        # --- Model & Role Routing ---
        bypass_models: str = Field(
            default="",
            description=(
                "Comma-separated model IDs or prefixes to SKIP (e.g. 'ollama/, llama3, mistral-local'). "
                "Ideal for bypassing local self-hosted models while protecting cloud API models."
            ),
        )
        only_models: str = Field(
            default="",
            description=(
                "Optional comma-separated model IDs or prefixes. If set, the filter ONLY runs for matching models "
                "(e.g. 'gpt-, claude-, gemini-')."
            ),
        )
        bypass_admin_users: bool = Field(
            default=False,
            description="If true, users with the 'admin' role bypass this filter.",
        )

        # --- De-Anonymization & UX ---
        restore_in_outlet: bool = Field(
            default=True,
            description="Restore pseudonymized placeholders back to original values in the final assistant response.",
        )
        restore_in_stream: bool = Field(
            default=True,
            description="Live-restore placeholders during token streaming (buffers partial placeholder prefixes cleanly).",
        )
        inject_system_instruction: bool = Field(
            default=True,
            description="Add a short system instruction telling the LLM to keep placeholders intact in its reply.",
        )
        system_instruction_text: str = Field(
            default=(
                "Privacy notice: Sensitive data in the user's messages has been replaced with placeholders "
                "(such as [EMAIL_1], [IBAN_1], [PHONE_1]). Treat these placeholders as opaque tokens, "
                "do not alter their formatting, and reuse the exact placeholders when referring to them."
            ),
            description="Custom system prompt hint injected when placeholders are created.",
        )
        placeholder_template: str = Field(
            default="[{entity}_{index}]",
            description="Template for reversible placeholders in 'pseudonymize' mode. Supports {entity} and {index}.",
        )
        redaction_mask: str = Field(
            default="[REDACTED:{entity}]",
            description="Mask template used in irreversible 'redact' mode. Supports {entity}.",
        )
        show_status_notifications: bool = Field(
            default=True,
            description="Display a non-intrusive status badge in Open WebUI when PII is anonymized.",
        )
        status_language: Literal["de", "en"] = Field(
            default="de",
            description="Language for status notifications and block messages ('de' or 'en').",
        )

        # --- Granular Entity Toggles ---
        detect_email: bool = Field(
            default=True,
            description="Detect and protect email addresses.",
        )
        detect_phone: bool = Field(
            default=True,
            description="Detect and protect DACH and international phone numbers.",
        )
        detect_iban: bool = Field(
            default=True,
            description="Detect and protect European/SEPA IBANs (with ISO 13616 Mod-97 checksum validation).",
        )
        detect_credit_card: bool = Field(
            default=True,
            description="Detect and protect credit/debit card numbers (with Luhn & IIN validation).",
        )
        detect_german_tax_id: bool = Field(
            default=True,
            description="Detect German Steuer-ID / Steuerliche Identifikationsnummer (ISO 7064 Mod 11,10 validation).",
        )
        detect_vat_id: bool = Field(
            default=True,
            description="Detect DACH VAT IDs (German DE..., Austrian ATU..., Swiss CHE-...).",
        )
        detect_social_security_number: bool = Field(
            default=True,
            description=(
                "Detect DACH social security / pension insurance numbers: German RVNR/SVNR (§ 2 VKVV checksum), "
                "Austrian SVNR (Mod-11 checksum), and Swiss AHV-13 (756.XXXX.XXXX.XX EAN-13 checksum)."
            ),
        )
        detect_health_insurance_id: bool = Field(
            default=True,
            description="Detect German Krankenversicherungsnummer / eGK (KVNR, § 290 SGB V checksum validated).",
        )
        detect_insurance_policy_number: bool = Field(
            default=True,
            description=(
                "Detect context-triggered insurance policy & contract numbers "
                "(e.g. 'Versicherungsnummer:', 'Policennummer:', 'VSNR:', 'VNR:', 'Policy No:')."
            ),
        )
        detect_license_plate: bool = Field(
            default=True,
            description=(
                "Detect DACH vehicle license plates (Germany 'B-AB 1234', Austria 'W-12345 A', "
                "Switzerland 'ZH 123456') while ignoring common technical codes."
            ),
        )
        detect_german_id_document: bool = Field(
            default=False,
            description=(
                "Detect context-triggered ID card and passport numbers "
                "(e.g. 'Personalausweisnummer:', 'Reisepassnummer:', 'Ausweisnummer:')."
            ),
        )
        detect_vin: bool = Field(
            default=False,
            description=(
                "Detect 17-character Vehicle Identification Numbers (FIN / VIN / Fahrgestellnummer) "
                "via context keywords or ISO 3779 check digit."
            ),
        )
        detect_ip_address: bool = Field(
            default=True,
            description="Detect IPv4 and IPv6 addresses.",
        )
        detect_secrets: bool = Field(
            default=True,
            description="Detect API keys, Bearer tokens, and cloud secrets (OpenAI, Anthropic, GitHub, AWS, Slack, Google).",
        )
        detect_date_of_birth: bool = Field(
            default=False,
            description="Detect dates of birth preceded by context keywords (e.g. 'Geburtsdatum:', 'geb. am', 'DOB:').",
        )
        detect_german_address: bool = Field(
            default=False,
            description="Heuristic detection for DACH street + postal code + city patterns (e.g. 'Musterstraße 12, 10115 Berlin').",
        )
        detect_urls: bool = Field(
            default=False,
            description="Detect HTTP/HTTPS URLs.",
        )
        strict_checksum_validation: bool = Field(
            default=True,
            description=(
                "Require algorithmic checksums (IBAN Mod-97, Luhn, Steuer-ID Mod 11,10, "
                "DE/AT SVNR, CH AHV-13, DE KVNR) to eliminate false positives."
            ),
        )

        # --- Custom Rules, Denylist & Allowlist ---
        custom_regex_rules_json: str = Field(
            default="{}",
            description=(
                'JSON object mapping custom entity names to regex patterns, e.g. '
                '\'{"CUSTOMER_ID": "KD-\\\\d{6}", "TICKET": "INC-\\\\d{5}"}\'.'
            ),
        )
        custom_denylist_terms: str = Field(
            default="",
            description=(
                "Comma- or newline-separated exact terms (names, company names, internal project codenames) "
                "that must ALWAYS be anonymized, e.g. 'Acme GmbH, Projekt Phoenix'."
            ),
        )
        custom_denylist_entity_label: str = Field(
            default="CONFIDENTIAL",
            description="Entity label used for matches from custom_denylist_terms and user_extra_denylist.",
        )
        allowlist_terms: str = Field(
            default="127.0.0.1, 0.0.0.0, ::1",
            description=(
                "Comma- or newline-separated values or domains to NEVER redact "
                "(e.g. '127.0.0.1, support@mycompany.de, example.org')."
            ),
        )

        # --- Optional Microsoft Presidio Integration ---
        presidio_analyzer_url: str = Field(
            default="",
            description="Microsoft Presidio Analyzer endpoint URL (e.g. 'http://presidio-analyzer:3000/analyze').",
        )
        presidio_language: str = Field(
            default="de",
            description="Language code sent to Presidio Analyzer (e.g. 'de' or 'en').",
        )
        presidio_entities: str = Field(
            default="PERSON,LOCATION,ORGANIZATION",
            description="Comma-separated Presidio entity types to request when using 'presidio' or 'hybrid' engine.",
        )
        presidio_score_threshold: float = Field(
            default=0.65,
            ge=0.0,
            le=1.0,
            description="Minimum Presidio confidence score required to anonymize an entity.",
        )
        presidio_timeout_seconds: float = Field(
            default=3.0,
            ge=0.5,
            le=30.0,
            description="HTTP timeout in seconds when calling Presidio Analyzer.",
        )
        presidio_fail_open: bool = Field(
            default=True,
            description=(
                "If true, fall back to built-in regex detection when Presidio is unreachable. "
                "If false, block the request when Presidio fails."
            ),
        )

        # --- Security, Privacy & Memory Hygiene ---
        mapping_ttl_seconds: int = Field(
            default=3600,
            ge=60,
            le=86400,
            description="Seconds before in-memory placeholder mappings expire automatically.",
        )
        max_cached_sessions: int = Field(
            default=1000,
            ge=10,
            le=50000,
            description="Maximum number of chat sessions kept in RAM (oldest evicted via LRU).",
        )
        audit_log_enabled: bool = Field(
            default=True,
            description="Log anonymized entity types and counts (NEVER raw PII values) to server logs.",
        )
        allow_user_overrides: bool = Field(
            default=False,
            description="Allow individual users to disable the filter or toggle outlet restoration via UserValves.",
        )

    class UserValves(BaseModel):
        enabled: bool = Field(
            default=True,
            description="Enable GDPR PII filter for your chats (only effective if admin enabled allow_user_overrides).",
        )
        restore_in_outlet: bool = Field(
            default=True,
            description="Restore placeholders in assistant replies (only effective if allow_user_overrides is true).",
        )
        show_status_notifications: bool = Field(
            default=True,
            description="Show status badges when personal data is anonymized.",
        )
        extra_denylist_terms: str = Field(
            default="",
            description=(
                "Your personal extra comma-/newline-separated terms (e.g. client names) to always anonymize. "
                "Always active even when allow_user_overrides is false."
            ),
        )

    def __init__(self) -> None:
        self.valves = self.Valves()
        self.vault_store = VaultStore()

    # -----------------------------------------------------------------------
    # Internal Helpers
    # -----------------------------------------------------------------------

    @staticmethod
    def _split_terms(raw: str) -> List[str]:
        if not raw:
            return []
        parts = re.split(r"[\n,;]+", raw)
        return [p.strip() for p in parts if p.strip()]

    @staticmethod
    def _extract_user_valves(user: Optional[dict]) -> Optional["Filter.UserValves"]:
        if not user or not isinstance(user, dict):
            return None
        raw_valves = user.get("valves")
        if raw_valves is None:
            return None
        if isinstance(raw_valves, Filter.UserValves):
            return raw_valves
        if isinstance(raw_valves, dict):
            try:
                return Filter.UserValves(**raw_valves)
            except Exception:
                return None
        # Duck-typed UserValves instance from Open WebUI runtime
        try:
            return Filter.UserValves(
                enabled=getattr(raw_valves, "enabled", True),
                restore_in_outlet=getattr(raw_valves, "restore_in_outlet", True),
                show_status_notifications=getattr(
                    raw_valves, "show_status_notifications", True
                ),
                extra_denylist_terms=getattr(raw_valves, "extra_denylist_terms", ""),
            )
        except Exception:
            return None

    @staticmethod
    def _get_user_key(user: Optional[dict]) -> str:
        if isinstance(user, dict):
            uid = user.get("id") or user.get("email") or user.get("name")
            if uid:
                return str(uid)
        return "anonymous"

    @staticmethod
    def _get_session_key(
        body: Optional[dict],
        metadata: Optional[dict],
        user: Optional[dict],
    ) -> str:
        user_key = Filter._get_user_key(user)
        chat_id = None
        if isinstance(metadata, dict):
            chat_id = metadata.get("chat_id") or metadata.get("session_id")
        if not chat_id and isinstance(body, dict):
            body_meta = body.get("metadata")
            if isinstance(body_meta, dict):
                chat_id = body_meta.get("chat_id") or body_meta.get("session_id")
            if not chat_id:
                chat_id = body.get("chat_id") or body.get("session_id")
        return f"{user_key}:{chat_id or 'default'}"

    def _should_process_model(self, model_id: str) -> bool:
        model_lower = (model_id or "").strip().lower()
        only_list = [m.lower() for m in self._split_terms(self.valves.only_models)]
        if only_list:
            if not any(
                model_lower == rule or model_lower.startswith(rule)
                for rule in only_list
            ):
                return False

        bypass_list = [m.lower() for m in self._split_terms(self.valves.bypass_models)]
        if bypass_list:
            if any(
                model_lower == rule or model_lower.startswith(rule)
                for rule in bypass_list
            ):
                return False
        return True

    def _is_enabled_for_user(
        self,
        user: Optional[dict],
        user_valves: Optional["Filter.UserValves"],
    ) -> bool:
        if not self.valves.enabled:
            return False
        if (
            self.valves.bypass_admin_users
            and isinstance(user, dict)
            and user.get("role") == "admin"
        ):
            return False
        if self.valves.allow_user_overrides and user_valves is not None:
            return bool(user_valves.enabled)
        return True

    def _should_restore_outlet(
        self, user_valves: Optional["Filter.UserValves"]
    ) -> bool:
        if self.valves.mode != "pseudonymize":
            return False
        if self.valves.allow_user_overrides and user_valves is not None:
            return bool(user_valves.restore_in_outlet)
        return bool(self.valves.restore_in_outlet)

    def _should_show_status(self, user_valves: Optional["Filter.UserValves"]) -> bool:
        if not self.valves.show_status_notifications:
            return False
        if user_valves is not None:
            return bool(user_valves.show_status_notifications)
        return True

    def _is_allowlisted(self, value: str, allowlist: Set[str]) -> bool:
        if not allowlist:
            return False
        val_lower = value.strip().lower()
        if val_lower in allowlist:
            return True
        # Domain-level allowlist matching for emails & URLs
        if "@" in val_lower:
            domain = val_lower.rsplit("@", 1)[-1]
            if domain in allowlist:
                return True
        if val_lower.startswith(("http://", "https://")):
            host = val_lower.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            if host in allowlist:
                return True
        return False

    def _parse_custom_regex_rules(self) -> List[Tuple[str, re.Pattern[str]]]:
        raw = (self.valves.custom_regex_rules_json or "").strip()
        if not raw or raw == "{}":
            return []
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            logger.warning("Invalid JSON in custom_regex_rules_json; skipping custom rules.")
            return []
        if not isinstance(parsed, dict):
            return []

        compiled: List[Tuple[str, re.Pattern[str]]] = []
        for label, pattern_str in parsed.items():
            if not isinstance(label, str) or not isinstance(pattern_str, str):
                continue
            clean_label = re.sub(r"[^A-Za-z0-9_]", "_", label.strip().upper())
            if not clean_label or not pattern_str.strip():
                continue
            try:
                compiled.append((clean_label, re.compile(pattern_str)))
            except re.error:
                logger.warning(
                    "Invalid regex for custom rule '%s'; skipping.", clean_label
                )
        return compiled

    def _detect_regex_spans(
        self,
        text: str,
        extra_denylist: List[str],
    ) -> List[MatchSpan]:
        spans: List[MatchSpan] = []
        strict = self.valves.strict_checksum_validation

        # Priority 1: Custom denylist terms (admin + user)
        denylist_terms = self._split_terms(self.valves.custom_denylist_terms) + extra_denylist
        denylist_label = (
            re.sub(
                r"[^A-Za-z0-9_]",
                "_",
                (self.valves.custom_denylist_entity_label or "CONFIDENTIAL").upper(),
            )
            or "CONFIDENTIAL"
        )
        # Match longer denylist terms first
        for term in sorted(set(denylist_terms), key=len, reverse=True):
            escaped = re.escape(term)
            # Use word boundaries when the term starts/ends with word chars
            prefix = r"\b" if term[0].isalnum() else ""
            suffix = r"\b" if term[-1].isalnum() else ""
            pattern = re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE)
            for m in pattern.finditer(text):
                spans.append(MatchSpan(m.start(), m.end(), denylist_label, m.group(0), 1))

        # Priority 2: User-defined custom regex rules
        for label, compiled_re in self._parse_custom_regex_rules():
            for m in compiled_re.finditer(text):
                if m.group(0):
                    spans.append(MatchSpan(m.start(), m.end(), label, m.group(0), 2))

        # Priority 3: API Keys & Secrets
        if self.valves.detect_secrets:
            for secret_re in SECRETS_PATTERNS:
                for m in secret_re.finditer(text):
                    spans.append(MatchSpan(m.start(), m.end(), "SECRET", m.group(0), 3))

        # Priority 4: Email addresses
        if self.valves.detect_email:
            for m in EMAIL_PATTERN.finditer(text):
                spans.append(MatchSpan(m.start(), m.end(), "EMAIL", m.group(0), 4))

        # Priority 5: IBAN (with trailing-token trim for 20-char IBANs followed by e.g. 'EUR')
        if self.valves.detect_iban:
            for m in IBAN_PATTERN.finditer(text):
                val = m.group(0)
                end_pos = m.end()
                if not is_valid_iban(val, strict=strict):
                    trimmed = re.sub(r"[\s-][A-Z0-9]{1,4}$", "", val)
                    if trimmed != val and is_valid_iban(trimmed, strict=strict):
                        end_pos = m.start() + len(trimmed)
                        val = trimmed
                    else:
                        continue
                spans.append(MatchSpan(m.start(), end_pos, "IBAN", val, 5))

        # Priority 6: Credit Cards
        if self.valves.detect_credit_card:
            for m in CREDIT_CARD_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_credit_card(val, strict=strict):
                    spans.append(MatchSpan(m.start(), m.end(), "CREDIT_CARD", val, 6))

        # Priority 7: DACH VAT IDs
        if self.valves.detect_vat_id:
            for m in VAT_ID_PATTERN.finditer(text):
                spans.append(MatchSpan(m.start(), m.end(), "VAT_ID", m.group(0), 7))

        # Priority 8: German Steuer-ID
        if self.valves.detect_german_tax_id:
            for m in GERMAN_TAX_ID_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_german_tax_id(val, strict=strict):
                    spans.append(MatchSpan(m.start(), m.end(), "TAX_ID", val, 8))

        # Priority 8b: DACH Social Security / Pension Insurance Numbers (DE SVNR, AT SVNR, CH AHV)
        if self.valves.detect_social_security_number:
            for m in GERMAN_SVNR_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_german_svnr(val, strict=strict):
                    spans.append(MatchSpan(m.start(), m.end(), "SOCIAL_SECURITY", val, 8))
            for m in SWISS_AHV_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_swiss_ahv(val, strict=strict):
                    spans.append(MatchSpan(m.start(), m.end(), "SOCIAL_SECURITY", val, 8))
            for m in AUSTRIAN_SVNR_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_austrian_svnr(val, strict=strict):
                    spans.append(MatchSpan(m.start(), m.end(), "SOCIAL_SECURITY", val, 8))

        # Priority 8c: German Krankenversicherungsnummer (KVNR / eGK)
        if self.valves.detect_health_insurance_id:
            for m in GERMAN_KVNR_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_german_kvnr(val, strict=strict):
                    spans.append(MatchSpan(m.start(), m.end(), "HEALTH_INSURANCE_ID", val, 8))

        # Priority 8d: Context-triggered Insurance Policy / Contract Numbers
        if self.valves.detect_insurance_policy_number:
            for m in INSURANCE_POLICY_PATTERN.finditer(text):
                policy_val = m.group("policy")
                if sum(c.isdigit() for c in policy_val) >= 3:
                    p_start, p_end = m.span("policy")
                    spans.append(
                        MatchSpan(p_start, p_end, "INSURANCE_POLICY", policy_val, 9)
                    )

        # Priority 8e: DACH Vehicle License Plates (DE, AT, CH)
        if self.valves.detect_license_plate:
            for m in DE_LICENSE_PLATE_PATTERN.finditer(text):
                if m.group("district") not in NON_PLATE_PREFIXES:
                    spans.append(
                        MatchSpan(m.start(), m.end(), "LICENSE_PLATE", m.group(0), 9)
                    )
            for m in AT_LICENSE_PLATE_PATTERN.finditer(text):
                district = m.group("district")
                if (
                    district in AUSTRIAN_PLATE_DISTRICTS
                    and district not in NON_PLATE_PREFIXES
                ):
                    spans.append(
                        MatchSpan(m.start(), m.end(), "LICENSE_PLATE", m.group(0), 9)
                    )
            for m in CH_LICENSE_PLATE_PATTERN.finditer(text):
                spans.append(
                    MatchSpan(m.start(), m.end(), "LICENSE_PLATE", m.group(0), 9)
                )

        # Priority 8f: Context-triggered German ID Card / Passport Numbers
        if self.valves.detect_german_id_document:
            for m in GERMAN_ID_DOC_PATTERN.finditer(text):
                doc_val = m.group("doc_id")
                if sum(c.isdigit() for c in doc_val) >= 2:
                    d_start, d_end = m.span("doc_id")
                    spans.append(MatchSpan(d_start, d_end, "ID_DOCUMENT", doc_val, 9))

        # Priority 8g: Vehicle Identification Numbers (VIN / FIN)
        if self.valves.detect_vin:
            for m in VIN_CONTEXT_PATTERN.finditer(text):
                vin_val = m.group("vin")
                if not vin_val.isdigit() and not vin_val.isalpha():
                    v_start, v_end = m.span("vin")
                    spans.append(MatchSpan(v_start, v_end, "VIN", vin_val, 9))
            for m in VIN_STANDALONE_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_iso_vin(val):
                    spans.append(MatchSpan(m.start(), m.end(), "VIN", val, 9))

        # Priority 9: URLs (optional)
        if self.valves.detect_urls:
            for m in URL_PATTERN.finditer(text):
                spans.append(MatchSpan(m.start(), m.end(), "URL", m.group(0), 9))

        # Priority 10: IP Addresses (IPv4 & IPv6)
        if self.valves.detect_ip_address:
            for m in IPV4_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_ip(val):
                    spans.append(MatchSpan(m.start(), m.end(), "IP_ADDRESS", val, 10))
            for m in IPV6_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_ip(val):
                    spans.append(MatchSpan(m.start(), m.end(), "IP_ADDRESS", val, 10))

        # Priority 11: Context-triggered Date of Birth (optional)
        if self.valves.detect_date_of_birth:
            for m in DOB_PATTERN.finditer(text):
                dob_start, dob_end = m.span("dob")
                spans.append(
                    MatchSpan(dob_start, dob_end, "DATE_OF_BIRTH", m.group("dob"), 11)
                )

        # Priority 12: DACH Street Address heuristic (optional)
        if self.valves.detect_german_address:
            for m in GERMAN_ADDRESS_PATTERN.finditer(text):
                spans.append(MatchSpan(m.start(), m.end(), "ADDRESS", m.group(0), 12))

        # Priority 13: Phone Numbers
        if self.valves.detect_phone:
            for m in PHONE_PATTERN.finditer(text):
                val = m.group(0)
                if is_valid_phone(val):
                    spans.append(MatchSpan(m.start(), m.end(), "PHONE", val, 13))

        return spans

    def _call_presidio_sync(self, text: str) -> List[MatchSpan]:
        url = (self.valves.presidio_analyzer_url or "").strip()
        if not url:
            if not self.valves.presidio_fail_open:
                raise RuntimeError(
                    "Presidio engine selected, but presidio_analyzer_url is not configured."
                )
            return []

        entities = [e.upper() for e in self._split_terms(self.valves.presidio_entities)]
        payload: Dict[str, Any] = {
            "text": text,
            "language": self.valves.presidio_language or "de",
            "score_threshold": self.valves.presidio_score_threshold,
        }
        if entities:
            payload["entities"] = entities

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                req, timeout=self.valves.presidio_timeout_seconds
            ) as resp:
                raw_body = resp.read().decode("utf-8")
                results = json.loads(raw_body)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            logger.warning("Presidio Analyzer request failed: %s", type(exc).__name__)
            if not self.valves.presidio_fail_open:
                raise RuntimeError(
                    "GDPR PII Filter blocked request because Presidio Analyzer is unreachable."
                ) from exc
            return []

        spans: List[MatchSpan] = []
        if isinstance(results, list):
            for item in results:
                if not isinstance(item, dict):
                    continue
                start = item.get("start")
                end = item.get("end")
                entity_type = item.get("entity_type")
                score = item.get("score", 1.0)
                if (
                    isinstance(start, int)
                    and isinstance(end, int)
                    and 0 <= start < end <= len(text)
                    and isinstance(entity_type, str)
                    and score >= self.valves.presidio_score_threshold
                ):
                    spans.append(
                        MatchSpan(
                            start=start,
                            end=end,
                            entity_type=entity_type.upper(),
                            value=text[start:end],
                            priority=20,
                        )
                    )
        return spans

    @staticmethod
    def _resolve_overlaps(spans: List[MatchSpan]) -> List[MatchSpan]:
        """Resolve overlapping spans deterministically (earlier start, longer span, higher priority)."""
        if not spans:
            return []
        ordered = sorted(
            spans,
            key=lambda s: (s.start, -(s.end - s.start), s.priority),
        )
        resolved: List[MatchSpan] = []
        last_end = -1
        for span in ordered:
            if span.start >= last_end:
                resolved.append(span)
                last_end = span.end
        return resolved

    async def _anonymize_text(
        self,
        text: str,
        vault: SessionVault,
        allowlist: Set[str],
        extra_denylist: List[str],
    ) -> Tuple[str, Counter[str]]:
        if not text:
            return text, Counter()

        candidates: List[MatchSpan] = []
        if self.valves.engine in ("regex", "hybrid"):
            candidates.extend(self._detect_regex_spans(text, extra_denylist))

        if self.valves.engine in ("presidio", "hybrid"):
            presidio_spans = await asyncio.to_thread(self._call_presidio_sync, text)
            candidates.extend(presidio_spans)

        # Exclude allowlisted values and existing active placeholders
        existing_placeholders = set(vault.placeholder_to_value.keys())
        filtered: List[MatchSpan] = []
        for span in candidates:
            if span.value in existing_placeholders:
                continue
            if self._is_allowlisted(span.value, allowlist):
                continue
            filtered.append(span)

        resolved = self._resolve_overlaps(filtered)
        if not resolved:
            return text, Counter()

        counts: Counter[str] = Counter()
        for span in resolved:
            counts[span.entity_type] += 1

        if self.valves.mode in ("audit_only", "block"):
            return text, counts

        out_parts: List[str] = []
        cursor = 0
        for span in resolved:
            out_parts.append(text[cursor : span.start])
            if self.valves.mode == "pseudonymize":
                replacement = vault.get_or_create_placeholder(
                    entity_type=span.entity_type,
                    raw_value=span.value,
                    template=self.valves.placeholder_template,
                )
            else:  # redact
                try:
                    replacement = self.valves.redaction_mask.format(
                        entity=span.entity_type
                    )
                except Exception:
                    replacement = f"[REDACTED:{span.entity_type}]"
            out_parts.append(replacement)
            cursor = span.end
        out_parts.append(text[cursor:])
        return "".join(out_parts), counts

    async def _emit_status(
        self,
        emitter: Optional[Callable[[dict], Awaitable[None]]],
        description: str,
        done: bool = True,
    ) -> None:
        if emitter is None:
            return
        try:
            await emitter(
                {
                    "type": "status",
                    "data": {
                        "description": description,
                        "done": done,
                    },
                }
            )
        except Exception:
            logger.debug("Failed to emit status notification.", exc_info=True)

    def _format_status_message(self, counts: Counter[str]) -> str:
        total = sum(counts.values())
        summary = ", ".join(f"{k}×{v}" for k, v in sorted(counts.items()))
        if self.valves.status_language == "de":
            if self.valves.mode == "audit_only":
                return f"DSGVO-Audit: {total} sensible Angabe(n) erkannt ({summary})"
            if self.valves.mode == "block":
                return f"DSGVO-Filter: Anfrage blockiert ({summary})"
            if self.valves.mode == "redact":
                return f"DSGVO-Filter: {total} sensible Angabe(n) geschwärzt ({summary})"
            return f"DSGVO-Filter: {total} sensible Angabe(n) anonymisiert ({summary})"
        else:
            if self.valves.mode == "audit_only":
                return f"GDPR Audit: {total} sensitive item(s) detected ({summary})"
            if self.valves.mode == "block":
                return f"GDPR Filter: Request blocked ({summary})"
            if self.valves.mode == "redact":
                return f"GDPR Filter: {total} sensitive item(s) redacted ({summary})"
            return f"GDPR Filter: {total} sensitive item(s) anonymized ({summary})"

    def _format_block_error(self, counts: Counter[str]) -> str:
        entity_list = ", ".join(sorted(counts.keys()))
        if self.valves.status_language == "de":
            return (
                f"Anfrage durch DSGVO-PII-Filter blockiert: Sensible Daten erkannt ({entity_list}). "
                "Bitte entferne personenbezogene Daten oder wechsle auf ein lokales Modell."
            )
        return (
            f"Request blocked by GDPR PII Filter: Sensitive data detected ({entity_list}). "
            "Please remove personal data or switch to a local model."
        )

    def _inject_system_hint(self, messages: List[dict]) -> None:
        hint = (self.valves.system_instruction_text or "").strip()
        if not hint:
            return
        for msg in messages:
            if msg.get("role") == "system" and isinstance(msg.get("content"), str):
                if hint not in msg["content"]:
                    msg["content"] = f"{msg['content']}\n\n{hint}"
                return
        messages.insert(0, {"role": "system", "content": hint})

    def _select_message_indices(self, messages: List[dict]) -> List[int]:
        if not messages:
            return []
        if self.valves.scope == "last_user_message":
            for idx in range(len(messages) - 1, -1, -1):
                if messages[idx].get("role") == "user":
                    return [idx]
            return []
        if self.valves.scope == "all_user_messages":
            return [i for i, m in enumerate(messages) if m.get("role") == "user"]
        return list(range(len(messages)))

    # -----------------------------------------------------------------------
    # Open WebUI Lifecycle Hooks: inlet, stream, outlet
    # -----------------------------------------------------------------------

    async def inlet(
        self,
        body: dict,
        __user__: Optional[dict] = None,
        __event_emitter__: Optional[Callable[[dict], Awaitable[None]]] = None,
        __metadata__: Optional[dict] = None,
    ) -> dict:
        user_valves = self._extract_user_valves(__user__)
        if not self._is_enabled_for_user(__user__, user_valves):
            return body

        model_id = str(body.get("model", ""))
        if not self._should_process_model(model_id):
            return body

        messages = body.get("messages")
        if not isinstance(messages, list) or not messages:
            return body

        user_key = self._get_user_key(__user__)
        session_key = self._get_session_key(body, __metadata__, __user__)
        vault = self.vault_store.get_or_create(
            session_key=session_key,
            user_key=user_key,
            ttl_seconds=self.valves.mapping_ttl_seconds,
            max_sessions=self.valves.max_cached_sessions,
        )
        # Reset any leftover stream buffer at the start of a new turn
        vault.stream_buffer = ""

        allowlist = {t.lower() for t in self._split_terms(self.valves.allowlist_terms)}
        extra_denylist = (
            self._split_terms(user_valves.extra_denylist_terms)
            if user_valves is not None
            else []
        )

        total_counts: Counter[str] = Counter()
        indices = self._select_message_indices(messages)

        for idx in indices:
            msg = messages[idx]
            content = msg.get("content")
            if isinstance(content, str):
                new_text, counts = await self._anonymize_text(
                    content, vault, allowlist, extra_denylist
                )
                total_counts.update(counts)
                if self.valves.mode in ("pseudonymize", "redact"):
                    msg["content"] = new_text
            elif isinstance(content, list):
                # Multimodal OpenAI format: [{"type": "text", "text": "..."}, {"type": "image_url", ...}]
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        part_text = part.get("text")
                        if isinstance(part_text, str):
                            new_text, counts = await self._anonymize_text(
                                part_text, vault, allowlist, extra_denylist
                            )
                            total_counts.update(counts)
                            if self.valves.mode in ("pseudonymize", "redact"):
                                part["text"] = new_text

        if total_counts:
            if self.valves.audit_log_enabled:
                logger.info(
                    "GDPR PII Filter [%s] model=%s entities=%s",
                    self.valves.mode,
                    model_id or "unknown",
                    dict(total_counts),
                )

            if self._should_show_status(user_valves):
                await self._emit_status(
                    __event_emitter__, self._format_status_message(total_counts)
                )

            if self.valves.mode == "block":
                raise ValueError(self._format_block_error(total_counts))

            if (
                self.valves.mode == "pseudonymize"
                and self.valves.inject_system_instruction
                and vault.placeholder_to_value
            ):
                self._inject_system_hint(messages)

        return body

    def stream(
        self,
        event: dict,
        __user__: Optional[dict] = None,
        __metadata__: Optional[dict] = None,
    ) -> dict:
        if not self.valves.enabled or not self.valves.restore_in_stream:
            return event
        if self.valves.mode != "pseudonymize":
            return event

        user_valves = self._extract_user_valves(__user__)
        if not self._is_enabled_for_user(__user__, user_valves):
            return event
        if not self._should_restore_outlet(user_valves):
            return event

        user_key = self._get_user_key(__user__)
        session_key = (
            self._get_session_key(None, __metadata__, __user__)
            if __metadata__
            else None
        )
        vault = self.vault_store.get(
            session_key=session_key,
            user_key=user_key,
            ttl_seconds=self.valves.mapping_ttl_seconds,
            max_sessions=self.valves.max_cached_sessions,
        )
        if vault is None or not vault.placeholder_to_value:
            return event

        choices = event.get("choices")
        if not isinstance(choices, list) or not choices:
            return event

        choice = choices[0]
        if not isinstance(choice, dict):
            return event

        delta = choice.get("delta")
        finish_reason = choice.get("finish_reason")

        if isinstance(delta, dict) and isinstance(delta.get("content"), str):
            delta["content"] = vault.consume_stream_chunk(
                delta["content"], flush=bool(finish_reason)
            )
        elif finish_reason and vault.stream_buffer:
            flushed = vault.consume_stream_chunk("", flush=True)
            if flushed:
                if not isinstance(delta, dict):
                    choice["delta"] = {"content": flushed}
                else:
                    delta["content"] = flushed

        return event

    async def outlet(
        self,
        body: dict,
        __user__: Optional[dict] = None,
        __event_emitter__: Optional[Callable[[dict], Awaitable[None]]] = None,
        __metadata__: Optional[dict] = None,
    ) -> dict:
        user_valves = self._extract_user_valves(__user__)
        if not self._is_enabled_for_user(__user__, user_valves):
            return body
        if not self._should_restore_outlet(user_valves):
            return body

        user_key = self._get_user_key(__user__)
        session_key = self._get_session_key(body, __metadata__, __user__)
        vault = self.vault_store.get(
            session_key=session_key,
            user_key=user_key,
            ttl_seconds=self.valves.mapping_ttl_seconds,
            max_sessions=self.valves.max_cached_sessions,
        )
        if vault is None or not vault.placeholder_to_value:
            return body

        # Clear any leftover streaming buffer
        vault.stream_buffer = ""

        messages = body.get("messages")
        if not isinstance(messages, list):
            return body

        for msg in reversed(messages):
            if msg.get("role") == "assistant":
                content = msg.get("content")
                if isinstance(content, str):
                    msg["content"] = vault.restore_text(content)
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict) and isinstance(part.get("text"), str):
                            part["text"] = vault.restore_text(part["text"])
                break

        return body
