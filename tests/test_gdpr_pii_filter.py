from __future__ import annotations

import asyncio
import io
import json
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

# Allow direct import of single-file Open WebUI filter without package install
FILTERS_DIR = Path(__file__).resolve().parent.parent / "filters"
sys.path.insert(0, str(FILTERS_DIR))

from gdpr_pii_filter import (
    Filter,
    is_valid_austrian_svnr,
    is_valid_credit_card,
    is_valid_german_kvnr,
    is_valid_german_svnr,
    is_valid_german_tax_id,
    is_valid_iban,
    is_valid_ip,
    is_valid_iso_vin,
    is_valid_phone,
    is_valid_swiss_ahv,
)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# 1. Algorithmic Validators
# ---------------------------------------------------------------------------


class TestValidators:
    def test_iban_valid_and_invalid(self):
        assert is_valid_iban("DE89 3704 0044 0532 0130 00") is True
        assert is_valid_iban("DE89370400440532013000") is True
        assert is_valid_iban("AT61 1904 3002 3457 3201") is True
        assert is_valid_iban("CH93 0076 2011 6238 5295 7") is True
        # Bad checksum
        assert is_valid_iban("DE89 3704 0044 0532 0130 01") is False
        # Wrong country length for DE
        assert is_valid_iban("DE89 3704 0044 0532 0130") is False

    def test_credit_card_luhn_and_prefix(self):
        # Standard Visa / Mastercard / Amex test numbers
        assert is_valid_credit_card("4111 1111 1111 1111") is True
        assert is_valid_credit_card("5500-0000-0000-0004") is True
        assert is_valid_credit_card("3782 822463 10005") is True
        # Fails Luhn
        assert is_valid_credit_card("4111 1111 1111 1112") is False
        # Repeated digits rejected
        assert is_valid_credit_card("0000 0000 0000 0000") is False
        # Non-card prefix (e.g. random 16-digit internal ID starting with 9)
        assert is_valid_credit_card("9111 1111 1111 1118", strict=True) is False

    def test_german_tax_id_mod_11_10(self):
        assert is_valid_german_tax_id("86095742719") is True
        assert is_valid_german_tax_id("86 095 742 719") is True
        assert is_valid_german_tax_id("47036892816") is True
        # Wrong check digit
        assert is_valid_german_tax_id("86095742718") is False
        # Leading zero invalid
        assert is_valid_german_tax_id("06095742719") is False
        # Invalid digit frequency
        assert is_valid_german_tax_id("11111111111") is False

    def test_ip_and_phone_validators(self):
        assert is_valid_ip("192.168.10.42") is True
        assert is_valid_ip("2001:0db8:85a3:0000:0000:8a2e:0370:7334") is True
        assert is_valid_ip("999.168.1.1") is False

        assert is_valid_phone("+49 170 1234567") is True
        assert is_valid_phone("030 / 12345678") is True
        assert is_valid_phone("01.05.2024") is False
        assert is_valid_phone("12345") is False

    def test_dach_insurance_and_vin_validators(self):
        # German RVNR / SVNR (§ 2 VKVV)
        assert is_valid_german_svnr("15070649C103") is True
        assert is_valid_german_svnr("15 070649 C 10 3") is True
        assert is_valid_german_svnr("65170839J003") is True
        assert is_valid_german_svnr("15070649C104") is False
        assert is_valid_german_svnr("00070649C103") is False

        # Austrian SVNR (Mod-11)
        assert is_valid_austrian_svnr("1237 010180") is True
        assert is_valid_austrian_svnr("1238 010180") is False

        # Swiss AHV-13 (EAN-13)
        assert is_valid_swiss_ahv("756.9217.0769.85") is True
        assert is_valid_swiss_ahv("756.9217.0769.86") is False

        # German KVNR / eGK (§ 290 SGB V)
        assert is_valid_german_kvnr("A123456780") is True
        assert is_valid_german_kvnr("M987654323") is True
        assert is_valid_german_kvnr("A123456781") is False

        # ISO 3779 VIN check digit
        assert is_valid_iso_vin("1M8GDM9AXKP042788") is True
        assert is_valid_iso_vin("1M8GDM9A9KP042788") is False


# ---------------------------------------------------------------------------
# 2. Core Inlet / Outlet Pseudonymization Roundtrip
# ---------------------------------------------------------------------------


class TestPseudonymizationRoundtrip:
    def test_inlet_and_outlet_roundtrip(self):
        f = Filter()
        emitted = []

        async def emitter(evt):
            emitted.append(evt)

        user = {"id": "u1", "role": "user"}
        meta = {"chat_id": "chat-1"}
        body = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Bitte kontaktiere max.mustermann@firma.de unter +49 170 1234567. "
                        "IBAN: DE89 3704 0044 0532 0130 00, Steuer-ID 86095742719, "
                        "USt-IdNr DE123456789, Server 192.168.1.50, Key sk-proj-abcdefghijklmnopqrstuvwxyz1234."
                    ),
                }
            ],
        }

        out_body = run(f.inlet(body, __user__=user, __event_emitter__=emitter, __metadata__=meta))

        # System instruction injected at index 0
        assert out_body["messages"][0]["role"] == "system"
        sanitized = out_body["messages"][1]["content"]

        assert "max.mustermann@firma.de" not in sanitized
        assert "+49 170 1234567" not in sanitized
        assert "DE89 3704 0044 0532 0130 00" not in sanitized
        assert "86095742719" not in sanitized
        assert "DE123456789" not in sanitized
        assert "192.168.1.50" not in sanitized
        assert "sk-proj-abcdefghijklmnopqrstuvwxyz1234" not in sanitized

        assert "[EMAIL_1]" in sanitized
        assert "[PHONE_1]" in sanitized
        assert "[IBAN_1]" in sanitized
        assert "[TAX_ID_1]" in sanitized
        assert "[VAT_ID_1]" in sanitized
        assert "[IP_ADDRESS_1]" in sanitized
        assert "[SECRET_1]" in sanitized

        # Status notification emitted in German by default
        assert len(emitted) == 1
        assert "DSGVO-Filter" in emitted[0]["data"]["description"]

        # Simulate assistant reply referencing placeholders
        reply_body = {
            "model": "gpt-4o",
            "messages": [
                *out_body["messages"],
                {
                    "role": "assistant",
                    "content": "Ich sende die Bestätigung an [EMAIL_1] für IBAN [IBAN_1].",
                },
            ],
        }
        restored_body = run(f.outlet(reply_body, __user__=user, __metadata__=meta))
        assistant_text = restored_body["messages"][-1]["content"]
        assert "max.mustermann@firma.de" in assistant_text
        assert "DE89 3704 0044 0532 0130 00" in assistant_text

    def test_austrian_iban_followed_by_currency_keeps_currency(self):
        f = Filter()
        body = {
            "model": "claude-3-7-sonnet",
            "messages": [
                {"role": "user", "content": "Überweise auf AT61 1904 3002 3457 3201 EUR bitte."}
            ],
        }
        out_body = run(f.inlet(body, __user__={"id": "u1"}, __metadata__={"chat_id": "c-at"}))
        sanitized = out_body["messages"][-1]["content"]
        assert "[IBAN_1] EUR bitte." in sanitized

    def test_consistent_placeholder_across_turns(self):
        f = Filter()
        user = {"id": "u1"}
        meta = {"chat_id": "multi-turn"}

        body1 = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Mail: anna@beispiel.de"}],
        }
        run(f.inlet(body1, __user__=user, __metadata__=meta))
        assert "[EMAIL_1]" in body1["messages"][-1]["content"]

        body2 = {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Mail: anna@beispiel.de"},
                {"role": "assistant", "content": "Verstanden."},
                {"role": "user", "content": "Nochmal anna@beispiel.de und bernd@beispiel.de"},
            ],
        }
        run(f.inlet(body2, __user__=user, __metadata__=meta))
        latest = body2["messages"][-1]["content"]
        assert "Nochmal [EMAIL_1] und [EMAIL_2]" == latest


# ---------------------------------------------------------------------------
# 3. Live Streaming De-Anonymization
# ---------------------------------------------------------------------------


class TestStreamingRestoration:
    def test_split_placeholder_across_chunks(self):
        f = Filter()
        user = {"id": "u-stream"}
        meta = {"chat_id": "chat-stream"}
        body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "IBAN: DE89 3704 0044 0532 0130 00"}],
        }
        run(f.inlet(body, __user__=user, __metadata__=meta))

        chunks = [
            "Deine IBAN ",
            "lautet [IB",
            "AN_",
            "1]. Array[0] ",
            "endet mit [",
        ]
        output = []
        for idx, text in enumerate(chunks):
            is_last = idx == len(chunks) - 1
            evt = {
                "choices": [
                    {
                        "delta": {"content": text},
                        "finish_reason": "stop" if is_last else None,
                    }
                ]
            }
            processed = f.stream(evt, __user__=user, __metadata__=meta)
            output.append(processed["choices"][0]["delta"]["content"])

        full_text = "".join(output)
        assert full_text == "Deine IBAN lautet DE89 3704 0044 0532 0130 00. Array[0] endet mit ["


# ---------------------------------------------------------------------------
# 4. Modes, Configurability & Routing
# ---------------------------------------------------------------------------


class TestModesAndConfiguration:
    def test_redact_mode_is_irreversible(self):
        f = Filter()
        f.valves.mode = "redact"
        f.valves.redaction_mask = "<MASKED:{entity}>"

        body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Kontakt: test@firma.de"}],
        }
        run(f.inlet(body, __user__={"id": "u1"}, __metadata__={"chat_id": "c-red"}))
        assert body["messages"][-1]["content"] == "Kontakt: <MASKED:EMAIL>"

        # Outlet does not restore in redact mode
        reply = {
            "model": "gpt-4o",
            "messages": [{"role": "assistant", "content": "Gesendet an <MASKED:EMAIL>"}],
        }
        run(f.outlet(reply, __user__={"id": "u1"}, __metadata__={"chat_id": "c-red"}))
        assert reply["messages"][-1]["content"] == "Gesendet an <MASKED:EMAIL>"

    def test_block_mode_raises_without_leaking_pii(self):
        f = Filter()
        f.valves.mode = "block"
        f.valves.status_language = "en"

        body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Secret email: ceo@company.de"}],
        }
        with pytest.raises(ValueError) as exc_info:
            run(f.inlet(body, __user__={"id": "u1"}))

        err_msg = str(exc_info.value)
        assert "EMAIL" in err_msg
        assert "ceo@company.de" not in err_msg

    def test_audit_only_does_not_modify_text(self):
        f = Filter()
        f.valves.mode = "audit_only"
        body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Email: audit@firma.de"}],
        }
        run(f.inlet(body, __user__={"id": "u1"}))
        assert body["messages"][0]["content"] == "Email: audit@firma.de"

    def test_custom_regex_denylist_and_allowlist(self):
        f = Filter()
        f.valves.custom_regex_rules_json = json.dumps({"CUSTOMER_ID": r"KD-\d{6}"})
        f.valves.custom_denylist_terms = "Projekt Phoenix, Acme GmbH"
        f.valves.allowlist_terms = "127.0.0.1, public@firma.de"
        f.valves.inject_system_instruction = False

        user = {
            "id": "u-custom",
            "valves": {"extra_denylist_terms": "Herr Müller"},
        }
        body = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Kunde KD-123456 (Acme GmbH) / Herr Müller nutzt Projekt Phoenix. "
                        "Öffentlich: public@firma.de auf 127.0.0.1, privat: privat@firma.de."
                    ),
                }
            ],
        }
        run(f.inlet(body, __user__=user, __metadata__={"chat_id": "c-custom"}))
        text = body["messages"][0]["content"]

        assert "[CUSTOMER_ID_1]" in text
        assert "Acme GmbH" not in text
        assert "Projekt Phoenix" not in text
        assert "Herr Müller" not in text
        assert "privat@firma.de" not in text
        # Allowlisted terms remain untouched
        assert "public@firma.de" in text
        assert "127.0.0.1" in text

    def test_model_routing_bypass_and_only_models(self):
        f = Filter()
        f.valves.bypass_models = "ollama/, llama3"
        f.valves.inject_system_instruction = False

        local_body = {
            "model": "ollama/llama3.3:70b",
            "messages": [{"role": "user", "content": "Mail: local@firma.de"}],
        }
        run(f.inlet(local_body, __user__={"id": "u1"}))
        assert local_body["messages"][0]["content"] == "Mail: local@firma.de"

        cloud_body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Mail: cloud@firma.de"}],
        }
        run(f.inlet(cloud_body, __user__={"id": "u1"}))
        assert cloud_body["messages"][0]["content"] == "Mail: [EMAIL_1]"

        # Test only_models restriction
        f.valves.bypass_models = ""
        f.valves.only_models = "claude-"
        other_body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Mail: skip@firma.de"}],
        }
        run(f.inlet(other_body, __user__={"id": "u1"}))
        assert other_body["messages"][0]["content"] == "Mail: skip@firma.de"

    def test_optional_dob_address_and_urls(self):
        f = Filter()
        f.valves.detect_date_of_birth = True
        f.valves.detect_german_address = True
        f.valves.detect_urls = True
        f.valves.inject_system_instruction = False

        body = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Geburtsdatum: 14.07.1988, wohnhaft Berliner Straße 45, 80331 München. "
                        "Portal: https://intern.firma.de/vertrag/42"
                    ),
                }
            ],
        }
        run(f.inlet(body, __user__={"id": "u1"}))
        text = body["messages"][0]["content"]
        assert "[DATE_OF_BIRTH_1]" in text
        assert "[ADDRESS_1]" in text
        assert "[URL_1]" in text
        assert "14.07.1988" not in text
        assert "Berliner Straße 45, 80331 München" not in text

    def test_dach_insurance_license_plates_and_ids(self):
        f = Filter()
        f.valves.detect_german_id_document = True
        f.valves.detect_vin = True
        f.valves.inject_system_instruction = False

        user = {"id": "u-dach"}
        meta = {"chat_id": "chat-dach"}
        body = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "RVNR 15 070649 C 10 3, AT-SVNR 1237 010180, AHV 756.9217.0769.85, "
                        "KVNR A123456780, Versicherungsnummer: VNR-45/987654-2. "
                        "Fahrzeuge: B-AB 1234, M-XY 99E, W-12345 A, ZH 123456. "
                        "Personalausweisnummer: L01X00T47, FIN: WVWZZZ1JZXW000001, "
                        "ISO-VIN 1M8GDM9AXKP042788. "
                        "Kein Kennzeichen: DIN-EN 1234, UTF-8, ISO-9001, GPT-4."
                    ),
                }
            ],
        }
        run(f.inlet(body, __user__=user, __metadata__=meta))
        text = body["messages"][0]["content"]

        # Insurance & social security numbers anonymized
        assert "15 070649 C 10 3" not in text
        assert "1237 010180" not in text
        assert "756.9217.0769.85" not in text
        assert "A123456780" not in text
        assert "VNR-45/987654-2" not in text
        assert "[SOCIAL_SECURITY_1]" in text
        assert "[SOCIAL_SECURITY_2]" in text
        assert "[SOCIAL_SECURITY_3]" in text
        assert "[HEALTH_INSURANCE_ID_1]" in text
        assert "[INSURANCE_POLICY_1]" in text

        # DACH license plates anonymized
        assert "B-AB 1234" not in text
        assert "M-XY 99E" not in text
        assert "W-12345 A" not in text
        assert "ZH 123456" not in text
        assert "[LICENSE_PLATE_1]" in text
        assert "[LICENSE_PLATE_4]" in text

        # ID document & VIN anonymized
        assert "L01X00T47" not in text
        assert "WVWZZZ1JZXW000001" not in text
        assert "1M8GDM9AXKP042788" not in text
        assert "[ID_DOCUMENT_1]" in text
        assert "[VIN_1]" in text
        assert "[VIN_2]" in text

        # Technical identifiers preserved (no false positives)
        assert "DIN-EN 1234" in text
        assert "UTF-8" in text
        assert "ISO-9001" in text
        assert "GPT-4" in text

        # Disabling toggles individually leaves them untouched
        f2 = Filter()
        f2.valves.detect_license_plate = False
        f2.valves.detect_social_security_number = False
        f2.valves.detect_health_insurance_id = False
        f2.valves.detect_insurance_policy_number = False
        f2.valves.inject_system_instruction = False

        body2 = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": "B-AB 1234, A123456780, 15070649C103, Policennummer: POL-123456",
                }
            ],
        }
        run(f2.inlet(body2, __user__={"id": "u-off"}))
        assert (
            body2["messages"][0]["content"]
            == "B-AB 1234, A123456780, 15070649C103, Policennummer: POL-123456"
        )

    def test_multimodal_message_preserves_image_parts(self):
        f = Filter()
        f.valves.inject_system_instruction = False
        body = {
            "model": "gpt-4o",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Rechnung an kunde@firma.de"},
                        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
                    ],
                }
            ],
        }
        run(f.inlet(body, __user__={"id": "u1"}))
        parts = body["messages"][0]["content"]
        assert parts[0]["text"] == "Rechnung an [EMAIL_1]"
        assert parts[1]["image_url"]["url"] == "data:image/png;base64,AAAA"

    def test_user_overrides_respect_admin_policy(self):
        f = Filter()
        f.valves.allow_user_overrides = False
        f.valves.inject_system_instruction = False

        user_wants_off = {"id": "u2", "valves": {"enabled": False}}
        body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Mail: enforce@firma.de"}],
        }
        run(f.inlet(body, __user__=user_wants_off))
        assert body["messages"][0]["content"] == "Mail: [EMAIL_1]"

        # When admin permits overrides, user can disable filter
        f.valves.allow_user_overrides = True
        body2 = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Mail: bypass@firma.de"}],
        }
        run(f.inlet(body2, __user__=user_wants_off))
        assert body2["messages"][0]["content"] == "Mail: bypass@firma.de"


# ---------------------------------------------------------------------------
# 5. Optional Presidio Hybrid Mode & Vault Hygiene
# ---------------------------------------------------------------------------


class TestPresidioAndVaultHygiene:
    def test_presidio_hybrid_mode_combines_ner_and_regex(self):
        f = Filter()
        f.valves.engine = "hybrid"
        f.valves.presidio_analyzer_url = "http://presidio-analyzer:3000/analyze"
        f.valves.inject_system_instruction = False

        mock_response_data = json.dumps(
            [{"start": 6, "end": 19, "entity_type": "PERSON", "score": 0.85}]
        ).encode("utf-8")

        class DummyResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        body = {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Hallo Erika Brenner, deine Mail ist erika@firma.de."}
            ],
        }
        with patch("urllib.request.urlopen", return_value=DummyResp(mock_response_data)):
            run(f.inlet(body, __user__={"id": "u-p"}, __metadata__={"chat_id": "c-p"}))

        text = body["messages"][0]["content"]
        assert "[PERSON_1]" in text
        assert "[EMAIL_1]" in text
        assert "Erika Brenner" not in text
        assert "erika@firma.de" not in text

    def test_presidio_fail_closed_blocks_when_unreachable(self):
        f = Filter()
        f.valves.engine = "presidio"
        f.valves.presidio_analyzer_url = "http://unreachable.invalid/analyze"
        f.valves.presidio_fail_open = False

        body = {
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Hallo Welt"}],
        }
        with (
            patch("urllib.request.urlopen", side_effect=OSError("connection refused")),
            pytest.raises(RuntimeError),
        ):
            run(f.inlet(body, __user__={"id": "u-p"}))

    def test_vault_lru_eviction_and_ttl(self):
        f = Filter()
        f.valves.max_cached_sessions = 10
        for i in range(15):
            f.vault_store.get_or_create(
                session_key=f"u:chat-{i}",
                user_key="u",
                ttl_seconds=3600,
                max_sessions=10,
            )
        assert len(f.vault_store._vaults) == 10
        assert "u:chat-0" not in f.vault_store._vaults
        assert "u:chat-14" in f.vault_store._vaults

        # Force expiry via updated_at
        vault = f.vault_store._vaults["u:chat-14"]
        vault.updated_at = time.time() - 5000
        expired = f.vault_store.get("u:chat-14", "u", ttl_seconds=60, max_sessions=10)
        assert expired is None
