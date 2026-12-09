# Open WebUI GDPR / DSGVO PII Anonymizer Filter

A highly configurable, single-file **GDPR / DSGVO PII anonymization and live de-anonymization filter** (`inlet`, `stream`, and `outlet`) for [Open WebUI](https://github.com/open-webui/open-webui).

Designed for teams and self-hosters who use Open WebUI with cloud LLM APIs (OpenAI, Anthropic, Google, etc.) alongside local models (Ollama/vLLM) and want full control over personal data directly inside Open WebUI's **Valves** and **UserValves** settings UI.

## Key Features

- **Zero External Dependencies by Default:** Drop-in single Python file ([filters/gdpr_pii_filter.py](filters/gdpr_pii_filter.py)) that works immediately in any standard Open WebUI installation (`pydantic` is already bundled with Open WebUI).
- **Reversible Pseudonymization + Live Streaming De-Anonymization:**
  - Replaces PII with consistent per-chat placeholders (`[EMAIL_1]`, `[IBAN_1]`, `[PHONE_1]`) before sending prompts to the LLM.
  - Restores placeholders live during SSE token streaming (`stream()` hook with partial-prefix buffering, even when a placeholder is split across chunks like `[IB`, `AN_`, `1]`) and in `outlet()`.
- **Algorithmic Checksum Validation (Minimal False Positives):**
  - **IBAN (SEPA / Europe):** ISO 13616 country length & Mod-97 checksum validation.
  - **Credit Cards:** Luhn checksum + IIN/BIN prefix verification.
  - **German Steuer-ID:** Official ISO/IEC 7064 Mod 11,10 check digit & digit-frequency rules.
  - **DACH Social Security & Insurance Numbers:** German RVNR/SVNR (§ 2 VKVV checksum), Austrian SVNR (Mod-11 checksum), Swiss AHV-13 (`756.XXXX.XXXX.XX`, EAN-13 checksum), German Krankenversicherungsnummer / eGK (KVNR, § 290 SGB V checksum), plus context-aware policy numbers (`Versicherungsnummer:`, `Policennummer:`, `VSNR:`).
  - **DACH Vehicle License Plates (`Kfz-Kennzeichen`):** Germany (`B-AB 1234`, `M-XY 99E`), Austria (`W-12345 A`), and Switzerland (`ZH 123456`) with built-in exclusions for technical codes (`DIN-EN`, `ISO`, `UTF`, etc.).
  - **DACH VAT IDs (`USt-IdNr.`):** Germany (`DE...`), Austria (`ATU...`), Switzerland (`CHE-...`).
  - **IPv4 / IPv6:** Validated via Python's `ipaddress` module.
  - **Secrets & API Keys:** OpenAI, Anthropic, GitHub, AWS, Slack, Google API keys, and Bearer tokens.
  - **DACH & International Phone Numbers**, **Emails**, plus opt-in **ID Card / Passport Numbers**, **VIN / FIN**, **Date of Birth**, **DACH Postal Addresses**, and **URLs**.
- **4 Operation Modes:**
  - `pseudonymize` — reversible placeholders + automatic de-anonymization.
  - `redact` — irreversible masking (e.g. `[REDACTED:IBAN]`).
  - `block` — rejects requests containing PII with a safe error message (never leaking raw PII).
  - `audit_only` — logs entity counts & shows status badges without altering prompts.
- **Model & Role Routing:**
  - `bypass_models` (e.g. `ollama/, llama3`) to skip local self-hosted models while automatically protecting cloud API models.
  - `only_models` (e.g. `gpt-, claude-, gemini-`) to target specific providers.
- **Custom Rules, Denylist & Allowlist:**
  - Add organization-specific patterns via JSON (`custom_regex_rules_json`, e.g. customer numbers `KD-\d{6}`).
  - Admin & per-user denylists (`custom_denylist_terms`, `UserValves.extra_denylist_terms`) for client names or project codenames.
  - Value & domain-level allowlists (`allowlist_terms`).
- **Optional Microsoft Presidio Hybrid Mode:**
  - Combine fast deterministic regex/checksums with a self-hosted [Microsoft Presidio](https://github.com/microsoft/presidio) Analyzer container (`engine = "hybrid"`) for NER detection of `PERSON`, `ORGANIZATION`, and `LOCATION` in German or English.
- **Privacy-First Memory & Logging Hygiene:**
  - Bounded LRU in-memory vault with automatic TTL expiration (`mapping_ttl_seconds`, `max_cached_sessions`).
  - Audit logs record **only entity types and counts — never raw PII**.
  - Full multimodal message support (inspects text blocks while leaving base64 image payloads untouched).

## How It Works

```text
User Prompt (contains IBAN, email, Steuer-ID)
      │
      ▼
  [inlet()]  ──► Detects PII (Regex + Checksums [+ optional Presidio])
      │          Replaces with [EMAIL_1], [IBAN_1] & stores in TTL RAM Vault
      │          Optionally injects system prompt hint & UI status badge
      ▼
  Cloud LLM  ──► Sees only placeholders ([EMAIL_1], [IBAN_1]), never real PII
      │
      ▼
 [stream() / outlet()] ──► Live-restores [EMAIL_1] & [IBAN_1] back to original values
      │
      ▼
User sees seamless, unredacted answer in Open WebUI
```

## Quick Installation in Open WebUI

1. Open your Open WebUI instance as an **Admin**.
2. Go to **Admin Panel → Functions → `+` (Add Function)**.
3. Copy the entire contents of [filters/gdpr_pii_filter.py](filters/gdpr_pii_filter.py) and paste it into the editor (or upload/import the file).
4. Save and toggle **Global** (recommended, combined with `bypass_models` for local models) or attach it to specific models under **Workspace → Models**.
5. Click the **Settings (gear icon / Valves)** on the filter to customize every rule to your organization's needs.

## Configuration Reference (`Valves`)

### Core & Routing

| Valve | Default | Description |
| --- | --- | --- |
| `enabled` | `True` | Master switch for the filter. |
| `priority` | `0` | Execution order in Open WebUI (lower runs earlier). |
| `mode` | `pseudonymize` | `pseudonymize`, `redact`, `block`, or `audit_only`. |
| `engine` | `regex` | `regex` (zero-dependency), `presidio`, or `hybrid`. |
| `scope` | `all_user_messages` | `last_user_message`, `all_user_messages`, or `all_messages`. |
| `bypass_models` | `""` | Comma-separated model IDs/prefixes to skip (e.g. `ollama/, llama3`). |
| `only_models` | `""` | Optional allowlist of model IDs/prefixes to exclusively filter. |
| `bypass_admin_users` | `False` | Skip filtering for Open WebUI admins. |

### De-Anonymization & UX

| Valve | Default | Description |
| --- | --- | --- |
| `restore_in_outlet` | `True` | Restore placeholders in the final assistant response. |
| `restore_in_stream` | `True` | Live-restore placeholders across streaming token chunks. |
| `inject_system_instruction` | `True` | Instructs the LLM to preserve placeholders verbatim. |
| `placeholder_template` | `[{entity}_{index}]` | Reversible placeholder format (`{entity}`, `{index}`). |
| `redaction_mask` | `[REDACTED:{entity}]` | Irreversible mask template for `redact` mode. |
| `show_status_notifications` | `True` | Emit status badges in the Open WebUI chat UI. |
| `status_language` | `de` | UI message language: `de` (German) or `en` (English). |

### Entity Toggles & Custom Rules

| Valve | Default | Description |
| --- | --- | --- |
| `detect_email` | `True` | Email addresses |
| `detect_phone` | `True` | DACH & international phone numbers |
| `detect_iban` | `True` | European/SEPA IBANs (Mod-97 validated) |
| `detect_credit_card` | `True` | Payment cards (Luhn + IIN validated) |
| `detect_german_tax_id` | `True` | German Steuer-ID (ISO 7064 Mod 11,10 validated) |
| `detect_vat_id` | `True` | DACH VAT IDs (`DE`, `ATU`, `CHE`) |
| `detect_social_security_number` | `True` | DE RVNR/SVNR (§ 2 VKVV), AT SVNR (Mod-11), CH AHV-13 (EAN-13) |
| `detect_health_insurance_id` | `True` | German Krankenversicherungsnummer / eGK (KVNR, § 290 SGB V) |
| `detect_insurance_policy_number` | `True` | Context-triggered policy numbers (`Versicherungsnummer:`, `Policennummer:`, `VSNR:`) |
| `detect_license_plate` | `True` | DACH license plates (DE `B-AB 1234`, AT `W-12345 A`, CH `ZH 123456`) |
| `detect_german_id_document` | `False` | Context-triggered Personalausweis / Reisepass numbers |
| `detect_vin` | `False` | Vehicle Identification Numbers (FIN / VIN, context or ISO 3779) |
| `detect_ip_address` | `True` | IPv4 & IPv6 addresses |
| `detect_secrets` | `True` | API keys & Bearer tokens |
| `detect_date_of_birth` | `False` | Context-triggered DOB (`Geburtsdatum:`, `DOB:`) |
| `detect_german_address` | `False` | Heuristic DACH street + PLZ + city detection |
| `detect_urls` | `False` | HTTP/HTTPS URLs |
| `strict_checksum_validation` | `True` | Enforce Mod-97 / Luhn / Mod 11,10 / SVNR / AHV / KVNR checksums |
| `custom_regex_rules_json` | `"{}"` | JSON map of custom `{ENTITY: regex}` rules (see [examples/custom_rules_dach.json](examples/custom_rules_dach.json)) |
| `custom_denylist_terms` | `""` | Exact terms/names to always anonymize |
| `allowlist_terms` | `127.0.0.1, 0.0.0.0, ::1` | Exact values or domains to never anonymize |

### Optional Presidio Hybrid Setup

To detect free-text person names, companies, and locations alongside deterministic regex rules, run Microsoft Presidio alongside Open WebUI using [examples/docker-compose.presidio.yml](examples/docker-compose.presidio.yml) and configure:

- `engine`: `hybrid`
- `presidio_analyzer_url`: `http://presidio-analyzer:3000/analyze`
- `presidio_language`: `de` (or `en`)
- `presidio_entities`: `PERSON,LOCATION,ORGANIZATION`
- `presidio_fail_open`: `True` (fallback to regex if Presidio is down) or `False` (fail-closed)

### User-Level Settings (`UserValves`)

- `extra_denylist_terms`: Always available so individual users can protect their own client names or project titles.
- `enabled` / `restore_in_outlet`: Only take effect if the admin enables `allow_user_overrides = True`.

## Development & Testing

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install pydantic pytest
pytest -v
```

## Disclaimer

This filter is a technical privacy safeguard (data minimization / pseudonymization helper), not legal advice. Depending on your jurisdiction and use case, GDPR/DSGVO compliance also requires appropriate organizational measures, Data Processing Agreements (AVV/DPA), and reviewing whether heuristic/NER detection meets your risk profile.

## License

[MIT](LICENSE)
