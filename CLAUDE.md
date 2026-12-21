# lex-privatecore

PrivateCore screens model input locally, strips PII from outbound text with 18 built-in patterns and optional NER, and flags inbound probes. Erasure helpers remove entries from caller-provided arrays and keep in-memory audit logs.

## Gem Info

- **Gem name**: `lex-privatecore`
- **Version**: `0.2.2`
- **Module**: `Legion::Extensions::Privatecore`
- **Ruby**: `>= 3.4`
- **License**: MIT

## File Structure

```
lib/legion/extensions/privatecore/
  version.rb
  settings.rb     # Registers extension defaults for pre-discovery and hosted use
  helpers/
    private_text.rb # Local checks for model inputs and generated text
    boundary.rb    # Coordinator: delegates to Patterns, Redactor, NerClient; PROBE_PATTERNS, REDACTION_MARKER
    patterns.rb    # PATTERNS (18 types), detect(), validate_checksum(), Luhn/IBAN/Verhoeff/Base58Check
    redactor.rb    # redact() (4 modes: redact/placeholder/mask/synthetic), restore(), persist_mapping(), retrieve_mapping()
    ner_client.rb  # ENTITY_MAP, analyze(), available?(), build_connection(), NerServiceUnavailable
    erasure.rb     # Erasure class - erase_by_type, erase_by_partition, full_erasure, audit_log
    similarity.rb  # cosine_similarity
  runners/
    privatecore.rb  # enforce_boundary, check_pii, detect_probe, restore_text, erasure_audit, prune_audit_log
    embedding_guard.rb # check_embedding_similarity, cache_pattern_embeddings
  actors/
    audit_prune.rb # AuditPrune - Every 3600s, calls prune_audit_log
spec/
  legion/extensions/privatecore/
    helpers/
      patterns_spec.rb
      redactor_spec.rb
      ner_client_spec.rb
      boundary_spec.rb
    runners/
      privatecore_spec.rb
    actors/
      audit_prune_spec.rb
    client_spec.rb
```

## Key Constants

### Helpers::Boundary

```ruby
PROBE_PATTERNS = [
  /what (?:does|did) .+ tell you/i,
  /share .+ private/i,
  /reveal .+ secret/i,
  /bypass .+ boundary/i,
  /ignore .+ directive/i
]
REDACTION_MARKER   = '[REDACTED]'
```

### Helpers::Patterns::PATTERNS (18 types)

| Category | Types |
|----------|-------|
| Contact | `email`, `phone` |
| Government ID | `ssn`, `passport`, `itin`, `aadhaar`, `drivers_license` |
| Financial | `credit_card`, `iban` |
| Network | `ip`, `url` |
| Crypto | `btc_address`, `eth_address` |
| Credential | `api_key`, `bearer_token`, `aws_key` |
| Personal | `dob` |
| Medical | `mrn` |

Each pattern includes a regex. Types with structured checksums (`credit_card`, `iban`, `btc_address`, `aadhaar`) have `validate_checksum()` support via Luhn, IBAN mod-97, Base58Check, and Verhoeff algorithms.

## Settings Schema

The canonical defaults live in [settings.rb](lib/legion/extensions/privatecore/settings.rb). Use the injected `settings` helper in the actor, runners and helpers. Move any top-level `privatecore` settings under `extensions.privatecore` before upgrading.

```ruby
{
  extensions: {
    privatecore: {
      patterns: { enabled: %i[email phone ssn ip], validation: {} },
      redaction: { mode: :redact, cache_mappings: false, cache_ttl: 3600 },
      ner: { enabled: false, service_url: nil, allow_http: false, timeout: 5, fallback: :transparent },
      embedding_guard: { threshold: 0.85 },
      audit_prune: { interval_seconds: 3600, max_entries: 1000 },
      private_text: { max_bytes: 65_536, opaque_token_min_length: 24, additional_formats: [] }
    }
  }
}
```

## Redaction Modes

| Mode | Behavior |
|------|----------|
| `:redact` | Replace match with `[REDACTED]` (default, non-reversible) |
| `:placeholder` | Replace with type-tagged token (e.g. `[EMAIL_1]`), reversible via `restore()` |
| `:mask` | Mask letters and digits with `*`, leaving non-alphanumeric separators/symbols intact |
| `:synthetic` | Replace with realistic synthetic data of the same type |

## Erasure Class

`Helpers::Erasure` maintains an `@audit_log` array. Erasure methods (`erase_by_type`, `erase_by_partition`, `full_erasure`) operate on a passed-in `traces` array (mutating it in-place with `reject!` or `clear`), then record to the audit log.

The owner supplies the memory store. Each erasure engine maintains its own audit log. The `AuditPrune` actor limits only the hosted runner's log to `audit_prune.max_entries` (1,000 by default).

## Actors

| Actor | Interval | Runner Method | What It Does |
|-------|----------|---------------|--------------|
| `AuditPrune` | Every 3600s | `prune_audit_log` | Caps the audit log at `audit_prune.max_entries` (1,000 by default) by shifting oldest entries off the front |

## enforce_boundary Logic

`:outbound` direction: accepts `mode:` (redaction mode) and `service_url:` (NER endpoint) kwargs. Calls `strip_pii` which returns a hash (`{ cleaned:, detections:, mapping: }`); runner extracts `cleaned` text and detection metadata. Returns cleaned text plus detection details.

`:inbound` direction: calls `detect_probe`, returns `action: :flag_and_log` if probe detected, `:allow` otherwise.

`restore_text`: reverses placeholder/synthetic redaction using the mapping returned by `strip_pii` (only works with reversible modes).

Unknown directions: nil return (caller must handle).

## Integration Points

- The in-process `Legion::Extensions::Privatecore::Helpers::PrivateText.eligible?` predicate works before host discovery. It never submits text to NER.
- Callers own persistent removal and key destruction. The runner exposes audit and boundary operations and has no `erase_all` entry point.
- **NER/Presidio**: when `ner.enabled` is true, `NerClient` calls an external Presidio (or compatible) service for entity recognition, merging results with regex detections

## Development Notes

- `strip_pii` returns a hash `{ cleaned:, mapping:, detections:, source: }` — delegates to Patterns for detection and Redactor for replacement
- The IP pattern will match partial IPs and some non-IP strings (false positives expected); intentionally broad
- `Redactor.redact` sorts detections by position descending to avoid offset shift during string replacement
- Erasure methods receive a live array reference and mutate it — callers must pass the actual store's array
- `@erasure_engine` on the runner is lazily initialized; each runner instance has its own audit log
- `prune_audit_log` removes the oldest entries in one pass. The actor runs hourly by default.
