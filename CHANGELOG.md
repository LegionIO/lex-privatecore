# Changelog

## [0.2.5] - 2026-12-30

### Fixed
- Keep embedding comparisons unavailable when any required vector is missing, invalid or dimension-incompatible. Preserve completed zero similarities and existing refusal results.
- Evict only affected invalid pattern vectors and retry them on the next ordinary request, retaining valid cached patterns.

## [0.2.4] - 2026-12-27

### Maintenance
- Prepare the release after reconciling the embedding call markers with the current privacy screening, standalone settings, audit and NER fixes.
- Update the developer reference to the release version.

## [0.2.3] - 2026-12-24

### Added
- Mark each embedding attempt with its input size and whether it checks a message or a reference phrase. Rejected input and cached phrases do not generate a model call marker.

## [0.2.2] - 2026-12-18

### Changed
- Move pattern, redaction, NER and embedding settings from the top-level `privatecore` object to `extensions.privatecore` before upgrading. PrivateCore uses the native settings helper and ignores the old path.
- Register the extension defaults once for standalone clients and hosted use. Read live settings without merging defaults per request. Settings reloads keep the same defaults and request overlays extend configured arrays.
- Read the audit interval and retention limit independently and use the framework cache namespace for reversible mappings.

### Dependencies
- Require `legion-settings` 1.4.5 or newer to preserve configured arrays and scalar values when registering defaults.
- Require `legion-logging` 1.5.0 or later for native exception reporting in standalone and hosted use.

### Added
- Configure the embedding guard's 15 reference phrases under `extensions.privatecore.embedding_guard.patterns`. Reject empty, malformed or private lists before calling a provider or writing to the cache.
- Select the NER request language under `extensions.privatecore.ner.language`. English (`en`) remains the default.
- Provide a bounded local check for credentials, contact and account identifiers, malformed encodings and concealed controls in private model input and derived work. The check returns only a boolean and never calls an external detector.
- Read live `extensions.privatecore.private_text` settings for stricter byte limits, shorter opaque-token thresholds and additional built-in detectors. Reject malformed policy values and preserve mandatory checks.
- Configure the audit interval and retained entry count under `extensions.privatecore.audit_prune`. Defaults remain one hour and 1,000 entries.

### Fixed
- Support direct boundary and audit runner calls before host discovery. Apply the configured NER fallback to unsuccessful HTTP responses.
- Check immutable snapshots of inputs and built-in or custom patterns before embedding. Recheck cached examples against the current policy and exclude rejected text from the provider and pattern cache.
- Read `extensions.privatecore.embedding_guard.threshold` and use the optional LLM helper. Report provider errors without logging submitted text or custom patterns.
- Preserve configured thresholds in standalone clients and use the canonical default when only other guard settings are configured.
- Apply the similarity threshold to `Legion::LLM` vector results as well as numeric arrays. Keep provider metadata out of the pattern cache.
- Reject malformed, non-finite or out-of-range similarity thresholds before contacting the provider. Accept zero and one as valid thresholds.
- Skip embedding when only the optional LLM settings or error classes have loaded. Detect the provider on later calls.
- Require `legion-crypt` 1.5.13 or newer so its former compatibility layer cannot replace the framework logging helper.

## [0.2.1] - 2026-05-11

### Changed
- Set `remote_invocable?` to `false` — this extension does not consume from AMQP queues and does not need remote transport topology (exchanges, queues, DLX). Its runner is invoked directly in-process by other extensions.

## [0.2.0] - 2026-04-17

### Added
- `Helpers::Patterns` module with 18 PII regex patterns (email, phone, SSN, IP, credit card, DOB, MRN, passport, IBAN, driver's license, URL, BTC address, ETH address, ITIN, Aadhaar, API key, bearer token, AWS key)
- Configurable checksum validation for credit card (Luhn), IBAN (mod-97), Aadhaar (Verhoeff), and BTC address (Base58Check)
- `Helpers::Redactor` with 4 redaction modes: `:redact`, `:placeholder`, `:mask`, `:synthetic`
- Round-trip `restore()` for placeholder and synthetic modes with optional `Legion::Cache` persistence
- `Helpers::NerClient` for optional Presidio NER service delegation with configurable fallback (`:silent`, `:transparent`, `:strict`)
- `restore_text` runner method for de-anonymization
- Position offsets (start/end) returned for all detected entities
- All features configurable via `Legion::Settings.dig(:privatecore, ...)`

### Changed
- `Helpers::Boundary` refactored as coordinator delegating to Patterns, Redactor, and NerClient
- `enforce_boundary` and `check_pii` runner methods now accept optional `mode:` and `service_url:` kwargs
- `enforce_boundary` outbound response includes `:detections` and `:mapping` keys
- `check_pii` response includes `:detections` array
- `faraday` added as runtime dependency for NER client
- Only original 4 patterns (email, phone, SSN, IP) enabled by default — new patterns opt-in via settings

## [0.1.6] - 2026-03-30

### Changed
- update to rubocop-legion 0.1.7, resolve all offenses

## [0.1.5] - 2026-03-22

### Changed
- Add legion-cache, legion-crypt, legion-data, legion-json, legion-logging, legion-settings, and legion-transport as runtime dependencies
- Replace direct Legion::Logging calls with injected log helper in runners/privatecore.rb and runners/embedding_guard.rb
- Update spec_helper with real sub-gem helper requires and Helpers::Lex stub

## [0.1.4] - 2026-03-21

### Added
- `Helpers::Similarity` module with pure-Ruby `cosine_similarity(vec_a:, vec_b:)` — guards against nil, empty, mismatched-length, and all-zero vectors
- `Runners::EmbeddingGuard` module with `check_embedding_similarity(input:, threshold:, patterns:)` — generates input embedding via `Legion::LLM.embed`, compares against adversarial pattern embeddings using cosine similarity, returns safe/unsafe verdict with matched pattern and per-pattern details
- `DEFAULT_ADVERSARIAL_PATTERNS` constant with 15 known adversarial prompts (ignore previous instructions, system prompt override, etc.)
- `cache_pattern_embeddings(patterns:)` — pre-computes and memoises pattern embeddings to avoid redundant LLM calls
- Settings-aware threshold resolution via `Legion::Settings.dig(:privatecore, :embedding_guard, :threshold)` with 0.85 fallback
- Graceful degradation when `Legion::LLM` is unavailable (`skipped: true`) or embed fails (`error: :embed_failed`)
- 38 new specs across `helpers/similarity_spec.rb` and `runners/embedding_guard_spec.rb`

## [0.1.3] - 2026-03-20

### Added
- Emit `privatecore.probe_detected` event for safety metrics integration

## [0.1.2] - 2026-03-18

### Changed
- removed unused legion-gaia dependency
- deleted gemfile.lock

## [0.1.1] - 2026-03-14

### Added
- `AuditPrune` actor (Every 3600s) — calls `prune_audit_log` to cap the audit log at `MAX_AUDIT_LOG_SIZE` (1000), keeping the most recent entries

## [0.1.0] - 2026-03-13

### Added
- Initial release
