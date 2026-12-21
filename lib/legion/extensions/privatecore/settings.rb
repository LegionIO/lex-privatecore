# frozen_string_literal: true

require 'legion/settings'

module Legion
  module Extensions
    module Privatecore
      # These are hard bounds on screening and audit retention. Deployments
      # can tighten the values through the extension settings below.
      PRIVATE_TEXT_BYTE_CEILING = 65_536
      OPAQUE_TOKEN_LENGTH_CEILING = 24
      AUDIT_INTERVAL_CEILING = 3600
      AUDIT_RETENTION_CEILING = 1000

      def self.default_settings(**)
        {
          audit_prune:     { interval_seconds: AUDIT_INTERVAL_CEILING, max_entries: AUDIT_RETENTION_CEILING },
          embedding_guard: { threshold: 0.85 },
          patterns:        { enabled: %i[email phone ssn ip], validation: {} },
          redaction:       { mode: :redact, cache_mappings: false, cache_ttl: 3600 },
          ner:             { enabled: false, service_url: nil, allow_http: false, timeout: 5, fallback: :transparent },
          private_text:    {
            max_bytes:               PRIVATE_TEXT_BYTE_CEILING,
            opaque_token_min_length: OPAQUE_TOKEN_LENGTH_CEILING,
            additional_formats:      []
          }
        }
      end
    end
  end
end

# PrivateText and the standalone client can load before host discovery.
Legion::Settings.get.load_module_settings(extensions: { privatecore: Legion::Extensions::Privatecore.default_settings })
