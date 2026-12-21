# frozen_string_literal: true

module Legion
  module Extensions
    module Privatecore
      # Deployments can lower either limit. A larger value would weaken the
      # resource bound or let tokens through that the baseline rejects.
      PRIVATE_TEXT_BYTE_CEILING = 65_536
      OPAQUE_TOKEN_LENGTH_CEILING = 24

      def self.default_settings(**)
        {
          audit_prune:     { interval_seconds: 3600, max_entries: 1000 },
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
