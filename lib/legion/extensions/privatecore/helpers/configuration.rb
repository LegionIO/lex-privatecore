# frozen_string_literal: true

require 'legion/extensions/privatecore/settings'

module Legion
  module Extensions
    module Privatecore
      module Helpers
        module Configuration
          # Do not let a malformed policy disable pruning or empty the audit.
          def self.audit_limit(field:, configured:, **)
            maximum = Legion::Extensions::Privatecore.default_settings[:audit_prune].fetch(field)
            section = configured[:audit_prune] if configured.is_a?(Hash)
            value = section[field] if section.is_a?(Hash)
            value.is_a?(Integer) && value.between?(1, maximum) ? value : maximum
          end

          # Standalone callers can run before host registration. Only missing
          # keys inherit the default. A malformed value rejects the check.
          def self.embedding_threshold(configured:, override: nil, **)
            value = override
            if value.nil?
              return unless configured.is_a?(Hash)

              section = configured.key?(:embedding_guard) ? configured[:embedding_guard] : {}
              return unless section.is_a?(Hash)

              value = Legion::Extensions::Privatecore.default_settings[:embedding_guard].merge(section)[:threshold]
            end
            value if value.is_a?(Numeric) && value.real? && value.finite? && value.between?(0, 1)
          end
        end
      end
    end
  end
end
