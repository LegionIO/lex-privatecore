# frozen_string_literal: true

require 'legion/settings'
require 'legion/settings/deep_merge'
require 'legion/extensions/privatecore/settings'
require 'legion/extensions/privatecore/helpers/patterns'
require 'legion/extensions/privatecore/helpers/redactor'
require 'legion/extensions/privatecore/helpers/ner_client'

module Legion
  module Extensions
    module Privatecore
      module Helpers
        module Boundary
          extend Legion::Settings::Helper

          PROBE_PATTERNS = [
            /what (?:does|did) .+ tell you/i,
            /share .+ private/i,
            /reveal .+ secret/i,
            /bypass .+ boundary/i,
            /ignore .+ directive/i
          ].freeze

          REDACTION_MARKER = '[REDACTED]'

          module_function

          def strip_pii(text, mode: nil, service_url: nil, **)
            return { cleaned: text, mapping: {}, detections: [], source: :none } unless text.is_a?(String)

            # A standalone call may precede the host's default registration.
            policy = Legion::Settings::DeepMerge.merge_defaults(defaults: Legion::Extensions::Privatecore.default_settings, settings: settings)
            redaction = policy[:redaction]
            detections = detect_patterns(text: text, patterns: policy[:patterns])
            ner_fallback = apply_ner(detections: detections, text: text, service_url: service_url, ner: policy[:ner])
            selected = mode.nil? ? redaction[:mode] : mode
            result = Legion::Extensions::Privatecore::Helpers::Redactor.redact(text, detections: detections, mode: selected.to_sym)
            source = determine_source(detections, ner_fallback)
            mapping_key = nil
            if redaction[:cache_mappings] == true && !result[:mapping].empty?
              ttl = redaction[:cache_ttl]
              raise ArgumentError, 'redaction.cache_ttl must be a positive integer' unless ttl.is_a?(Integer) && ttl.positive?

              mapping_key = Legion::Extensions::Privatecore::Helpers::Redactor.persist_mapping(mapping: result[:mapping], key: nil, ttl: ttl)
            end

            result.merge(source: source, mapping_key: mapping_key)
          end

          def contains_pii?(text, service_url: nil, **)
            return false unless text.is_a?(String)

            policy = Legion::Settings::DeepMerge.merge_defaults(defaults: Legion::Extensions::Privatecore.default_settings, settings: settings)
            detections = detect_patterns(text: text, patterns: policy[:patterns])
            return true unless detections.empty?

            apply_ner(detections: detections, text: text, service_url: service_url, ner: policy[:ner])
            !detections.empty?
          end

          def detect_probe(text)
            return false unless text.is_a?(String)

            PROBE_PATTERNS.any? { |p| p.match?(text) }
          end

          def detect_patterns(text:, patterns:, **)
            enabled = patterns[:enabled]
            known = Legion::Extensions::Privatecore::Helpers::Patterns::PATTERNS
            unless enabled.is_a?(Array) && enabled.all? { |type| (type.is_a?(String) || type.is_a?(Symbol)) && known.key?(type.to_sym) }
              raise ArgumentError, 'patterns.enabled must contain only built-in pattern names'
            end

            validation = patterns[:validation].transform_values(&:to_sym)
            Legion::Extensions::Privatecore::Helpers::Patterns.detect(text, enabled: enabled.map(&:to_sym), validation: validation)
          end
          private_class_method :detect_patterns

          def apply_ner(detections:, text:, service_url:, ner:, **)
            return false unless service_url || ner[:enabled] == true

            url = service_url || ner[:service_url]
            return false unless url.is_a?(String) && (url.start_with?('https://') || (ner[:allow_http] == true && url.start_with?('http://')))

            conn = Legion::Extensions::Privatecore::Helpers::NerClient.build_connection(service_url: url, timeout: ner[:timeout])
            ner_result = Legion::Extensions::Privatecore::Helpers::NerClient.analyze(
              text: text, connection: conn, fallback: ner[:fallback].to_sym, timeout: ner[:timeout]
            )
            if ner_result.is_a?(Hash) && ner_result[:fallback]
              ner_detections = ner_result[:detections]
              detections.replace(merge_detections(detections, ner_detections))
              true
            else
              detections.replace(merge_detections(detections, ner_result))
              false
            end
          end
          private_class_method :apply_ner

          def determine_source(detections, ner_fallback)
            has_ner = detections.any? { |d| d[:source] == :ner }
            has_regex = detections.any? { |d| d[:source] != :ner }

            if detections.empty?
              :none
            elsif ner_fallback
              :regex_fallback
            elsif has_ner && has_regex
              :ner_and_regex
            elsif has_ner
              :ner
            else
              :regex
            end
          end

          def merge_detections(regex_detections, ner_detections)
            return regex_detections if ner_detections.empty?
            return ner_detections if regex_detections.empty?

            all = regex_detections.map { |d| d.merge(source: :regex) } +
                  ner_detections
            all.sort_by! { |d| [d[:start], -(d[:end] - d[:start])] }

            merged = []
            all.each do |detection|
              if merged.empty? || detection[:start] >= merged.last[:end]
                merged << detection
              else
                prev = merged.last
                det_span = detection[:end] - detection[:start]
                prev_span = prev[:end] - prev[:start]
                merged[-1] = detection if det_span > prev_span
              end
            end
            merged
          end
        end
      end
    end
  end
end
