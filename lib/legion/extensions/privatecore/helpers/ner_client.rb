# frozen_string_literal: true

require 'faraday'
require 'legion/json'
require 'legion/json/helper'
require 'legion/logging/helper'
require 'legion/extensions/privatecore/settings'
require 'legion/extensions/privatecore/helpers/patterns'

module Legion
  module Extensions
    module Privatecore
      module Helpers
        module NerClient
          extend Legion::JSON::Helper
          extend Legion::Logging::Helper
          extend Legion::Settings::Helper

          class NerServiceUnavailable < StandardError; end

          ENTITY_MAP = {
            'EMAIL_ADDRESS'     => :email,
            'PHONE_NUMBER'      => :phone,
            'US_SSN'            => :ssn,
            'IP_ADDRESS'        => :ip,
            'CREDIT_CARD'       => :credit_card,
            'DATE_TIME'         => :dob,
            'MEDICAL_LICENSE'   => :mrn,
            'PERSON'            => :person_name,
            'ORGANIZATION'      => :organization,
            'LOCATION'          => :location,
            'IBAN_CODE'         => :iban,
            'US_PASSPORT'       => :passport,
            'US_DRIVER_LICENSE' => :drivers_license,
            'CRYPTO'            => :crypto,
            'NRP'               => :national_id
          }.freeze

          NER_CATEGORIES = {
            person_name:  :personal,
            organization: :entity,
            location:     :location,
            national_id:  :government_id,
            crypto:       :crypto
          }.freeze

          module_function

          def analyze(text:, connection:, fallback: nil, timeout: nil, **)
            ner = settings[:ner]
            timeout = ner[:timeout] if timeout.nil?
            fallback = ner[:fallback] if fallback.nil?
            language = ner[:language]
            unless language.is_a?(String) && language.ascii_only? && language.match?(/\A[a-z]{2,3}(?:[-_][a-z0-9]{2,8})*\z/i)
              raise ArgumentError, 'ner.language must be a language code'
            end

            response = connection.post do |req|
              req.headers['Content-Type'] = 'application/json'
              req.body = json_dump({ text: text, language: language })
              req.options.timeout = timeout
            end

            parse_response(response, text)
          rescue Faraday::Error, Legion::JSON::ParseError => e
            # Transport and parse errors may retain sensitive payloads.
            report = Legion::Extensions::Privatecore::Helpers::NerClient::NerServiceUnavailable.new('NER service unavailable')
            report.set_backtrace(e.backtrace)
            handle_exception(report, level: :warn, operation: :ner_analyze, error_type: e.class.name)
            raise report, cause: nil if fallback.to_sym == :strict

            fallback.to_sym == :transparent ? { fallback: true, detections: [] } : []
          end

          def available?(connection:, **)
            response = connection.get('/health')
            response.status == 200
          rescue Faraday::Error => e
            report = IOError.new('NER health check failed')
            report.set_backtrace(e.backtrace)
            handle_exception(report, level: :warn, operation: :ner_health, error_type: e.class.name)
            false
          end

          def build_connection(service_url:, timeout: nil, **)
            timeout = settings[:ner][:timeout] if timeout.nil?

            Faraday.new(url: service_url) do |f|
              f.options.timeout = timeout
              f.options.open_timeout = timeout
              f.adapter Faraday.default_adapter
            end
          end

          def parse_response(response, text)
            raise Faraday::Error, 'NER service unavailable' unless response.status == 200

            entities = json_load(response.body)
            entities.filter_map do |entity|
              type = ENTITY_MAP[entity[:entity_type]]
              next unless type

              category = NER_CATEGORIES.fetch(type) do
                Legion::Extensions::Privatecore::Helpers::Patterns::PATTERNS.fetch(type).fetch(:category)
              end

              {
                type:     type,
                category: category,
                start:    entity[:start],
                end:      entity[:end],
                match:    text[entity[:start]...entity[:end]],
                score:    entity[:score],
                source:   :ner
              }
            end
          end
        end
      end
    end
  end
end
