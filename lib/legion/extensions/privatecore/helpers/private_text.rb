# frozen_string_literal: true

require 'legion/logging'
require 'legion/settings'
require 'legion/extensions/privatecore/settings'
require 'legion/extensions/privatecore/helpers/patterns'

module Legion
  module Extensions
    module Privatecore
      module Helpers
        # A rejection gate for private reasoning. It never calls a model, sends
        # text to NER, persists a mapping, or returns a captured value.
        module PrivateText
          extend Legion::Logging::Helper
          extend Legion::Settings::Helper

          # These detectors are mandatory, independent of the redaction policy.
          REQUIRED_FORMATS = %i[ssn ip dob mrn passport iban drivers_license btc_address eth_address itin
                                aadhaar api_key bearer_token aws_key].freeze
          CONTROLS = /[\p{Cc}&&[^\t\n\r]]|\r(?!\n)|[\p{Cf}\p{Zl}\p{Zp}\p{Co}\uFFFD]|\p{Default_Ignorable_Code_Point}|\p{M}{24}/
          JOINER = /(?<=\p{Arabic})\u200C(?=\p{Arabic})|(?<=[\p{Extended_Pictographic}\p{Emoji_Modifier}])\u200D(?=\p{Extended_Pictographic})/
          CONTACT = /[\p{L}\p{N}._%+-]@[\p{L}\p{N}.-]+[.。]\p{L}{2,}/
          NUMBER = /(?<![.\p{N}])\p{Nd}(?:[\p{Zs}()\p{Pd}]{0,3}\p{Nd}){9}|\p{Nd}{3}[.-]\p{Nd}{3}[.-]\p{Nd}{4}/
          PROFILE_ID = /
            (?:principal|employee|member|patient|owner|human|user|profile|agent|account|tenant|worker)
            [-_\p{Zs}]?(?:id|uuid)\s*["']?\s*[:=]\s*\S
          /ix
          UUID = /\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/i
          IDENTIFIERS = [
            CONTACT, NUMBER, PROFILE_ID, UUID,
            /\p{Nd}{3}[\p{Pd} ]\p{Nd}{2}[\p{Pd} ]\p{Nd}{4}/,
            /(?:dob|mrn|ssn|date of birth|medical record|passport|account|acct)\s*[:=#]?\s*\p{Nd}{2,}/i,
            %r{(?:file://|(?:^|[\s"'])~[/\\]|(?:^|[\s"'(])(?:[a-z]:)?[/\\](?:Users|home)[/\\])}i
          ].freeze
          ASSIGNMENT = /
            (?<![a-z0-9])
            (?:pass(?:word|phrase|wd)|pwd|token|secret(?:[_-]?key(?:[_-]?base)?)?|api[_\p{Zs}-]?key|
               (?:api|access|refresh|auth|session|security)[_\p{Zs}-]?token|
               access[_\p{Zs}-]?key(?:[_-]?id)?|private[_\p{Zs}-]?key|client[_\p{Zs}-]?secret|
               auth(?:orization)?|cookie|session[_-]?id|signature|credentials?|
               contraseña|senha|mot\ de\ passe|passwort|пароль|密码|密碼|口令|パスワード|كلمة\ المرور)
            ["']?\s*(?:[:=]|\b(?:is|es|ist|est|é)\b|是)\s*\S
          /ix
          CREDENTIALS = [
            ASSIGNMENT,
            /\b(?:otp|pin|mfa|totp|one[- ]time|verification|security)(?:[ -]code)?\s*(?:[:=]|is)?\s*\p{Nd}{4,10}\b/i,
            /\b(?:my|our|mi|meu|minha|mon|mein|мой)\s+(?:password|passphrase|token|api[ _-]?key|secret|contraseña|senha|пароль)\s+\S/i,
            /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i,
            %r{\bbearer\s+[a-z0-9+./_~=-]{3,}}i,
            %r{://[^\s/@]+:[^\s/@]+@},
            %r{https://(?:hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/)\S+}i,
            /[?&](?:key|sig|code|access_token|signed|x-amz-\w+)=\S+/i,
            /(?:sk-(?:proj-|ant-)?|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|AIza|AKIA|ASIA)[a-zA-Z0-9_=-]{8,}/,
            /\beyJ[a-z0-9_-]{5,}\.[a-z0-9_-]+\.[a-z0-9_-]+/i,
            /\b[0-9a-f]{32,}\b/i
          ].freeze

          module_function

          def eligible?(text:, max_bytes: Legion::Extensions::Privatecore::PRIVATE_TEXT_BYTE_CEILING, **)
            # Standalone callers can use this helper before host discovery.
            # Read live settings once and leave partial configurations intact.
            config = settings
            return false unless config.is_a?(Hash)

            policy = Legion::Extensions::Privatecore.default_settings[:private_text]
            if config.key?(:private_text)
              configured = config[:private_text]
              return false unless configured.is_a?(Hash)

              policy.merge!(configured)
            end
            return false unless valid_limits?(policy: policy, max_bytes: max_bytes)

            limit = [max_bytes, policy[:max_bytes]].min
            return false unless valid_text?(text: text, max_bytes: limit)

            # Inspect joined forms as a whole, including Persian half-spaces
            # and emoji sequences. Other invisible separators are rejected.
            visible = text.delete("\uFE0E\uFE0F").gsub(JOINER, '')
            return false if CONTROLS.match?(visible)

            normalized = visible.unicode_normalize(:nfkc)
            return false if normalized.bytesize > limit || !normalized.match?(/[\p{L}\p{N}\p{S}]/)
            return false if IDENTIFIERS.any? { |pattern| pattern.match?(normalized) }
            return false if CREDENTIALS.any? { |pattern| pattern.match?(normalized) }
            return false unless formats_clear?(text: normalized, additional: policy[:additional_formats])

            !opaque_token?(text: normalized, min_length: policy[:opaque_token_min_length])
          end

          def valid_limits?(policy:, max_bytes:, **)
            return false unless max_bytes.is_a?(Integer) && max_bytes.positive?

            bytes = policy[:max_bytes]
            length = policy[:opaque_token_min_length]
            bytes.is_a?(Integer) && bytes.between?(1, Legion::Extensions::Privatecore::PRIVATE_TEXT_BYTE_CEILING) &&
              length.is_a?(Integer) && length.between?(3, Legion::Extensions::Privatecore::OPAQUE_TOKEN_LENGTH_CEILING)
          end
          private_class_method :valid_limits?

          def valid_text?(text:, max_bytes:, **)
            return false unless text.is_a?(String) && text.bytesize.between?(1, max_bytes)
            return false unless [Encoding::UTF_8, Encoding::US_ASCII].include?(text.encoding)

            text.valid_encoding?
          end
          private_class_method :valid_text?

          def formats_clear?(text:, additional:, **)
            formats = Legion::Extensions::Privatecore::Helpers::Patterns::PATTERNS
            return false unless additional.is_a?(Array) && additional.size <= formats.size

            # Resolve names against the built-in registry. Never compile a
            # pattern supplied by a caller or a settings file.
            selected = additional.map do |name|
              return false unless name.is_a?(String) || name.is_a?(Symbol)

              formats.each_key.find { |key| key == name || key.name == name }
            end
            return false if selected.include?(nil)

            (REQUIRED_FORMATS | selected).none? { |type| formats.fetch(type).fetch(:regex).match?(text) }
          end
          private_class_method :formats_clear?

          def opaque_token?(text:, min_length:, **)
            text.scan(/[a-zA-Z0-9]{3,}/) do |token|
              next if token.length < min_length
              return true if token.match?(/[A-Z]/) && token.match?(/[a-z]/) && token.match?(/[0-9]/)
            end
            false
          end
          private_class_method :opaque_token?
        end
      end
    end
  end
end
