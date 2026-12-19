# frozen_string_literal: true

require 'legion/logging'
require 'legion/extensions/privatecore/helpers/patterns'

module Legion
  module Extensions
    module Privatecore
      module Helpers
        # A rejection gate for private reasoning. It never calls a model, sends
        # text to NER, persists a mapping, or returns a captured value.
        module PrivateText
          extend Legion::Logging::Helper

          MAX_BYTES = 65_536

          # Keep the established high-specificity formats and add checks for
          # Unicode digits, contact identifiers and common credential envelopes.
          FORMATS = %i[ssn ip dob mrn passport iban drivers_license btc_address eth_address itin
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

          def eligible?(text:, max_bytes: MAX_BYTES, **)
            return false unless valid_text?(text: text, max_bytes: max_bytes)

            # Inspect joined forms as a whole, including Persian half-spaces
            # and emoji sequences. Other invisible separators are rejected.
            visible = text.delete("\uFE0E\uFE0F").gsub(JOINER, '')
            return false if CONTROLS.match?(visible)

            normalized = visible.unicode_normalize(:nfkc)
            return false if normalized.bytesize > MAX_BYTES || !normalized.match?(/[\p{L}\p{N}\p{S}]/)
            return false if IDENTIFIERS.any? { |pattern| pattern.match?(normalized) }
            return false if CREDENTIALS.any? { |pattern| pattern.match?(normalized) }

            formats = Legion::Extensions::Privatecore::Helpers::Patterns::PATTERNS
            return false if FORMATS.any? { |type| formats.fetch(type).fetch(:regex).match?(normalized) }

            !opaque_token?(text: normalized)
          end

          def valid_text?(text:, max_bytes:, **)
            return false unless text.is_a?(String) && max_bytes.is_a?(Integer)
            return false unless text.bytesize.between?(1, [max_bytes, MAX_BYTES].min)
            return false unless [Encoding::UTF_8, Encoding::US_ASCII].include?(text.encoding)

            text.valid_encoding?
          end
          private_class_method :valid_text?

          def opaque_token?(text:, **)
            text.scan(/[a-zA-Z0-9]{24,}/).any? do |token|
              token.match?(/[A-Z]/) && token.match?(/[a-z]/) && token.match?(/[0-9]/)
            end
          end
          private_class_method :opaque_token?
        end
      end
    end
  end
end
