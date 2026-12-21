# frozen_string_literal: true

require 'legion/extensions/privatecore/helpers/private_text'

RSpec.describe Legion::Extensions::Privatecore::Helpers::PrivateText do
  it 'accepts ordinary multilingual prose, source code and math without modifying the input' do
    samples = [
      'Prefiero el resumen con pruebas.', 'レビューでは障害から先に。', 'أريد مثالاً قصيراً',
      'Мне важны сроки и риски.', 'कैसे परीक्षण करें?', 'Use basic examples and API key rotation guidance.',
      "می\u200Cخواهم از ابتدا شروع کنم", "Try this 👩\u200D💻",
      "Öffnen → prüfen.\n\tThen explain O(n log n) and π ≈ 3.141592653589793.",
      "def square(x)\n  x**2\nend", 'simple'.encode(Encoding::US_ASCII)
    ]
    samples.each do |text|
      original = text.dup
      expect(described_class.eligible?(text: text.freeze)).to be(true), text.inspect
      expect(text).to eq(original)
    end
  end

  it 'rejects recognizable credentials in prose, headers, source code and connection strings' do
    samples = [
      'Authorization: Bearer fixture', 'MY_API_KEY=example', 'password is demo', 'clientSecret: sample',
      'postgres://test:sample@localhost/fixture', 'https://example.test/path?access_token=sample',
      'pwd=example', '{"refreshToken":"sample"}', 'x-api-key: example', '-----BEGIN PRIVATE KEY-----',
      'Verification code: １２３４５６', 'otp ١٢٣٤٥٦', 'https://hooks.slack.com/services/fixture',
      'mi contraseña es ejemplo', '密码是样本', 'パスワード：サンプル', 'my token sample', 'my password example',
      'ＰＡＳＳＷＯＲＤ＝sample', 'пароль: тест', 'كلمة المرور: مثال',
      "ghp_#{'fixture' * 4}", "sk-#{'sample' * 4}", "opaque #{'aB3' * 12}",
      "Before\nAWS_SECRET_ACCESS_KEY=example\nAfter"
    ]
    samples.each_with_index { |text, index| expect(described_class.eligible?(text: text)).to be(false), "sensitive sample #{index}" }
  end

  it 'filters common contact, profile and account identifiers, including non-ASCII digits' do
    samples = [
      'メールは人＠例え。テスト', 'mail user@example.test', 'بيانات ١٢٣-٤٥-٦٧٨٩',
      'Call +1 (555) 123-0100', 'IP 192.0.2.1', 'member_id: test', 'principalId=example', 'human ID: sample',
      'MRN: 12345', 'id 00000000-0000-0000-0000-000000000000', 'card ４１１１ １１１１ １１１１ １１１１',
      'path /Users/example/private', 'file:///tmp/sample', 'C:\Users\example\settings'
    ]
    samples.each_with_index { |text, index| expect(described_class.eligible?(text: text)).to be(false), "identifier sample #{index}" }
  end

  it 'fails closed on invalid, oversized and concealed text, even if a caller asks for a larger budget' do
    samples = [nil, {}, false, [], ' ', "\xFF".b.force_encoding(Encoding::UTF_8), 'binary'.b, "\n\t", "a\0b",
               "a\u200Bb", "a\u200Cb", "a\u200Db", "a\u202Eb", "a\u2066b", "a\u00ADb", "a\u001Bb", "a\rb", "a\u034Fb", 'x' * 65_537]
    samples.each { |text| expect(described_class.eligible?(text: text, max_bytes: 99_999)).to be(false) }
    [nil, -1, 0, 1.5, '12'].each { |limit| expect(described_class.eligible?(text: 'hello', max_bytes: limit)).to be(false) }
    expect(described_class.eligible?(text: '好', max_bytes: 2)).to be(false)
    expect(described_class.eligible?(text: '好', max_bytes: 3)).to be(true)
  end

  it 'does not call external analysis, cache or logging helpers' do
    expect(Legion::Extensions::Privatecore::Helpers::NerClient).not_to receive(:analyze)
    expect(Legion::Extensions::Privatecore::Helpers::Redactor).not_to receive(:persist_mapping)
    expect(Legion::Logging).not_to receive(:warn)
    expect(described_class.eligible?(text: 'user@example.test')).to be(false)
    expect(described_class.eligible?(text: 'quick read')).to be(true)
  end

  context 'with live extension settings' do
    it 'reads partial overrides without changing them or retaining an old limit' do
      expect(described_class.eligible?(text: 'hello')).to be(true)
      profile = { private_text: { max_bytes: 3 }.freeze }.freeze
      Legion::Settings.with_overlay(extensions: { privatecore: profile }) do
        expect(described_class.eligible?(text: 'hello', max_bytes: 20)).to be(false)
        expect(described_class.eligible?(text: '好')).to be(true)
        expect(described_class.eligible?(text: '好', max_bytes: 2)).to be(false)
        expect(described_class.eligible?(text: "\u337F")).to be(false) # NFKC expands to 株式会社
        expect(profile).to eq(private_text: { max_bytes: 3 })
        Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { max_bytes: 5 } } }) do
          expect(described_class.eligible?(text: 'hello')).to be(true)
        end
        expect(described_class.eligible?(text: 'hello')).to be(false)
      end
      expect(described_class.eligible?(text: 'hello')).to be(true)
    end

    it 'keeps concurrent callers on their own budgets' do
      Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { max_bytes: 3 } } }) do
        other = Thread.new do
          Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { max_bytes: 5 } } }) do
            described_class.eligible?(text: 'hello')
          end
        end
        expect(other.value).to be(true)
        expect(described_class.eligible?(text: 'hello')).to be(false)
      end
    end

    it 'allows a lower opaque-token threshold while still requiring upper case, lower case and a digit' do
      expect(described_class.eligible?(text: 'aB3' * 3)).to be(true)
      expect(described_class.eligible?(text: 'aB3' * 8)).to be(false)
      Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { opaque_token_min_length: 9 } } }) do
        expect(described_class.eligible?(text: 'aB3' * 3)).to be(false)
        expect(described_class.eligible?(text: 'aB3' * 2)).to be(true)
        expect(described_class.eligible?(text: 'abcDefGhi')).to be(true)
        expect(described_class.eligible?(text: 'abcdef123')).to be(true)
      end
    end

    it 'adds named detectors without replacing mandatory checks or changing future defaults' do
      url = 'https://example.test/guide'
      expect(described_class.eligible?(text: url)).to be(true)
      Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { additional_formats: ['url'] } } }) do
        expect(described_class.eligible?(text: url)).to be(false)
        expect(described_class.eligible?(text: 'read the guide')).to be(true)
      end
      expect(Legion::Extensions::Privatecore.default_settings[:private_text][:additional_formats]).to be_empty

      sensitive = ['IP 192.0.2.1', 'password=fixture', "a\u200Bb", 'aB3' * 8]
      [[], [:url]].each do |names|
        policy = { additional_formats: names, enabled: false, formats: [] }
        Legion::Settings.with_overlay(extensions: { privatecore: { private_text: policy } }) do
          expect(described_class.eligible?(text: url)).to eq(names.empty?)
          sensitive.each { |text| expect(described_class.eligible?(text: text)).to be(false) }
        end
      end
    end

    it 'rejects invalid settings, attempts to loosen the bounds and arbitrary expressions' do
      invalid = [
        nil, false, [], { max_bytes: 0 }, { max_bytes: 65_537 }, { max_bytes: '24' },
        { opaque_token_min_length: 2 }, { opaque_token_min_length: 25 }, { opaque_token_min_length: 3.5 },
        { additional_formats: 'url' }, { additional_formats: ['unknown'] },
        { additional_formats: ['^custom$'] }, { additional_formats: [/custom/] }
      ]
      invalid.each do |value|
        Legion::Settings.with_overlay(extensions: { privatecore: { private_text: value } }) do
          expect(described_class.eligible?(text: 'ordinary prose')).to be(false), value.inspect
        end
      end
    end
  end
end
