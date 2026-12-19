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
end
