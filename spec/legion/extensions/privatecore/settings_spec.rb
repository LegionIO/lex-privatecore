# frozen_string_literal: true

require 'legion/extensions/privatecore/client'

RSpec.describe Legion::Extensions::Privatecore do
  it 'registers its own defaults for standalone use and settings reloads' do
    registered = Legion::Settings.get.merged_modules[:extensions][:privatecore]
    expect(registered).to eq(described_class.default_settings)
    expect(Legion::Settings[:extensions][:privatecore]).to eq(registered)
    expect(Legion::Settings[:extensions][:privatecore]).not_to equal(registered)
  end

  it 'does not build or merge defaults on a request' do
    hide_const('Legion::LLM')
    expect(described_class).not_to receive(:default_settings)
    expect(Legion::Settings.get).not_to receive(:load_module_settings)
    expect(Legion::Settings::DeepMerge).not_to receive(:merge_defaults)

    client = Legion::Extensions::Privatecore::Client.new
    expect(client.enforce_boundary(text: 'user@example.test')).to include(cleaned: '[REDACTED]')
    expect(Legion::Extensions::Privatecore::Helpers::Boundary.contains_pii?('user@example.test')).to be(true)
    expect(Legion::Extensions::Privatecore::Helpers::PrivateText.eligible?(text: 'ordinary text')).to be(true)
    expect(client.prune_audit_log).to eq(pruned: 0, remaining: 0)
    expect(client.check_embedding_similarity(input: 'ordinary text')).to include(safe: true, skipped: true)
  end
end
