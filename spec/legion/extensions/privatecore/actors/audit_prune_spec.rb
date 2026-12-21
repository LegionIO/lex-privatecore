# frozen_string_literal: true

$LOADED_FEATURES << 'legion/extensions/actors/every'

require 'legion/extensions/privatecore/actors/audit_prune'
require 'legion/extensions/privatecore/client'

RSpec.describe Legion::Extensions::Privatecore::Actor::AuditPrune do
  subject(:actor) { described_class.new }

  describe '#runner_class' do
    it { expect(actor.runner_class).to eq Legion::Extensions::Privatecore::Runners::Privatecore }
  end

  describe '#runner_function' do
    it { expect(actor.runner_function).to eq 'prune_audit_log' }

    it 'prunes the hosted runner audit with live settings and leaves client logs alone' do
      client = Legion::Extensions::Privatecore::Client.new
      client.erasure_audit[:audit_log].push(:one, :two)
      audit = actor.runner_class.erasure_audit[:audit_log]
      original = audit.dup
      begin
        audit.replace(%i[first second third])
        Legion::Settings.with_overlay(extensions: { privatecore: { audit_prune: { interval_seconds: 20, max_entries: 1 } } }) do
          expect(actor.time).to eq(20)
          expect(actor.runner_class.public_send(actor.runner_function)).to eq(pruned: 2, remaining: 1)
        end
        expect(audit).to eq([:third])
        expect(client.erasure_audit[:audit_log]).to eq(%i[one two])
      ensure
        audit.replace(original)
      end
    end
  end

  describe '#time' do
    it { expect(actor.time).to eq 3600 }

    it 'uses the native interval without depending on a retention override' do
      Legion::Settings.with_overlay(extensions: { privatecore: { audit_prune: { interval_seconds: 75, max_entries: nil } } }) do
        expect(actor.time).to eq(75)
      end
      expect(actor.time).to eq(3600)
    end

    it 'keeps the default for malformed sections and unsafe timer intervals' do
      invalid = [nil, false, [], { interval_seconds: 0 }, { interval_seconds: -1 }, { interval_seconds: 3601 },
                 { interval_seconds: 1.5 }, { interval_seconds: '30' }]
      invalid.each do |policy|
        Legion::Settings.with_overlay(extensions: { privatecore: { audit_prune: policy } }) do
          expect(actor.time).to eq(3600)
        end
      end
    end
  end

  describe '#run_now?' do
    it { expect(actor.run_now?).to be false }
  end

  describe '#use_runner?' do
    it { expect(actor.use_runner?).to be false }
  end

  describe '#check_subtask?' do
    it { expect(actor.check_subtask?).to be false }
  end

  describe '#generate_task?' do
    it { expect(actor.generate_task?).to be false }
  end
end
