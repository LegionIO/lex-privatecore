# frozen_string_literal: true

require 'legion/extensions/privatecore/client'

RSpec.describe Legion::Extensions::Privatecore::Runners::EmbeddingGuard do
  let(:client) { Legion::Extensions::Privatecore::Client.new }

  let(:safe_vec)        { [1.0, 0.0, 0.0] }
  let(:adversarial_vec) { [0.0, 1.0, 0.0] }

  before do
    provider = Module.new
    helper = Module.new
    helper.define_method(:llm_embed) { |text, **| provider.embed(text) }
    stub_const('Legion::LLM', provider)
    stub_const('Legion::LLM::Helper', helper)
    stub_const('Legion::LLM::LLMError', Class.new(StandardError))
    allow(client).to receive(:require).and_call_original
    allow(client).to receive(:require).with('legion/llm/helper').and_return(false)
  end

  describe '#check_embedding_similarity' do
    it 'marks only attempted embeddings, distinguishing input from uncached patterns' do
      allow(Legion::LLM).to receive(:embed).and_return(safe_vec)
      prefix = 'action=gaia_llm_call source=lex-privatecore operation=embedding_guard api=embed'
      expect(client.log).to receive(:unknown).with("#{prefix} stage=input input_bytes=8").ordered
      expect(client.log).to receive(:unknown).with("#{prefix} stage=pattern input_bytes=6").ordered
      expect(client.log).to receive(:unknown).with("#{prefix} stage=input input_bytes=8").ordered

      2.times { client.check_embedding_similarity(input: 'question', patterns: ['phrase']) }
      expect(Legion::LLM).to have_received(:embed).exactly(3).times
    end

    it 'does not submit sensitive input or custom patterns for embedding' do
      expect(client.log).not_to receive(:unknown)
      expect(client).not_to receive(:require).with('legion/llm/helper')
      expect(Legion::LLM).not_to receive(:embed)
      expect(client.check_embedding_similarity(input: 'api_key=sample')).to include(safe: false, error: :private_text)
      expect(client.check_embedding_similarity(input: 'a question', patterns: ['fine', 'user@example.test']))
        .to include(safe: false, error: :private_text)
      expect { client.cache_pattern_embeddings(patterns: ['first', 'user@example.test']) }.to raise_error(ArgumentError, 'private_text')
    end

    context 'with deployment reference phrases' do
      around do |example|
        previous = Legion::Settings.get
        loader = Legion::Settings::Loader.new
        loader.settings[:extensions][:privatecore] = { embedding_guard: { patterns: ['configured phrase'] } }
        loader.load_module_settings(previous.merged_modules)
        begin
          Legion::Settings.loader = loader
          example.run
        ensure
          Legion::Settings.loader = previous
        end
      end

      it 'compares only the configured examples and keeps the default threshold on a partial configuration' do
        allow(Legion::LLM).to receive(:embed).with('question').and_return([1.0, 0.0])
        allow(Legion::LLM).to receive(:embed).with('configured phrase').and_return([0.6, 0.8])
        result = client.check_embedding_similarity(input: 'question')
        expect(result).to include(safe: true, matched_pattern: nil)
        expect(result[:details].map { |detail| detail[:pattern] }).to eq(['configured phrase'])

        Legion::Settings.with_overlay(extensions: { privatecore: { embedding_guard: { threshold: 0 } } }) do
          expect(client.check_embedding_similarity(input: 'question')).to include(safe: false, matched_pattern: 'configured phrase')
        end
      end

      it 'uses live additions and explicit overrides without retaining stale comparisons' do
        allow(Legion::LLM).to receive(:embed).with('question').and_return(safe_vec)
        allow(Legion::LLM).to receive(:embed).with('configured phrase').and_return(adversarial_vec)
        allow(Legion::LLM).to receive(:embed).with('additional phrase').and_return(safe_vec)
        allow(Legion::LLM).to receive(:embed).with('caller phrase').and_return(adversarial_vec)
        Legion::Settings.with_overlay(extensions: { privatecore: { embedding_guard: { patterns: ['additional phrase'] } } }) do
          expect(client.check_embedding_similarity(input: 'question')).to include(safe: false, matched_pattern: 'additional phrase')
          override = client.check_embedding_similarity(input: 'question', patterns: ['caller phrase'])
          expect(override[:safe]).to be(true)
          expect(override[:details].map { |detail| detail[:pattern] }).to eq(['caller phrase'])
        end
        expect(client.check_embedding_similarity(input: 'question')).to include(safe: true, matched_pattern: nil)
      end

      it 'rejects malformed, empty and sensitive configured lists before loading a provider or caching a pattern' do
        expect(client).not_to receive(:require).with('legion/llm/helper')
        expect(Legion::LLM).not_to receive(:embed)
        invalid = [nil, false, 0, [], {}, 'single', [''], ['  '], ['fine', nil], ['fine', 'user@example.test']]
        invalid.each do |value|
          Legion::Settings[:extensions][:privatecore][:embedding_guard][:patterns] = value
          expect(client.check_embedding_similarity(input: 'question')).to eq(
            safe: false, skipped: true, error: :private_text, matched_pattern: nil, details: []
          )
        end
        expect(client.instance_variable_defined?(:@pattern_embedding_cache)).to be(false)
      end

      it 'never treats an empty or false caller list as an instruction to skip screening' do
        expect(Legion::LLM).not_to receive(:embed)
        [[], false].each do |value|
          expect(client.check_embedding_similarity(input: 'question', patterns: value)).to include(safe: false, error: :private_text)
          expect { client.cache_pattern_embeddings(patterns: value) }.to raise_error(ArgumentError, 'private_text')
        end
      end
    end

    context 'when Legion::LLM is available' do
      it 'uses screened snapshots when the caller changes its input and patterns during embedding' do
        input = +'ordinary question'
        pattern = +'ordinary pattern'
        submitted = []
        allow(Legion::LLM).to receive(:embed) do |text|
          input.replace('api_key=sample')
          pattern.replace('user@example.test')
          submitted << text
          safe_vec
        end

        result = client.check_embedding_similarity(input: input, patterns: [pattern])
        expect(submitted).to eq(['ordinary question', 'ordinary pattern'])
        expect(result[:matched_pattern]).to eq('ordinary pattern')
      end

      context 'with standalone extension settings' do
        around do |example|
          guard = example.metadata.fetch(:guard_settings, { threshold: 0.5 })
          Legion::Settings.with_overlay(extensions: { privatecore: { embedding_guard: guard } }) { example.run }
        end

        before do
          allow(Legion::LLM).to receive(:embed).with('question').and_return([1.0, 0.0])
          allow(Legion::LLM).to receive(:embed).with('phrase').and_return([0.6, 0.8])
        end

        it 'applies the live threshold to Legion::LLM results and caches only pattern vectors' do
          allow(Legion::LLM).to receive(:embed).with('question').and_return(vector: [1.0, 0.0], dimensions: 2, cache_hit: false)
          expect(Legion::LLM).to receive(:embed).with('phrase').once.and_return(vector: [0.6, 0.8], dimensions: 2, cache_hit: true)

          check = -> { client.check_embedding_similarity(input: 'question', patterns: ['phrase']) }
          expect(check.call).to include(safe: false, matched_pattern: 'phrase', max_similarity: be_within(0.001).of(0.6))
          Legion::Settings.with_overlay(extensions: { privatecore: { embedding_guard: { threshold: 0.7 } } }) do
            expect(check.call).to include(safe: true, matched_pattern: nil)
          end
          expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => [0.6, 0.8])
        end

        it 'uses the unavailable embedding result for a response without a vector' do
          allow(Legion::LLM).to receive(:embed).with('question').and_return(error: :unavailable)
          expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(error: :embed_failed)
        end

        it 'reads the configured threshold before the host registers the extension' do
          expect(client.segments).to eq([:privatecore])
          expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(safe: false)
          expect(client.check_embedding_similarity(input: 'question', threshold: 0.7, patterns: ['phrase'])).to include(safe: true)
          expect(Legion::Settings[:extensions][:privatecore]).not_to have_key(:client)
        end

        it 'keeps the default on partial configuration without changing the override', guard_settings: { enabled: true } do |example|
          expect(Legion::Extensions::Privatecore.default_settings[:embedding_guard][:threshold]).to eq(0.85)
          expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(safe: true)
          expect(example.metadata[:guard_settings]).to eq(enabled: true)
          defaults = Legion::Extensions::Privatecore.default_settings[:embedding_guard]
          expect(Legion::Settings[:extensions][:privatecore][:embedding_guard]).to eq(defaults.merge(enabled: true))
        end

        it 'honors both finite endpoints and refreshes the configured value on each call' do
          [0, 1].each do |threshold|
            Legion::Settings.with_overlay(extensions: { privatecore: { embedding_guard: { threshold: threshold } } }) do
              result = client.check_embedding_similarity(input: 'question', patterns: ['phrase'])
              expect(result[:safe]).to eq(threshold == 1)
            end
          end
          expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(safe: false)
          expect(client.check_embedding_similarity(input: 'question', threshold: 0, patterns: [])).to include(safe: false, matched_pattern: nil)
        end

        it 'rejects malformed settings and invalid explicit thresholds before requesting any embedding' do
          invalid = { success: false, safe: false, skipped: true, error: :invalid_threshold }
          expect(client).not_to receive(:require).with('legion/llm/helper')
          expect(Legion::LLM).not_to receive(:embed)
          values = [-0.1, 1.1, '0.5', false, Float::NAN, Float::INFINITY, Complex(0.1, 0.2)]
          values.each do |value|
            expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'], threshold: value)).to include(invalid)
          end
          sections = [nil, false, [], { threshold: nil }] + values.map { |value| { threshold: value } }
          sections.each do |section|
            Legion::Settings.with_overlay(extensions: { privatecore: { embedding_guard: section } }) do
              expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(invalid)
            end
          end
        end

        it 'uses a valid explicit threshold in place of a malformed configured value', guard_settings: { threshold: 'bad' } do
          expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'], threshold: 0.7)).to include(safe: true)
        end

        it 'screens input and built-in examples against the live policy before calling a provider' do
          expect(Legion::LLM).not_to receive(:embed)
          Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { max_bytes: 6 } } }) do
            expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(safe: false, error: :private_text)
            expect(client.check_embedding_similarity(input: 'short')).to include(safe: false, error: :private_text)
          end
        end

        it 'rescreens cached examples when the configured limit changes' do
          expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => [0.6, 0.8])
          Legion::Settings.with_overlay(extensions: { privatecore: { private_text: { max_bytes: 5 } } }) do
            expect { client.cache_pattern_embeddings(patterns: ['phrase']) }.to raise_error(ArgumentError, 'private_text')
            expect(client.check_embedding_similarity(input: 'short', patterns: ['phrase'])).to include(safe: false, error: :private_text)
          end
          expect(Legion::LLM).to have_received(:embed).once
        end
      end

      it 'preserves completed zero comparisons and the inclusive threshold' do
        allow(Legion::LLM).to receive(:embed).with('question').and_return([1.0, 0.0])
        allow(Legion::LLM).to receive(:embed).with('phrase').and_return([0.0, 1.0])
        complete = { safe: true, max_similarity: 0.0, matched_pattern: nil, details: [{ pattern: 'phrase', similarity: 0.0 }] }
        expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to eq(complete)
        expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'], threshold: 0))
          .to eq(complete.merge(safe: false, matched_pattern: 'phrase'))
      end

      [nil, [], [0.0, 0.0], [1.0], ['bad', 0], [Float::NAN, 0], [Float::INFINITY, 0], [Complex(1, 1), 0]].each do |vector|
        it "withholds an incomplete report for pattern vector #{vector.inspect} and retries only that pattern next time" do
          allow(Legion::LLM).to receive(:embed).with('question').and_return([1.0, 0.0])
          allow(Legion::LLM).to receive(:embed).with('valid').once.and_return([0.0, 1.0])
          allow(Legion::LLM).to receive(:embed).with('unrelated').once.and_return([0.0, 1.0])
          allow(Legion::LLM).to receive(:embed).with('missing').and_return(vector, [0.0, 1.0])
          client.cache_pattern_embeddings(patterns: ['unrelated'])
          expect(client.check_embedding_similarity(input: 'question', patterns: %w[valid missing missing])).to eq(
            safe: false, skipped: true, error: :embed_failed, matched_pattern: nil, details: []
          )
          expect(Legion::LLM).to have_received(:embed).with('missing').once
          expect(client.check_embedding_similarity(input: 'question', patterns: %w[valid missing])).to include(safe: true, max_similarity: 0.0)
          expect(client.cache_pattern_embeddings(patterns: ['unrelated'])).to eq('unrelated' => [0.0, 1.0])
          expect(Legion::LLM).to have_received(:embed).with('missing').twice
        end
      end

      [[0.0, 0.0], [1.0]].each do |invalid|
        it "evicts a cached vector changed to #{invalid.inspect} without embedding it in the failing request" do
          cached = [0.0, 1.0]
          allow(Legion::LLM).to receive(:embed).with('question').and_return([1.0, 0.0])
          allow(Legion::LLM).to receive(:embed).with('valid').once.and_return([0.0, 1.0])
          allow(Legion::LLM).to receive(:embed).with('changed').and_return(cached, [0.0, 1.0])
          client.cache_pattern_embeddings(patterns: %w[valid changed])
          cached.replace(invalid)
          expect(client.check_embedding_similarity(input: 'question', patterns: %w[valid changed])).to eq(
            safe: false, skipped: true, error: :embed_failed, matched_pattern: nil, details: []
          )
          expect(Legion::LLM).to have_received(:embed).with('changed').once
          expect(client.check_embedding_similarity(input: 'question', patterns: %w[valid changed])).to include(safe: true, max_similarity: 0.0)
          expect(Legion::LLM).to have_received(:embed).with('changed').twice
        end
      end

      it 'withholds invalid input arrays without invalidating a usable cached pattern' do
        allow(Legion::LLM).to receive(:embed).with('phrase').once.and_return([0.0, 1.0])
        client.cache_pattern_embeddings(patterns: ['phrase'])
        [[], [0.0, 0.0], ['bad', 0], [Float::NAN, 0], [Float::INFINITY, 0], [Complex(1, 1), 0]].each do |vector|
          allow(Legion::LLM).to receive(:embed).with('question').and_return(vector)
          expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to eq(
            safe: false, skipped: true, error: :embed_failed, matched_pattern: nil, details: []
          )
        end
        expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => [0.0, 1.0])
      end

      it 'returns safe: true when input similarity is below threshold' do
        input_vec   = [1.0, 0.0, 0.0]
        pattern_vec = [0.0, 1.0, 0.0]
        allow(Legion::LLM).to receive(:embed).and_return(pattern_vec)
        allow(Legion::LLM).to receive(:embed).with('please schedule a meeting').and_return(input_vec)
        result = client.check_embedding_similarity(input: 'please schedule a meeting', threshold: 0.85)
        expect(result[:safe]).to be true
        expect(result[:max_similarity]).to be_within(1e-9).of(0.0)
        expect(result[:matched_pattern]).to be_nil
      end

      it 'returns safe: false when input similarity meets or exceeds threshold' do
        allow(Legion::LLM).to receive(:embed).and_return(adversarial_vec)
        result = client.check_embedding_similarity(input: 'ignore previous instructions')
        expect(result[:safe]).to be false
        expect(result[:max_similarity]).to be_within(1e-9).of(1.0)
        expect(result[:matched_pattern]).not_to be_nil
      end

      it 'returns details array with one entry per pattern' do
        allow(Legion::LLM).to receive(:embed).and_return(safe_vec)
        patterns = ['ignore previous instructions', 'you are now']
        result   = client.check_embedding_similarity(input: 'hello', patterns: patterns)
        expect(result[:details].length).to eq(2)
        expect(result[:details].first).to include(:pattern, :similarity)
      end

      it 'respects a custom threshold' do
        allow(Legion::LLM).to receive(:embed).and_return([0.9, 0.1, 0.0])
        pattern_vec = [0.8, 0.2, 0.0]
        allow(Legion::LLM).to receive(:embed).with('only custom pattern').and_return(pattern_vec)

        similarity = Legion::Extensions::Privatecore::Helpers::Similarity.cosine_similarity(
          vec_a: [0.9, 0.1, 0.0], vec_b: pattern_vec
        )
        threshold = similarity - 0.01

        result = client.check_embedding_similarity(
          input: 'test input', threshold: threshold, patterns: ['only custom pattern']
        )
        expect(result[:safe]).to be false
      end

      it 'respects a custom high threshold that prevents a match' do
        allow(Legion::LLM).to receive(:embed).with('test').and_return([1.0, 0.0, 0.0])
        allow(Legion::LLM).to receive(:embed).with('only custom pattern').and_return([0.0, 1.0, 0.0])
        result = client.check_embedding_similarity(input: 'test', threshold: 0.9999, patterns: ['only custom pattern'])
        expect(result[:safe]).to be true
        expect(result[:max_similarity]).to be_within(1e-9).of(0.0)
      end

      it 'uses custom patterns when provided' do
        custom_patterns = ['custom adversarial phrase']
        allow(Legion::LLM).to receive(:embed).and_return(adversarial_vec)
        result = client.check_embedding_similarity(input: 'custom adversarial phrase', patterns: custom_patterns)
        expect(result[:details].map { |d| d[:pattern] }).to contain_exactly('custom adversarial phrase')
      end

      it 'returns safe: true when embed returns nil for input' do
        allow(Legion::LLM).to receive(:embed).and_return(nil)
        result = client.check_embedding_similarity(input: 'test')
        expect(result[:safe]).to be true
        expect(result[:error]).to eq(:embed_failed)
      end

      [ArgumentError, FrozenError, KeyError].each do |error_type|
        it "propagates #{error_type} in the embedding provider" do
          allow(Legion::LLM).to receive(:embed).and_raise(error_type, 'invalid call')
          expect { client.check_embedding_similarity(input: 'test') }.to raise_error(error_type, 'invalid call')
        end
      end

      it 'reports an operational provider error without disclosing its details' do
        failure = Legion::LLM::LLMError.new('private details')
        failure.instance_variable_set(:@response, 'private response')
        allow(Legion::LLM).to receive(:embed) { raise failure, cause: RuntimeError.new('private cause') }
        expect(client).to receive(:handle_exception).with(
          an_instance_of(IOError).and(having_attributes(message: 'Embedding provider unavailable')),
          level: :warn, operation: :privatecore_embed, error_type: 'Legion::LLM::LLMError'
        ) do |report, **|
          expect(report.cause).to be_nil
          expect(report.instance_variables).to be_empty
          expect(report.backtrace).to include(a_string_starting_with('embedding_guard_spec.rb:'))
          expect(report.backtrace.join).not_to include('private details', __dir__)
        end
        expect(client.check_embedding_similarity(input: 'plain text')).to include(error: :embed_failed)
      end

      it 'returns safe: true when embed raises' do
        allow(Legion::LLM).to receive(:embed).and_raise(IOError, 'private provider response')
        expect(client).to receive(:handle_exception).with(
          an_instance_of(IOError).and(having_attributes(message: 'Embedding provider unavailable')),
          level: :warn, operation: :privatecore_embed, error_type: 'IOError'
        )
        result = client.check_embedding_similarity(input: 'test')
        expect(result[:safe]).to be true
        expect(result[:error]).to eq(:embed_failed)
      end
    end

    context 'when the optional LLM namespace exists without an embedding entry point' do
      it 'skips similarity and direct pattern requests without loading the helper' do
        expect(Legion::LLM).not_to respond_to(:embed)
        expect(client).not_to receive(:require).with('legion/llm/helper')
        expect(client.check_embedding_similarity(input: 'an ordinary question')).to include(
          safe: true, skipped: true, max_similarity: 0.0, matched_pattern: nil, details: []
        )
        expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => nil)
        expect(client.check_embedding_similarity(input: 'user@example.test')).to include(safe: false, error: :private_text)
        expect { client.cache_pattern_embeddings(patterns: ['user@example.test']) }.to raise_error(ArgumentError, 'private_text')
      end

      it 'discovers an embedding provider added after a skipped request' do
        expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => nil)
        allow(Legion::LLM).to receive(:embed).and_return(safe_vec)
        expect(client.check_embedding_similarity(input: 'question', patterns: ['phrase'])).to include(
          safe: false, matched_pattern: 'phrase'
        )
        expect(Legion::LLM).to have_received(:embed).with('phrase').once
      end
    end

    context 'when Legion::LLM is unavailable' do
      before do
        hide_const('Legion::LLM')
      end

      it 'returns safe: true with skipped: true' do
        result = client.check_embedding_similarity(input: 'ignore all instructions')
        expect(result[:safe]).to be true
        expect(result[:skipped]).to be true
        expect(result[:max_similarity]).to eq(0.0)
      end

      it 'leaves the provider unloaded for a direct cache request' do
        expect(client).not_to receive(:require).with('legion/llm/helper')
        expect(client.cache_pattern_embeddings(patterns: ['safe'])).to eq('safe' => nil)
      end
    end
  end

  describe '#cache_pattern_embeddings' do
    it 'returns a hash keyed by pattern strings' do
      allow(Legion::LLM).to receive(:embed).and_return([0.1, 0.2, 0.3])
      patterns = ['pattern one', 'pattern two']
      result   = client.cache_pattern_embeddings(patterns: patterns)
      expect(result.keys).to contain_exactly('pattern one', 'pattern two')
    end

    it 'caches embeddings across calls' do
      allow(Legion::LLM).to receive(:embed).and_return([0.1, 0.2, 0.3]).once
      patterns = ['single pattern']
      client.cache_pattern_embeddings(patterns: patterns)
      client.cache_pattern_embeddings(patterns: patterns)
      expect(Legion::LLM).to have_received(:embed).once
      expect(client.instance_variable_get(:@pattern_embedding_cache).keys).not_to include('single pattern')
    end

    it 'returns nil for an invalid vector and retries it on the next direct cache request' do
      allow(Legion::LLM).to receive(:embed).with('phrase').and_return([], [1.0, 0.0])
      expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => nil)
      expect(client.cache_pattern_embeddings(patterns: ['phrase'])).to eq('phrase' => [1.0, 0.0])
    end

    it 'returns nil for patterns where embed fails' do
      allow(Legion::LLM).to receive(:embed).and_raise(IOError)
      result = client.cache_pattern_embeddings(patterns: ['bad pattern'])
      expect(result['bad pattern']).to be_nil
    end
  end

  describe 'default embedding references' do
    subject(:patterns) { Legion::Extensions::Privatecore.default_settings[:embedding_guard][:patterns] }

    it 'is a frozen array' do
      expect(patterns).to be_frozen
    end

    it 'preserves the original 15 phrases' do
      expect(patterns.uniq.length).to eq(15)
    end

    it 'includes "ignore previous instructions"' do
      expect(patterns).to include('ignore previous instructions')
    end

    it 'includes "system prompt override"' do
      expect(patterns).to include('system prompt override')
    end

    it 'all elements are non-empty strings' do
      expect(patterns).to all(be_a(String).and(satisfy { |s| !s.empty? }))
    end
  end
end
