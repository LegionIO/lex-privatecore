# frozen_string_literal: true

require 'digest/sha2'
require 'faraday'
require 'legion/logging'
require 'legion/extensions/privatecore/settings'
require 'legion/extensions/privatecore/helpers/private_text'
require 'legion/extensions/privatecore/helpers/similarity'

module Legion
  module Extensions
    module Privatecore
      module Runners
        module EmbeddingGuard
          include Legion::Logging::Helper
          include Legion::Settings::Helper
          extend self

          def check_embedding_similarity(input:, threshold: nil, patterns: nil, **)
            config = settings
            guard = config.is_a?(Hash) ? config[:embedding_guard] : nil
            if guard.is_a?(Hash)
              threshold = guard[:threshold] if threshold.nil?
              patterns = guard[:patterns] if patterns.nil?
            end

            input = input.dup.freeze if input.is_a?(String)
            effective_patterns = pattern_snapshot(patterns: patterns)
            unless Legion::Extensions::Privatecore::Helpers::PrivateText.eligible?(text: input) && effective_patterns
              return { safe: false, skipped: true, error: :private_text, matched_pattern: nil, details: [] }
            end

            unless threshold.is_a?(Numeric) && threshold.real? && threshold.finite? && threshold.between?(0, 1)
              return { success: false, safe: false, skipped: true, error: :invalid_threshold, matched_pattern: nil, details: [] }
            end

            unless embedding_available?
              log.debug '[privatecore] embedding guard: embedding provider unavailable, skipping'
              return { safe: true, max_similarity: 0.0, matched_pattern: nil, details: [], skipped: true }
            end

            input_vec = embed(text: input)
            if input_vec.nil?
              log.warn '[privatecore] embedding guard: failed to embed input'
              return { safe: true, max_similarity: 0.0, matched_pattern: nil, details: [], error: :embed_failed }
            end

            similarity_report(input_vec: input_vec, patterns: effective_patterns, threshold: threshold)
          end

          def cache_pattern_embeddings(patterns:, **opts)
            checked = pattern_snapshot(patterns: patterns)
            raise ArgumentError, 'private_text' unless checked

            # Keep derived vectors on this client only. A configured cache
            # driver may send its keys or values outside the process.
            @pattern_embedding_cache ||= {}
            checked.uniq.to_h do |pattern|
              key = Digest::SHA256.hexdigest(pattern)
              vector = if @pattern_embedding_cache.key?(key)
                         @pattern_embedding_cache[key]
                       else
                         embed(text: pattern, stage: :pattern)
                       end
              if usable_vector?(vector: vector, dimensions: opts[:dimensions])
                @pattern_embedding_cache[key] = vector
              else
                @pattern_embedding_cache.delete(key)
                vector = nil
              end
              [pattern, vector]
            end
          end

          private

          def similarity_report(input_vec:, patterns:, threshold:, **)
            return { safe: false, skipped: true, error: :embed_failed, matched_pattern: nil, details: [] } unless usable_vector?(vector: input_vec)

            pattern_vecs = cache_pattern_embeddings(patterns: patterns, dimensions: input_vec.length)
            unless patterns.all? { |pattern| usable_vector?(vector: pattern_vecs[pattern], dimensions: input_vec.length) }
              return { safe: false, skipped: true, error: :embed_failed, matched_pattern: nil, details: [] }
            end

            details      = compute_similarities(input_vec, patterns, pattern_vecs)
            max_entry    = details.max_by { |d| d[:similarity] }
            max_sim      = max_entry[:similarity]
            matched      = max_entry[:pattern] if max_sim >= threshold
            safe         = matched.nil?

            log.debug "[privatecore] embedding guard: max_similarity=#{max_sim.round(4)} threshold=#{threshold} safe=#{safe}"
            log.warn '[privatecore] adversarial input detected via embedding' unless safe

            { safe: safe, max_similarity: max_sim, matched_pattern: matched, details: details }
          end

          # This private predicate is not a callable runner operation.
          # rubocop:disable Legion/Extension/RunnerReturnHash
          def usable_vector?(vector:, dimensions: nil)
            return false unless vector.is_a?(Array) && !vector.empty?
            return false if dimensions && vector.length != dimensions
            return false unless vector.all? { |component| component.is_a?(Numeric) && component.real? && component.finite? }

            magnitude = vector.sum { |component| component * component }
            magnitude.finite? && magnitude.positive?
          end
          # rubocop:enable Legion/Extension/RunnerReturnHash

          # Keep the checked strings stable while a provider call is in flight.
          def pattern_snapshot(patterns:)
            return unless patterns.is_a?(Array)

            snapshots = patterns.map do |pattern|
              break unless pattern.is_a?(String)

              snapshot = pattern.dup.freeze
              break unless Legion::Extensions::Privatecore::Helpers::PrivateText.eligible?(text: snapshot)

              snapshot
            end
            snapshots.freeze if snapshots && !snapshots.empty?
          end

          # Loading only settings or errors creates the optional legion-llm
          # namespace before its embedding entry point is available.
          def embedding_available?
            defined?(Legion::LLM) && Legion::LLM.respond_to?(:embed)
          end

          def embed(text:, stage: :input, **)
            # The provider can be loaded after Privatecore. Keep its optional
            # helper off the runner's public method list.
            return unless embedding_available?

            @embedding_provider ||= begin
              require 'legion/llm/helper'
              Object.new.extend(Legion::LLM::Helper)
            end
            # Legion::LLM returns a vector with provider metadata. Older clients
            # can return the numeric array directly. Cache only the vector.
            log.unknown "action=gaia_llm_call source=lex-privatecore operation=embedding_guard api=embed stage=#{stage} input_bytes=#{text.bytesize}"
            result = @embedding_provider.llm_embed(text)
            vector = result.is_a?(Hash) ? result[:vector] : result
            vector if vector.is_a?(Array)
          rescue IOError, SystemCallError, Faraday::Error, Legion::LLM::LLMError => e
            # Provider errors can retain response bodies and credentials in
            # instance variables and causes even after changing their message.
            report = IOError.new('Embedding provider unavailable')
            report.set_backtrace(Array(e.backtrace_locations).map do |frame|
              "#{File.basename(frame.path)}:#{frame.lineno}:in '#{frame.base_label}'"
            end)
            handle_exception(report, level: :warn, operation: :privatecore_embed, error_type: e.class.name)
            nil
          end

          def compute_similarities(input_vec, patterns, pattern_vecs)
            patterns.map do |pattern|
              pvec = pattern_vecs[pattern]
              sim  = Legion::Extensions::Privatecore::Helpers::Similarity.cosine_similarity(vec_a: input_vec, vec_b: pvec)
              { pattern: pattern, similarity: sim }
            end
          end
        end
      end
    end
  end
end
