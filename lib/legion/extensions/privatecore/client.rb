# frozen_string_literal: true

require 'legion/extensions/privatecore/helpers/patterns'
require 'legion/extensions/privatecore/helpers/private_text'
require 'legion/extensions/privatecore/helpers/redactor'
require 'legion/extensions/privatecore/helpers/ner_client'
require 'legion/extensions/privatecore/helpers/boundary'
require 'legion/extensions/privatecore/helpers/erasure'
require 'legion/extensions/privatecore/helpers/similarity'
require 'legion/extensions/privatecore/runners/privatecore'
require 'legion/extensions/privatecore/runners/embedding_guard'

module Legion
  module Extensions
    module Privatecore
      class Client
        include Legion::Extensions::Privatecore::Runners::Privatecore
        include Legion::Extensions::Privatecore::Runners::EmbeddingGuard

        def initialize(**)
          @erasure_engine = Legion::Extensions::Privatecore::Helpers::Erasure.new
        end

        def segments(**)
          [:privatecore]
        end

        private

        attr_reader :erasure_engine
      end
    end
  end
end
