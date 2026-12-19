# frozen_string_literal: true

module Legion
  module Extensions
    module Privatecore
      def self.default_settings(**)
        { embedding_guard: { threshold: 0.85 } }
      end
    end
  end
end
