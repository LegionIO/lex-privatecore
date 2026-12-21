# frozen_string_literal: true

require 'legion/extensions/privatecore/version'
require 'legion/extensions/privatecore/settings'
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
      class << self
        def remote_invocable? = false
      end

      extend Legion::Extensions::Core if Legion::Extensions.const_defined? :Core, false
    end
  end
end
