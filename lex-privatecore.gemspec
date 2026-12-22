# frozen_string_literal: true

require File.expand_path('lib/legion/extensions/privatecore/version', __dir__)

Gem::Specification.new do |spec|
  spec.name          = 'lex-privatecore'
  spec.version       = Legion::Extensions::Privatecore::VERSION
  spec.authors       = ['Esity']
  spec.email         = ['matthewdiverson@gmail.com']

  spec.summary       = 'LEX Private Core'
  spec.description   = 'Privacy boundary enforcement and cryptographic erasure for brain-modeled agentic AI'
  spec.homepage      = 'https://github.com/LegionIO/lex-privatecore'
  spec.license       = 'MIT'
  spec.required_ruby_version = '>= 3.4'

  spec.metadata['homepage_uri'] = spec.homepage
  spec.metadata['source_code_uri'] = 'https://github.com/LegionIO/lex-privatecore'
  spec.metadata['documentation_uri'] = 'https://github.com/LegionIO/lex-privatecore'
  spec.metadata['changelog_uri'] = 'https://github.com/LegionIO/lex-privatecore'
  spec.metadata['bug_tracker_uri'] = 'https://github.com/LegionIO/lex-privatecore/issues'
  spec.metadata['rubygems_mfa_required'] = 'true'

  spec.files = Dir.chdir(File.expand_path(__dir__)) do
    Dir.glob('{lib,spec}/**/*.rb') + %w[lex-privatecore.gemspec Gemfile LICENSE README.md CHANGELOG.md]
  end
  spec.require_paths = ['lib']

  spec.add_dependency 'legion-cache',     '>= 1.3.11'
  spec.add_dependency 'legion-crypt',     '>= 1.5.13'
  spec.add_dependency 'legion-data',      '>= 1.4.17'
  spec.add_dependency 'legion-json',      '>= 1.2.1'
  spec.add_dependency 'legion-logging',   '>= 1.5.0'
  spec.add_dependency 'legion-settings',  '>= 1.4.5'
  spec.add_dependency 'legion-transport', '>= 1.3.9'

  spec.add_dependency 'faraday', '>= 2.0'
end
