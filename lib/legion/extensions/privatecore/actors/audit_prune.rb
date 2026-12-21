# frozen_string_literal: true

require 'legion/extensions/actors/every'
require 'legion/extensions/privatecore/settings'

module Legion
  module Extensions
    module Privatecore
      module Actor
        class AuditPrune < Legion::Extensions::Actors::Every
          def runner_class
            Legion::Extensions::Privatecore::Runners::Privatecore
          end

          def runner_function
            'prune_audit_log'
          end

          def time(**)
            maximum = Legion::Extensions::Privatecore.default_settings[:audit_prune][:interval_seconds]
            config = settings
            prune = config.is_a?(Hash) ? config[:audit_prune] : nil
            interval = prune.is_a?(Hash) ? prune[:interval_seconds] : nil
            interval.is_a?(Integer) && interval.between?(1, maximum) ? interval : maximum
          end

          def run_now?
            false
          end

          def use_runner?
            false
          end

          def check_subtask?
            false
          end

          def generate_task?
            false
          end
        end
      end
    end
  end
end
