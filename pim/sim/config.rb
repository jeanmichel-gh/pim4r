#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of PIM4R.
#
# PIM4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# PIM4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with PIM4R.  If not, see <http://www.gnu.org/licenses/>.
#++

require 'yaml'
require 'pim/daemon/config'

module PIM
  module Sim
    # pim4r-sim's file, optional:
    #
    #   api: 127.0.0.1:8080     its HTTP API (the loopback by default)
    #
    # An injector keeps no router from a file, so pim4rd's keys are
    # refused by name, as ldp4r-sim refuses ldp4rd's: its neighbor comes
    # from POST /api/neighbor, one at a time.
    class Config
      class Error < StandardError; end

      KEYS = %w[api].freeze
      DAEMON_KEYS = Daemon::Config::TOP

      attr_reader :api

      def self.load(path)
        new(YAML.safe_load(File.read(path), filename: path) || {})
      rescue Psych::SyntaxError, SystemCallError => e
        raise Error, e.message
      end

      def initialize(hash = {})
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        daemon = h.keys & DAEMON_KEYS
        raise Error, "#{daemon.join(', ')}: that is pim4rd's file; pim4r-sim's neighbor comes from POST /api/neighbor" unless daemon.empty?

        unknown = h.keys - KEYS
        raise Error, "unknown key #{unknown.join(', ')}; pim4r-sim's file takes #{KEYS.join(', ')}" unless unknown.empty?

        @api = (h['api'] || '127.0.0.1:8080').to_s
      end
    end
  end
end
