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

require 'pim/message'
require 'pim/option'

module PIM
  # Hello, type 0 (RFC 7761 4.9.2): options, each a type, a length and
  # a value.
  #
  #   Hello.new(options: [{ type: :holdtime, value: 105 },
  #                       { type: :dr_priority, value: 1 },
  #                       { type: :genid, value: 0x1234abcd }])
  #
  # Options are kept in the order they came, unknown ones and repeats
  # included.
  class Hello < Message
    register 0, :hello, 'Hello'
    FIELDS = %i[options].freeze

    attr_reader :options

    # The first option of a name (:holdtime) or type number, or nil.
    def option(key)
      @options.find { key.is_a?(Symbol) ? _1.name == key : _1.type == key }
    end

    # The holdtime option's value, or nil.
    def holdtime
      option(:holdtime)&.value
    end

    private

    def parse_body(reader)
      @options = []
      until reader.remaining.zero?
        option, used = Option.read(reader.octets, reader.pos)
        @options << option
        reader.seek(reader.pos + used)
      end
      self
    end

    def body_octets
      @options.map(&:encode).join.b
    end

    def body_hash
      { options: @options.map(&:to_hash) }
    end

    def assign_body(h)
      @options = Array(h.fetch(:options, [])).map { _1.is_a?(Option) ? _1 : Option.new(_1) }
    end
  end
end
