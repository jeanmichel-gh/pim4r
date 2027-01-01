#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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
