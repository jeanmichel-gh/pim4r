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

require 'igmp/message'

module IGMP
  # The v1 and v2 Membership Reports, types 0x12 and 0x16 (RFC 9776
  # 4, Table 2; RFC 2236 2.1; RFC 1112 appendix I):
  #
  #   |  Type 0x12/16 |   Reserved    |           Checksum            |
  #   |                         Group Address                         |
  #
  #   Report.new(version: 2, group: '239.2.2.2')
  #
  # The second octet is the v2 Max Resp Time, "set to zero by the
  # sender and ignored by receivers" outside a Query (RFC 2236 2.2), and
  # unused in v1: reserved here. Octets past the first 8 are the
  # trailer, which a receiver ignores (RFC 2236 2.5).
  class Report < Message
    CODES = { 1 => 0x12, 2 => 0x16 }.freeze
    register CODES.values, :report, 'Report'
    FIELDS = %i[version reserved group].freeze

    attr_reader :version, :reserved, :group

    def type
      CODES.fetch(@version)
    end

    def title
      "v#{@version} Report"
    end

    # tcpdump 4.99's line: "igmp v2 report 239.2.2.2".
    def to_s
      "igmp v#{@version} report #{@group}"
    end

    private

    def second_octet
      @reserved
    end

    def parse_head(code, second)
      @version = CODES.key(code) || raise(ArgumentError, format('type 0x%<c>02x is not a v1 or v2 Report', c: code))
      @reserved = second
    end

    def parse_body(reader)
      @group = reader.address
      self
    end

    def body_octets
      Codec.address_octets(@group)
    end

    def body_hash
      h = { version: @version }
      h[:reserved] = @reserved unless @reserved.zero?
      h[:group] = @group
      h
    end

    def assign_body(h)
      by_type = CODES.key(h[:type])
      @version = h.fetch(:version) { by_type || raise(ArgumentError, 'a v1 or v2 Report needs version: or its type code') }
      raise ArgumentError, "version #{@version.inspect} is not 1 or 2" unless CODES.key?(@version)
      raise ArgumentError, format('type 0x%<t>02x is a v%<b>d Report, not v%<v>d', t: h[:type], b: by_type, v: @version) if by_type && by_type != @version

      @reserved = Codec.int('reserved', h.fetch(:reserved, 0), Codec::U8)
      @group = address('group', h.fetch(:group) { raise ArgumentError, 'a Report needs group:' })
    end
  end

  # The v2 Leave Group, type 0x17 (RFC 2236 2.1, 9776 Table 2), sent to
  # 224.0.0.2:
  #
  #   |  Type = 0x17  |   Reserved    |           Checksum            |
  #   |                         Group Address                         |
  #
  #   Leave.new(group: '239.2.2.2')
  class Leave < Message
    CODE = 0x17
    register CODE, :leave, 'Leave'
    FIELDS = %i[reserved group].freeze

    attr_reader :reserved, :group

    # tcpdump 4.99's line: "igmp leave 239.2.2.2".
    def to_s
      "igmp leave #{@group}"
    end

    private

    def second_octet
      @reserved
    end

    def parse_head(_code, second)
      @reserved = second
    end

    def parse_body(reader)
      @group = reader.address
      self
    end

    def body_octets
      Codec.address_octets(@group)
    end

    def body_hash
      h = {}
      h[:reserved] = @reserved unless @reserved.zero?
      h[:group] = @group
      h
    end

    def assign_body(h)
      @reserved = Codec.int('reserved', h.fetch(:reserved, 0), Codec::U8)
      @group = address('group', h.fetch(:group) { raise ArgumentError, 'a Leave needs group:' })
    end
  end
end
