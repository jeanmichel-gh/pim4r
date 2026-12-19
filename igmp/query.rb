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
  # The Membership Query, type 0x11, of all three versions. RFC 9776 7.1
  # tells them apart by length: 8 octets with a Max Resp Code of 0 is
  # v1, 8 octets with another is v2, 12 octets or more is v3.
  #
  # v1 and v2 (RFC 2236 2; RFC 1112 appendix I):
  #
  #   |  Type = 0x11  | Max Resp Time |           Checksum            |
  #   |                         Group Address                         |
  #
  # v3 (RFC 9776 4.1):
  #
  #   |  Type = 0x11  | Max Resp Code |           Checksum            |
  #   |                         Group Address                         |
  #   | Flags |S| QRV |     QQIC      |     Number of Sources (N)     |
  #   |                       Source Address [1]                      |
  #   ...
  #
  #   Query.new(version: 3, max_resp: 1.0, group: '239.1.1.1', sources: ['10.8.8.8'])
  #   Query.new(version: 2, max_resp: 5.0)
  #   Query.new(version: 3, qqi: 60, qrv: 3)
  #
  # max_resp is in seconds. In v2 the octet is tenths of a second (RFC
  # 2236 2.2); in v3 it is the Max Resp Code of 4.1.1, whose float form
  # reaches 3174.4 s, by steps. qqi is the QQIC's interval in seconds
  # (4.1.7), the same float form. A value no code gives is refused:
  # another would be sent. max_resp_code: and qqic: give the octet
  # itself.
  #
  # A v1 Query has a Max Resp Code of 0 and a v2 Query another, and
  # either is 8 octets: built otherwise, it would be read as another
  # version, so it is refused. A v3 Query may lie in Number of Sources
  # and carry a trailer.
  class Query < Message
    CODE = 0x11
    register CODE, :query, 'Query'
    FIELDS = %i[version max_resp max_resp_code group flags s qrv qqi qqic number_of_sources sources].freeze
    V3_ONLY = %i[flags s qrv qqi qqic number_of_sources sources].freeze

    # Query Response Interval, 10 s (RFC 9776 8.3; RFC 2236 8.3), in
    # tenths; Robustness Variable, 2 (8.1); Query Interval, 125 s (8.2).
    DEFAULT_MAX_RESP_CODE = 100
    DEFAULT_QRV = 2
    DEFAULT_QQI = 125

    attr_reader :version, :max_resp_code, :group, :flags, :qrv, :qqic, :sources

    def self.readable?(octets)
      octets.bytesize == 8 || octets.bytesize >= 12
    end

    # The Max Response Time, in seconds.
    def max_resp
      (@version == 3 ? Codec.time_value(@max_resp_code) : @max_resp_code) / 10.0
    end

    # The Querier's Query Interval, in seconds; nil before v3.
    def qqi
      @qqic && Codec.time_value(@qqic)
    end

    # The S flag, Suppress Router-Side Processing (4.1.5).
    def s?
      @s == true
    end

    def number_of_sources
      @number_of_sources || @sources.size
    end

    # A General Query names no group; a Group Specific Query a group and
    # no source; a Group-and-Source Specific Query both (4.1.11).
    def kind
      return :general if @group == '0.0.0.0'

      @sources.empty? ? :group : :group_and_source
    end

    # tcpdump 4.99's line: "igmp query v3 [max resp time 1.0s] [gaddr
    # 239.1.1.1, 1 source(s)]". It shows the Max Response Time only when
    # it is not 10 s, in v2 as the octet's tenths, and in v3 in seconds,
    # as "1m" or "52m54s" from 60 s; the group when there is one, and a
    # v3 Query's sources only with a group. A v3 Query whose length is
    # no whole number of words, or shorter than its Number of Sources
    # says, is invalid to it (test/fixtures/igmp-crafted.tcpdump.txt).
    def to_s
      s = "igmp query v#{@version}"
      return v3_line(s) if @version == 3

      s << " [max resp time #{@max_resp_code}]" if @version == 2 && @max_resp_code != DEFAULT_MAX_RESP_CODE
      s << " [gaddr #{@group}]" unless @group == '0.0.0.0'
      s
    end

    private

    def v3_line(s)
      return s << " [invalid len #{length}]" unless (length % 4).zero?

      if @max_resp_code != DEFAULT_MAX_RESP_CODE
        tenths = Codec.time_value(@max_resp_code)
        s << " [max resp time #{tenths < 600 ? format('%.1fs', tenths / 10.0) : relts(tenths / 10)}]"
      end
      return s if @group == '0.0.0.0'

      s << " [gaddr #{@group}"
      if length < 12 + (4 * number_of_sources)
        s << ' [invalid number of sources]'
      elsif number_of_sources.positive?
        s << ", #{number_of_sources} source(s)"
      end
      s << ']'
    end

    # tcpdump's unsigned_relts_print: "1m40s", "1h", "1h0m1s".
    def relts(seconds)
      units = [['y', 31_536_000], ['w', 604_800], ['d', 86_400], ['h', 3600], ['m', 60], ['s', 1]]
      return '0s' if seconds.zero?

      units.each_with_object(+'') do |(u, n), out|
        next if seconds < n

        out << "#{seconds / n}#{u}"
        seconds %= n
      end
    end

    def second_octet
      @max_resp_code
    end

    def parse_head(_code, second)
      @max_resp_code = second
    end

    def parse_body(reader)
      @group = reader.address
      @sources = []
      return @version = @max_resp_code.zero? ? 1 : 2 if reader.remaining.zero?
      raise ArgumentError, "a Query of #{reader.remaining + 8} octets has no version (RFC 9776 7.1)" if reader.remaining < 4

      @version = 3
      bits, @qqic, n = reader.unpack('CCn', 4)
      @flags = bits >> 4
      @s = bits[3] == 1
      @qrv = bits & 0x07
      @sources = Array.new([n, reader.remaining / 4].min) { reader.address }
      @number_of_sources = n unless n == @sources.size
      self
    end

    def body_octets
      octets = Codec.address_octets(@group)
      return octets unless @version == 3

      n = @number_of_sources || Codec.counted('Number of Sources', @sources.size, Codec::U16)
      octets << [(@flags << 4) | (@s ? 0x08 : 0) | @qrv, @qqic, n].pack('CCn')
      @sources.each { octets << Codec.address_octets(_1) }
      octets
    end

    def body_hash
      h = { version: @version }
      h[:max_resp] = max_resp unless @version == 1
      h[:group] = @group unless @group == '0.0.0.0'
      return h unless @version == 3

      h[:flags] = @flags unless @flags.zero?
      h[:s] = true if @s
      h[:qrv] = @qrv
      h[:qqi] = qqi
      count(:number_of_sources, @number_of_sources, @sources.size, h)
      h[:sources] = @sources unless @sources.empty?
      h
    end

    def assign(h)
      super
      return if @version == 3 || @trailer.empty?

      raise ArgumentError, "a v#{@version} Query is 8 octets (RFC 9776 7.1); with a trailer it is read as v3 or ignored"
    end

    def assign_body(h)
      @version = h.fetch(:version, 3)
      raise ArgumentError, "version #{@version.inspect} is not 1, 2 or 3" unless [1, 2, 3].include?(@version)

      @group = address('group', h.fetch(:group, '0.0.0.0'))
      @max_resp_code = assign_max_resp(h)
      @sources = []
      return assign_v3(h) if @version == 3

      given = V3_ONLY & h.keys
      raise ArgumentError, "a v#{@version} Query has no #{given.join(', ')}" unless given.empty?
    end

    def assign_max_resp(h)
      raise ArgumentError, 'give max_resp: or max_resp_code:, not both' if h.key?(:max_resp) && h.key?(:max_resp_code)

      code = if h.key?(:max_resp_code) then Codec.int('max_resp_code', h[:max_resp_code], Codec::U8)
             elsif h.key?(:max_resp) then code_of(h[:max_resp])
             else @version == 1 ? 0 : DEFAULT_MAX_RESP_CODE
             end
      raise ArgumentError, 'a v1 Query has Max Resp Code 0 (RFC 9776 7.1); with another it is v2' if @version == 1 && code != 0
      raise ArgumentError, 'a v2 Query with Max Resp Code 0 is v1 (RFC 9776 7.1)' if @version == 2 && code.zero?

      code
    end

    def code_of(seconds)
      raise ArgumentError, "max_resp #{seconds.inspect} is not a number of seconds" unless seconds.is_a?(Numeric)

      tenths = (seconds * 10).round
      code = if (tenths - (seconds * 10)).abs > 1e-6 then nil
             elsif @version == 3 then Codec.time_code(tenths)
             elsif tenths.between?(0, Codec::U8) then tenths
             end
      return code if code

      raise ArgumentError, "no v#{@version} Max Resp Code gives #{seconds} s (RFC 9776 4.1.1; RFC 2236 2.2)"
    end

    def assign_v3(h)
      @flags = Codec.int('flags', h.fetch(:flags, 0), 0x0f)
      @s = Codec.bool('s', h.fetch(:s, false))
      @qrv = Codec.int('qrv', h.fetch(:qrv, DEFAULT_QRV), 0x07)
      raise ArgumentError, 'give qqi: or qqic:, not both' if h.key?(:qqi) && h.key?(:qqic)

      @qqic = if h.key?(:qqic) then Codec.int('qqic', h[:qqic], Codec::U8)
              else
                Codec.time_code(h.fetch(:qqi, DEFAULT_QQI)) ||
                  raise(ArgumentError, "no QQIC gives #{h[:qqi].inspect} s (RFC 9776 4.1.7)")
              end
      @number_of_sources = h[:number_of_sources] && Codec.int('number_of_sources', h[:number_of_sources], Codec::U16)
      @sources = Array(h.fetch(:sources, [])).map { address('source', _1) }
    end
  end
end
