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

require 'pim/capture/field'
require 'igmp'

module PIM
  module Capture
    # One IGMP message's fields, walked from its octets as they came, so
    # a field's offset is where the wire has it even when a count lies:
    # the header of RFC 9776 4.1 and 4.2 and RFC 2236 2, then each type's
    # body. base is where the message starts in the frame. What a count
    # promised and the octets lack becomes a "truncated" field and an
    # error; octets past the message, "additional data" (RFC 9776 4.1.10,
    # 4.2.12; RFC 2236 2.5). It never raises.
    #
    #   field, errors = Capture.dissect_igmp(octets, base: 38)
    module_function

    def dissect_igmp(octets, base: 0)
      w = IgmpWalker.new(octets.b, base)
      [w.message, w.errors]
    end

    class IgmpWalker
      class Short < StandardError; end

      QUERY = 0x11
      V3_REPORT = 0x22
      # The v1 Report, the v2 Report and the Leave: a group and nothing
      # more (RFC 2236 2).
      GROUP_ONLY = [0x12, 0x16, 0x17].freeze

      attr_reader :errors

      def initialize(octets, base)
        @b = octets
        @base = base
        @errors = []
        @at = 0
      end

      def message
        return f('truncated', 0, @b.bytesize, hex(0, @b.bytesize)).tap { short(0, 4, 'IGMP header') } if @b.bytesize < 4

        type = u8(0)
        kids = [num('type', 0, 1, format('0x%02x %s', type, title)), second(type), checksum]
        off = 4
        begin
          off = body(type, kids)
        rescue Short => e
          @errors << e.message
          kids << f('truncated', @at, @b.bytesize - @at, hex(@at, @b.bytesize - @at)) if @at < @b.bytesize
          off = @b.bytesize
        end
        if off < @b.bytesize
          kids << f('additional data', off, @b.bytesize - off, hex(off, @b.bytesize - off), 'octets past the message')
        end
        f("IGMP #{title}", 0, @b.bytesize, nil, summary, children: kids)
      end

      private

      def title
        IGMP::Message.new(@b).title
      rescue StandardError
        'Unknown Type'
      end

      def summary
        IGMP::Message.new(@b).to_s
      rescue StandardError
        nil
      end

      def version
        return 3 if @b.bytesize >= 12

        u8(1).zero? ? 1 : 2
      end

      # The second octet is the type's: a Query's Max Resp Code (RFC
      # 9776 4.1.1: a v3 code of 128 or more is a float, in tenths of a
      # second; RFC 2236 2.2: v2's in tenths; a v1 Query's is 0), a v3
      # Report's Reserved (4.2.1), and in v1 and v2 messages the Max
      # Response Time, unused but in a Query (RFC 2236 2.2).
      def second(type)
        code = u8(1)
        case type
        when QUERY
          tenths = version == 3 ? IGMP::Codec.time_value(code) : code
          num('max resp code', 1, 1, "#{format('%.1f', tenths / 10.0)} s")
        when V3_REPORT then num('reserved', 1, 1)
        when *GROUP_ONLY then num('max resp time', 1, 1)
        else num('code', 1, 1)
        end
      end

      # 4.1.2, 4.2.2: the whole message, its additional data too. A wrong
      # one is Validation's finding, as PIM's is.
      def checksum
        ok = IGMP::Codec.checksum(@b).zero?
        num('checksum', 2, 2, format('0x%04x%s', u16(2), ok ? '' : ' wrong'))
      end

      # Each type's body from octet 4; answers where it ends.
      def body(type, kids)
        case type
        when QUERY then query(kids)
        when *GROUP_ONLY then group(kids)
        when V3_REPORT then v3_report(kids)
        else 4
        end
      end

      def address(name, off) = f(name, off, 4, hex(off, 4), @b.byteslice(off, 4).bytes.join('.'))

      # RFC 2236 2.4: the group address, 0 in a General Query.
      def group(kids)
        need(4, 4, 'group address')
        kids << address('group address', 4)
        8
      end

      # A Query of 8 octets is v1 or v2 (RFC 9776 7.1); of 12 or more, v3
      # (4.1). One of 9 to 11 is neither, and Validation says so: its
      # octets past the group are additional data.
      def query(kids)
        return group(kids) if @b.bytesize < 12

        kids << address('group address', 4)
        w = u8(8)
        kids << f('Flags, S and QRV', 8, 1, w, "S #{w[3]}, QRV #{w & 0x07}",
                  children: [f('flags', 8, 1, w >> 4, nil, mask: 0xf0), f('S flag', 8, 1, w[3], w[3].to_s, mask: 0x08),
                             f('QRV', 8, 1, w & 0x07, (w & 0x07).to_s, mask: 0x07)])
        kids << num('QQIC', 9, 1, "#{IGMP::Codec.time_value(u8(9))} s")
        n = u16(10)
        kids << num('number of sources', 10, 2)
        sources(kids, 12, n, 'source address')
      end

      def sources(kids, off, n, name)
        n.times do |i|
          need(off, 4, "#{name} [#{i + 1}] of #{n}")
          kids << address("#{name} [#{i + 1}]", off)
          off += 4
        end
        off
      end

      # 4.2: Flags, Number of Group Records, then each record (Figure 5).
      def v3_report(kids)
        need(4, 4, 'v3 Report flags and record count')
        kids << num('flags', 4, 2)
        m = u16(6)
        kids << num('number of group records', 6, 2)
        off = 8
        m.times { |i| off = record(kids, off, i + 1, m) }
        off
      end

      # 4.2.5 to 4.2.11: Record Type, Aux Data Len in 32-bit words,
      # Number of Sources, Multicast Address, the sources, the aux data.
      def record(kids, off, i, m)
        need(off, 8, "group record #{i} of #{m}")
        type = u8(off)
        aux = u8(off + 1)
        n = u16(off + 2)
        name = IGMP::GroupRecord::TYPES.fetch(type, nil)
        sub = [num('record type', off, 1, name ? "#{type} #{name.upcase}" : "#{type} unknown"),
               num('aux data len', off + 1, 1, "#{aux} words"), num('number of sources', off + 2, 2),
               address('multicast address', off + 4)]
        kids << f("group record #{i}", off, [8 + (4 * n) + (4 * aux), @b.bytesize - off].min, nil,
                  "#{name ? name.upcase : type} #{@b.byteslice(off + 4, 4).bytes.join('.')}", children: sub)
        at = sources(sub, off + 8, n, 'source address')
        if aux.positive?
          need(at, 4 * aux, "group record #{i}'s auxiliary data")
          sub << f('auxiliary data', at, 4 * aux, hex(at, 4 * aux))
        end
        at + (4 * aux)
      end

      def need(off, len, what)
        return if off + len <= @b.bytesize

        @at = [off, @b.bytesize].min
        raise Short, "#{what}: needs #{len} octets at #{@base + off}, the message ends at #{@base + @b.bytesize}"
      end

      def short(off, len, what)
        @errors << "#{what}: needs #{len} octets at #{@base + off}, the message ends at #{@base + @b.bytesize}"
      end

      def f(name, off, len, value = nil, show = nil, **k) = Capture.field(name, @base + off, len, value, show, **k)
      def num(name, off, len, show = nil) = f(name, off, len, len == 1 ? u8(off) : u16(off), show)
      def u8(off) = @b.getbyte(off)
      def u16(off) = @b.byteslice(off, 2).unpack1('n')
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))
    end
  end
end
