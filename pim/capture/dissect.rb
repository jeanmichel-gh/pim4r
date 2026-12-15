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

require 'ipaddr'
require 'socket'
require 'pim/capture/field'
require 'pim/message'
require 'pim/option'

module PIM
  module Capture
    # One PIM message's fields, walked from its octets as they came, so a
    # field's offset is where the wire has it even when a count or a
    # length lies: the header of RFC 7761 4.9, then each type's body
    # (4.9.2 to 4.9.9), the encoded addresses of 4.9.1 with their own
    # fields. base is where the message starts in the frame. What runs
    # past the octets becomes a "truncated" field and an error; octets
    # past the body, "data". It never raises.
    #
    #   fields, errors = Capture.dissect(octets, base: 34)
    module_function

    def dissect(octets, base: 0)
      w = Walker.new(octets.b, base)
      [w.message, w.errors]
    end

    class Walker
      # A count or a length ran past the octets.
      class Short < StandardError; end

      attr_reader :errors

      def initialize(octets, base)
        @b = octets
        @base = base
        @errors = []
      end

      def message
        return f('truncated', 0, @b.bytesize, hex(0, @b.bytesize)).tap { short(0, 4, 'PIM header') } if @b.bytesize < 4

        type = u8(0) & 0x0f
        kids = [f('version', 0, 1, u8(0) >> 4, (u8(0) >> 4).to_s, mask: 0xf0),
                f('type', 0, 1, type, "#{type} #{title(type)}", mask: 0x0f),
                num('reserved', 1, 1), num('checksum', 2, 2, format('0x%04x', u16(2)))]
        off = 4
        begin
          off = body(type, kids)
        rescue Short => e
          @errors << e.message
          kids << f('truncated', @at, @b.bytesize - @at, hex(@at, @b.bytesize - @at)) if @at < @b.bytesize
          off = @b.bytesize
        end
        kids << f('data', off, @b.bytesize - off, hex(off, @b.bytesize - off), 'octets past the message') if off < @b.bytesize
        f("PIM #{title(type)}", 0, @b.bytesize, nil, summary, children: kids)
      end

      private

      def title(type)
        k = Message::REGISTRY[type]
        k ? k.title : Message::Unknown::OTHER_TITLES.fetch(type, 'Unknown Type')
      end

      def summary
        Message.new(@b).to_s
      rescue StandardError
        nil
      end

      # Each type's body from octet 4; answers where it ends.
      def body(type, kids)
        case type
        when 0 then hello(kids)
        when 1 then register(kids)
        when 2 then register_stop(kids)
        when 3, 6, 7 then join_prune(kids)
        when 4 then bootstrap(kids)
        when 5 then assert(kids)
        when 8 then candidate_rp(kids)
        else 4
        end
      end

      # ---- 4.9.2 Hello: options, each type, length and value.
      def hello(kids)
        off = 4
        while off < @b.bytesize
          need(off, 4, 'Hello option header')
          type = u16(off)
          len = u16(off + 2)
          need(off + 4, len, "Hello option #{type}'s value")
          sub = [num('option type', off, 2), num('option length', off + 2, 2)]
          sub << f('value', off + 4, len, hex(off + 4, len)) if len.positive?
          kids << f(option_title(type), off, 4 + len, nil, option_show(off, 4 + len), children: sub)
          off += 4 + len
        end
        off
      end

      def option_title(type)
        "#{Option::REGISTRY[type]&.title || 'Unknown'} Option"
      end

      def option_show(off, len)
        Option.new(@b.byteslice(off, len)).to_s
      rescue StandardError
        nil
      end

      # ---- 4.9.3 Register: the B and N bits, then the packet.
      def register(kids)
        need(4, 4, 'Register flags')
        w = u32(4)
        kids << f('flags', 4, 4, w, [('Border' if w[31] == 1), ('Null' if w[30] == 1)].compact.join(' '),
                  children: [f('B bit', 4, 1, w[31], w[31].to_s, mask: 0x80), f('N bit', 4, 1, w[30], w[30].to_s, mask: 0x40),
                             f('reserved', 4, 4, w & 0x3fff_ffff, nil, mask: 0x3fff_ffff)])
        kids << inner(8) if @b.bytesize > 8
        @b.bytesize
      end

      # The Register's packet: its IP header, then what it carries.
      def inner(off)
        len = @b.bytesize - off
        version = u8(off) >> 4
        sub = []
        if version == 4 && len >= 20
          ihl = (u8(off) & 0x0f) * 4
          src = @b.byteslice(off + 12, 4).bytes.join('.')
          dst = @b.byteslice(off + 16, 4).bytes.join('.')
          sub << f('IPv4', off, [ihl, len].min, nil, "#{src} > #{dst}",
                   children: [f('version', off, 1, version, '4', mask: 0xf0),
                              f('header length', off, 1, u8(off) & 0x0f, "#{ihl} octets", mask: 0x0f),
                              num('total length', off + 2, 2), num('TTL', off + 8, 1), num('protocol', off + 9, 1),
                              num('header checksum', off + 10, 2, format('0x%04x', u16(off + 10))),
                              f('source', off + 12, 4, hex(off + 12, 4), src),
                              f('destination', off + 16, 4, hex(off + 16, 4), dst)])
          sub << f('payload', off + ihl, len - ihl, hex(off + ihl, len - ihl)) if ihl < len
        elsif version == 6 && len >= 40
          src = ip6(off + 8)
          dst = ip6(off + 24)
          sub << f('IPv6', off, 40, nil, "#{src} > #{dst}",
                   children: [f('version', off, 1, version, '6', mask: 0xf0), num('payload length', off + 4, 2),
                              num('next header', off + 6, 1), num('hop limit', off + 7, 1),
                              f('source', off + 8, 16, hex(off + 8, 16), src),
                              f('destination', off + 24, 16, hex(off + 24, 16), dst)])
          sub << f('payload', off + 40, len - 40, hex(off + 40, len - 40)) if len > 40
        end
        f('packet', off, len, sub.empty? ? hex(off, len) : nil, nil, children: sub)
      end

      # ---- 4.9.4 Register-Stop: group, source.
      def register_stop(kids)
        off = address(kids, 'group', :group, 4)
        address(kids, 'source', :unicast, off)
      end

      # ---- 4.9.5 Join/Prune (and PIM-DM's Graft, Graft-Ack: RFC 3973
      # 4.7.4, the same layout): the upstream neighbor, the counts, the
      # holdtime, each group with its joined and pruned sources.
      def join_prune(kids)
        off = address(kids, 'upstream neighbor', :unicast, 4)
        need(off, 4, 'Join/Prune header')
        groups = u8(off + 1)
        kids << num('reserved', off, 1) << num('groups', off + 1, 1) << num('holdtime', off + 2, 2, "#{u16(off + 2)} s")
        off += 4
        groups.times do |i|
          start = off
          sub = []
          off = address(sub, 'group', :group, off)
          need(off, 4, "group #{i + 1}'s counts")
          joined = u16(off)
          pruned = u16(off + 2)
          sub << num('joined sources', off, 2) << num('pruned sources', off + 2, 2)
          off += 4
          joined.times { off = address(sub, 'joined source', :source, off) }
          pruned.times { off = address(sub, 'pruned source', :source, off) }
          kids << f("group #{i + 1}", start, off - start, nil, sub.first[:show], children: sub)
        end
        off
      end

      # ---- 4.9.6 Assert: group, source, the RPT bit and preference, metric.
      def assert(kids)
        off = address(kids, 'group', :group, 4)
        off = address(kids, 'source', :unicast, off)
        need(off, 8, 'Assert metric')
        w = u32(off)
        kids << f('RPT bit', off, 4, w[31], w[31].to_s, mask: 0x8000_0000)
        kids << f('metric preference', off, 4, w & 0x7fff_ffff, (w & 0x7fff_ffff).to_s, mask: 0x7fff_ffff)
        kids << num('metric', off + 4, 4)
        off + 8
      end

      # ---- RFC 5059 4.1 Bootstrap: the fragment tag, hash mask length,
      # BSR priority and address, then each group with its RPs.
      def bootstrap(kids)
        need(4, 4, 'Bootstrap header')
        kids << num('fragment tag', 4, 2, format('0x%04x', u16(4))) << num('hash mask length', 6, 1) <<
          num('BSR priority', 7, 1)
        off = address(kids, 'BSR address', :unicast, 8)
        n = 0
        while off < @b.bytesize
          n += 1
          start = off
          sub = []
          off = address(sub, 'group', :group, off)
          need(off, 4, "group #{n}'s RP counts")
          rps = u8(off + 1)
          sub << num('RP count', off, 1) << num('fragment RP count', off + 1, 1) << num('reserved', off + 2, 2)
          off += 4
          rps.times do |r|
            s = off
            rp = []
            off = address(rp, 'RP address', :unicast, off)
            need(off, 4, "RP #{r + 1}'s holdtime")
            rp << num('RP holdtime', off, 2, "#{u16(off)} s") << num('RP priority', off + 2, 1) << num('reserved', off + 3, 1)
            off += 4
            sub << f("RP #{r + 1}", s, off - s, nil, rp.first[:show], children: rp)
          end
          kids << f("group #{n}", start, off - start, nil, sub.first[:show], children: sub)
        end
        off
      end

      # ---- RFC 5059 4.2 Candidate-RP-Advertisement: the prefix count,
      # priority, holdtime, RP address, then the groups.
      def candidate_rp(kids)
        need(4, 4, 'Candidate-RP-Advertisement header')
        count = u8(4)
        kids << num('prefix count', 4, 1) << num('priority', 5, 1) << num('holdtime', 6, 2, "#{u16(6)} s")
        off = address(kids, 'RP address', :unicast, 8)
        count.times { |i| off = address(kids, "group #{i + 1}", :group, off) }
        off
      end

      # ---- 4.9.1 Encoded addresses. Answers where the address ends.
      def address(kids, name, kind, off)
        head = kind == :unicast ? 2 : 4
        need(off, head, "#{name}'s encoding")
        family = u8(off)
        length = Address::LENGTHS[family]
        unless length && u8(off + 1).zero?
          @errors << "#{name}: family #{family}, encoding #{u8(off + 1)} cannot be read"
          @at = off
          raise Short, "#{name}: the octets after it cannot be read"
        end
        need(off + head, length, name)
        text = length == 4 ? @b.byteslice(off + head, 4).bytes.join('.') : ip6(off + head)
        sub = [num('address family', off, 1, family == 1 ? '1 IPv4' : '2 IPv6'), num('encoding type', off + 1, 1)]
        show = text
        if kind != :unicast
          flags = u8(off + 2)
          mask = u8(off + 3)
          sub << f('flags', off + 2, 1, flags, flag_names(kind, flags)) << num('mask length', off + 3, 1)
          show = "#{text}/#{mask}"
          show += " #{flag_names(kind, flags)}" unless flag_names(kind, flags).empty?
        end
        sub << f('address', off + head, length, hex(off + head, length), text)
        kids << f(name, off, head + length, nil, show, children: sub)
        off + head + length
      end

      def flag_names(kind, flags)
        names = if kind == :group then { 0x80 => 'B', 0x01 => 'Z' }
                else { 0x04 => 'S', 0x02 => 'WC', 0x01 => 'RPT' }
                end
        names.filter_map { |bit, n| n if flags & bit != 0 }.join(' ')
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
      def num(name, off, len, show = nil) = f(name, off, len, len == 1 ? u8(off) : len == 2 ? u16(off) : u32(off), show)
      def u8(off) = @b.getbyte(off)
      def u16(off) = @b.byteslice(off, 2).unpack1('n')
      def u32(off) = @b.byteslice(off, 4).unpack1('N')
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))

      def ip6(off)
        IPAddr.new(@b.byteslice(off, 16).unpack('n8').reduce(0) { (_1 << 16) | _2 }, Socket::AF_INET6).to_s
      end
    end
  end
end
