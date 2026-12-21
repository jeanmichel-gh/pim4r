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

require 'socket'
require 'ipaddr'
require 'pim/capture/field'
require 'pim/capture/dissect'
require 'pim/capture/igmp'
require 'pim/message'
require 'pim/validation'

module PIM
  module Capture
    # One frame dissected, its layers with their offsets in the frame, as
    # ldp4r's Capture::Frame: Ethernet or Linux cooked capture, IPv4 or
    # IPv6, then PIM, IP protocol 103 (RFC 7761 4.9), or IGMP, protocol 2
    # in IPv4 (RFC 9776 4; RFC 2236 2). What does not parse
    # becomes a "truncated" or "data" field, and the reason goes to
    # errors; a frame never raises.
    #
    # errors also hold what PIM::Validation finds in the message, with the
    # addresses the IP header gives, so the pane shows what a router
    # would discard: a wrong checksum, for one. The checks that need a
    # router's own state, its neighbors, its addresses, RP(G) and the SSM
    # range, are not made: a capture does not know them. IGMP's the same,
    # with IGMP::Validation as a router's (role :router), told whether the
    # IPv4 header carried the Router Alert (RFC 2113): the interface's
    # subnets, the SSM range and the configured version it cannot know.
    class Frame
      # pcap link types: Ethernet, and Linux cooked capture (tcpdump -i any).
      LINKS = { 1 => :ethernet, 113 => :sll }.freeze

      attr_reader :summary, :fields, :errors

      # want: the protocol the capture is of, :pim or :igmp, which names
      # a frame that is neither. Both are dissected whichever it is.
      def initialize(octets, link: :ethernet, want: :pim)
        @b = octets.b
        @want = want
        @fields = []
        @errors = []
        @summary = nil
        @protocol = nil
        @router_alert = false
        run(link)
      end

      # The protocol found: :pim, IP protocol 103, :igmp, 2, or nil.
      attr_reader :protocol

      def pim? = @protocol == :pim

      def igmp? = @protocol == :igmp

      def to_h
        { summary: @summary || "not #{@want.to_s.upcase}", length: @b.bytesize, fields: @fields, errors: @errors }
      end

      private

      def run(link)
        type, off = link == :sll ? sll : ethernet
        return unless off

        ip_end = case type
                 when 0x0800 then ipv4(off)
                 when 0x86dd then ipv6(off)
                 else @errors << format('ethertype 0x%04x is not IP', type)
                      nil
                 end
        rest(ip_end || off, ip_end ? 'padding' : 'data')
      end

      def f(...) = Capture.field(...)
      def u8(off) = @b.getbyte(off)
      def u16(off) = @b.byteslice(off, 2).unpack1('n')
      def u32(off) = @b.byteslice(off, 4).unpack1('N')
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))
      def num(name, off, len, show = nil) = f(name, off, len, len == 1 ? u8(off) : len == 2 ? u16(off) : u32(off), show)

      def room?(off, len, what)
        return true if off + len <= @b.bytesize

        @errors << "#{what}: needs #{len} octets at #{off}, the frame ends at #{@b.bytesize}"
        false
      end

      def rest(off, name)
        @fields << f(name, off, @b.bytesize - off, hex(off, @b.bytesize - off)) if off < @b.bytesize
      end

      # ---- link layers. Each returns [ethertype, where its payload starts].

      def ethernet
        return [nil, nil].tap { rest(0, 'data') } unless room?(0, 14, 'Ethernet header')

        mac = ->(o) { @b.byteslice(o, 6).unpack('C6').map { format('%02x', _1) }.join(':') }
        kids = [f('destination', 0, 6, hex(0, 6), mac.(0)), f('source', 6, 6, hex(6, 6), mac.(6))]
        off = 12
        while [0x8100, 0x88a8].include?(u16(off)) && room?(off, 6, 'VLAN tag')
          kids << f('VLAN tag', off, 4, hex(off, 4), "VLAN #{u16(off + 2) & 0x0fff}")
          off += 4
        end
        kids << num('ethertype', off, 2, format('0x%04x', u16(off)))
        @fields << f('Ethernet', 0, off + 2, nil, "#{mac.(6)} > #{mac.(0)}", children: kids)
        [u16(off), off + 2]
      end

      def sll
        return [nil, nil].tap { rest(0, 'data') } unless room?(0, 16, 'Linux cooked header')

        kids = [num('packet type', 0, 2), num('link type', 2, 2), num('address length', 4, 2),
                f('address', 6, 8, hex(6, 8)), num('protocol', 14, 2, format('0x%04x', u16(14)))]
        off = 14
        while [0x8100, 0x88a8].include?(u16(off)) && room?(off + 2, 4, 'VLAN tag')
          kids << f('VLAN tag', off + 2, 2, hex(off + 2, 2), "VLAN #{u16(off + 2) & 0x0fff}")
          kids << num('ethertype', off + 4, 2, format('0x%04x', u16(off + 4)))
          off += 4
        end
        @fields << f('Linux cooked capture', 0, off + 2, nil, nil, children: kids)
        [u16(off), off + 2]
      end

      # ---- IPv4 (RFC 791) and IPv6 (RFC 8200). Each returns where the
      # IP packet ends.

      def ipv4(off)
        return nil unless room?(off, 20, 'IPv4 header')

        ihl = (u8(off) & 0x0f) * 4
        return nil unless ihl >= 20 && room?(off, ihl, 'IPv4 header')

        ok = Codec.checksum(@b.byteslice(off, ihl)).zero?
        src = @b.byteslice(off + 12, 4).bytes.join('.')
        dst = @b.byteslice(off + 16, 4).bytes.join('.')
        kids = [f('version', off, 1, u8(off) >> 4, (u8(off) >> 4).to_s, mask: 0xf0),
                f('header length', off, 1, u8(off) & 0x0f, "#{ihl} octets", mask: 0x0f),
                num('DSCP and ECN', off + 1, 1), num('total length', off + 2, 2),
                num('identification', off + 4, 2, format('0x%04x', u16(off + 4))),
                num('flags and fragment offset', off + 6, 2, format('0x%04x', u16(off + 6))),
                num('TTL', off + 8, 1), num('protocol', off + 9, 1, proto_name(u8(off + 9))),
                num('header checksum', off + 10, 2, format('0x%04x%s', u16(off + 10), ok ? '' : ' wrong')),
                f('source', off + 12, 4, hex(off + 12, 4), src), f('destination', off + 16, 4, hex(off + 16, 4), dst)]
        if ihl > 20
          @router_alert, alert = router_alert(off + 20, off + ihl)
          kids << f('options', off + 20, ihl - 20, hex(off + 20, ihl - 20), alert)
        end
        @errors << 'IPv4 header checksum is wrong' unless ok
        @fields << f('IPv4', off, ihl, nil, "#{src} > #{dst}", children: kids)
        ip_end = [off + u16(off + 2), @b.bytesize].min
        # RFC 791 3.1: MF is the flags' third bit; the offset counts 8 octets.
        frag = u16(off + 6)
        if frag.anybits?(0x2000) || frag.anybits?(0x1fff)
          fragment(u8(off + 9), off + ihl, ip_end, 8 * (frag & 0x1fff), frag.anybits?(0x2000))
        else
          upper(u8(off + 9), off + ihl, ip_end, src, dst)
        end
        ip_end
      end

      # A fragment of a PIM or IGMP message: shown as one, under its
      # protocol, and not read or judged, since only the whole datagram
      # is a message. Another protocol's is a payload, as whole ones are.
      def fragment(proto, off, ip_end, at, more)
        return if off >= ip_end

        name = { Codec::PROTOCOL => :pim, 2 => :igmp }[proto]
        return @fields << f('payload', off, ip_end - off, hex(off, ip_end - off)) unless name

        @protocol = name
        @summary = "#{name.to_s.upcase}, a fragment at #{at}, #{ip_end - off} octets, #{more ? 'more to come' : 'the last'}"
        @fields << f("#{name.to_s.upcase} fragment", off, ip_end - off, hex(off, ip_end - off), @summary)
      end

      def ipv6(off)
        return nil unless room?(off, 40, 'IPv6 header')

        src = ip6(off + 8)
        dst = ip6(off + 24)
        kids = [f('version', off, 1, u8(off) >> 4, (u8(off) >> 4).to_s, mask: 0xf0),
                f('traffic class and flow label', off, 4, u32(off) & 0x0fff_ffff, nil, mask: 0x0fff_ffff),
                num('payload length', off + 4, 2), num('next header', off + 6, 1, proto_name(u8(off + 6))),
                num('hop limit', off + 7, 1), f('source', off + 8, 16, hex(off + 8, 16), src),
                f('destination', off + 24, 16, hex(off + 24, 16), dst)]
        @fields << f('IPv6', off, 40, nil, "#{src} > #{dst}", children: kids)
        ip_end = [off + 40 + u16(off + 4), @b.bytesize].min
        upper(u8(off + 6), off + 40, ip_end, src, dst)
        ip_end
      end

      # Whether the options hold a Router Alert, and what the options
      # field shows of it. RFC 2113 2.1: type 148, length 4, a two-octet
      # value, 0 "Router shall examine packet", 1 to 65535 reserved, and
      # 2.2: an unrecognized value is silently ignored. RFC 791 3.1: type 0
      # ends the list, 1 is one octet, any other has a length that counts
      # its type and length octets. An alert of another length, or one
      # that runs past the header, is no alert; nor is what follows an
      # option whose length is wrong.
      def router_alert(off, stop)
        while off < stop
          type = u8(off)
          return [false, nil] if type.zero?
          next off += 1 if type == 1

          len = off + 1 < stop ? u8(off + 1) : 0
          if type == 148
            return [false, 'malformed Router Alert'] unless len == 4 && off + 4 <= stop

            value = u16(off + 2)
            return value.zero? ? [true, 'Router Alert'] : [false, "Router Alert, value #{value}, reserved"]
          end
          return [false, nil] if len < 2 || off + len > stop

          off += len
        end
        [false, nil]
      end

      def ip6(off)
        IPAddr.new(@b.byteslice(off, 16).unpack('n8').reduce(0) { (_1 << 16) | _2 }, Socket::AF_INET6).to_s
      end

      def proto_name(p) = { Codec::PROTOCOL => "#{Codec::PROTOCOL} PIM", 2 => '2 IGMP', 6 => '6 TCP', 17 => '17 UDP' }.fetch(p, p.to_s)

      def upper(proto, off, ip_end, src, dst)
        return if off >= ip_end
        return igmp(off, ip_end, src, dst) if proto == 2 && ipv4_layer?
        return @fields << f('payload', off, ip_end - off, hex(off, ip_end - off)) unless proto == Codec::PROTOCOL

        @protocol = :pim
        octets = @b.byteslice(off, ip_end - off)
        field, errs = Capture.dissect(octets, base: off)
        @fields << field
        @errors.concat(errs)
        @summary = field[:show] || "PIM, #{octets.bytesize} octets"
        validate(octets, src, dst)
      end

      def ipv4_layer? = @fields.last && @fields.last[:name] == 'IPv4'

      def igmp(off, ip_end, src, dst)
        @protocol = :igmp
        octets = @b.byteslice(off, ip_end - off)
        field, errs = Capture.dissect_igmp(octets, base: off)
        @fields << field
        @errors.concat(errs)
        @summary = field[:show] || "IGMP, #{octets.bytesize} octets"
        return if octets.bytesize < 4

        IGMP::Validation.check(IGMP::Message.new(octets), src: src, dst: dst, router_alert: @router_alert)
                        .each { @errors << _1.to_s }
      rescue StandardError => e
        @errors << "not read: #{e.message}"
      end

      # What a router's PIM::Validation finds, by name and reason.
      def validate(octets, src, dst)
        return if octets.bytesize < 4

        Validation.check(Message.new(octets), src: src, dst: dst).each { @errors << _1.to_s }
      rescue StandardError => e
        @errors << "not read: #{e.message}"
      end
    end
  end
end
