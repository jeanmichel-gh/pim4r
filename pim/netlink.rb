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

module PIM
  # The kernel's unicast routes, read over rtnetlink for the MRIB
  # (routes(7) of netlink, rtnetlink(7)). It reads; it writes no route.
  # Its packing follows isis's pure Ruby adapter
  # (lib/isis/forwarding/netlink.rb).
  #
  # A route is asked for one address as forwarding would find it: an
  # RTM_GETROUTE with RTA_DST and RTM_F_FIB_MATCH, which answers the
  # whole matching route with every next hop, as `ip route get fibmatch`
  # does, where a plain get answers the one hop the kernel's hash picks.
  # A route that names a nexthop object (RTA_NH_ID, FRR's way) and does
  # not carry its hops expanded is resolved with RTM_GETNEXTHOP.
  #
  #   nl = PIM::Netlink.new
  #   nl.route('10.0.99.50')  # => Route(prefix: 10.0.99.0/24, protocol: 188, hops: [[3, "10.0.12.2"], ...])
  #   nl.links                # => { 1 => "lo", 3 => "x1" }
  #
  # Monitor reads the route, nexthop and link groups: anything there is
  # a change the MRIB must ask again for.
  class Netlink
    NLMSG_ERROR = 2
    NLMSG_DONE = 3
    RTM_NEWLINK = 16
    RTM_GETLINK = 18
    RTM_NEWROUTE = 24
    RTM_DELROUTE = 25
    RTM_GETROUTE = 26
    RTM_NEWNEXTHOP = 104
    RTM_DELNEXTHOP = 105
    RTM_GETNEXTHOP = 106

    NLM_F_REQUEST = 0x001
    NLM_F_DUMP = 0x300
    RTM_F_FIB_MATCH = 0x2000

    RTA_DST = 1
    RTA_OIF = 4
    RTA_GATEWAY = 5
    RTA_PRIORITY = 6
    RTA_MULTIPATH = 9
    RTA_TABLE = 15
    RTA_NH_ID = 30

    NHA_ID = 1
    NHA_GROUP = 2
    NHA_BLACKHOLE = 4
    NHA_OIF = 5
    NHA_GATEWAY = 6

    IFLA_IFNAME = 3

    RTN_UNICAST = 1
    RTN_LOCAL = 2

    RTNLGRP_LINK = 1
    RTNLGRP_IPV4_ROUTE = 7
    RTNLGRP_NEXTHOP = 32
    SOL_NETLINK = 270
    NETLINK_ADD_MEMBERSHIP = 1

    # A route: its prefix (an IPAddr with its length), the producer
    # (rtm_protocol, 188 for OSPF), its table and type (RTN_*), the
    # kernel's priority, and its next hops as [ifindex, gateway], gateway
    # nil for a directly connected route.
    Route = Data.define(:prefix, :protocol, :table, :type, :priority, :hops) do
      def to_s
        "#{prefix}/#{prefix.prefix} proto #{protocol} " +
          hops.map { |i, g| g ? "via #{g} if #{i}" : "if #{i}" }.join(', ')
      end
    end

    def initialize(socket: nil)
      @socket = socket
      @sequence = 0
    end

    # The route forwarding would use to reach address, or nil when there
    # is none: no route, or one that is not unicast or local (blackhole,
    # unreachable, prohibit).
    def route(address)
      a = IPAddr.new(address.to_s)
      body = rtmsg(32, RTM_F_FIB_MATCH) + attr(RTA_DST, a.hton)
      reply = ask(message(RTM_GETROUTE, NLM_F_REQUEST, body)).find { _1[0] == RTM_NEWROUTE }
      return nil unless reply

      r = self.class.parse_route(reply[1])
      return nil unless [RTN_UNICAST, RTN_LOCAL].include?(r[:type])

      hops = r[:hops]
      hops = nexthop(r[:nh_id]) if hops.empty? && r[:nh_id]
      Route.new(r[:prefix], r[:protocol], r[:table], r[:type], r[:priority], hops)
    end

    # A nexthop object's hops, a group's members' in its order; [] for a
    # blackhole or an unknown id.
    def nexthop(id, depth = 0)
      body = [Socket::AF_UNSPEC, 0, 0, 0, 0].pack('C4L') + attr(NHA_ID, [id].pack('L'))
      reply = ask(message(RTM_GETNEXTHOP, NLM_F_REQUEST, body)).find { _1[0] == RTM_NEWNEXTHOP }
      return [] unless reply

      nh = self.class.parse_nexthop(reply[1])
      return nh[:hops] unless nh[:group] && depth.zero?

      nh[:group].flat_map { nexthop(_1, depth + 1) }
    end

    # Every interface, ifindex to name.
    def links
      body = [Socket::AF_UNSPEC, 0, 0, 0, 0, 0].pack('CCSlLL')
      ask(message(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, body)).each_with_object({}) do |(type, b), all|
        next unless type == RTM_NEWLINK

        index = b.unpack1('@4l')
        name = self.class.attrs(b.byteslice(16..))[IFLA_IFNAME]
        all[index] = name.delete("\0") if name
      end
    end

    def close
      @socket&.close
      @socket = nil
    end

    # An RTM_NEWROUTE's body as a hash: family, prefix, table, protocol,
    # scope, type, priority, hops ([ifindex, gateway], from RTA_OIF and
    # RTA_GATEWAY or RTA_MULTIPATH) and nh_id (RTA_NH_ID).
    def self.parse_route(body)
      family, dst_len, _src_len, _tos, table, protocol, scope, type = body.unpack('C8')
      a = attrs(body.byteslice(12..))
      table = a[RTA_TABLE].unpack1('L') if a[RTA_TABLE]
      dst = a[RTA_DST] || ("\0".b * (family == Socket::AF_INET6 ? 16 : 4))
      hops = if a[RTA_MULTIPATH]
               multipath(a[RTA_MULTIPATH])
             elsif a[RTA_OIF]
               [[a[RTA_OIF].unpack1('l'), a[RTA_GATEWAY] && IPAddr.new_ntoh(a[RTA_GATEWAY]).to_s]]
             else
               []
             end
      { family: family, prefix: IPAddr.new("#{IPAddr.new_ntoh(dst)}/#{dst_len}"), table: table,
        protocol: protocol, scope: scope, type: type, priority: a[RTA_PRIORITY]&.unpack1('L'),
        hops: hops, nh_id: a[RTA_NH_ID]&.unpack1('L') }
    end

    # RTA_MULTIPATH: struct rtnexthop (length, flags, hops, ifindex),
    # then its own attributes, for each hop.
    def self.multipath(data)
      hops = []
      while data.bytesize >= 8
        len, _flags, _hops, ifindex = data.unpack('SCCl')
        break if len < 8

        gw = attrs(data.byteslice(8, len - 8))[RTA_GATEWAY]
        hops << [ifindex, gw && IPAddr.new_ntoh(gw).to_s]
        data = data.byteslice((len + 3) & ~3..) || ''.b
      end
      hops
    end

    # An RTM_NEWNEXTHOP's body: its id, its hop ([ifindex, gateway]) or
    # its group's member ids. A blackhole carries no NHA_OIF: no hop.
    def self.parse_nexthop(body)
      a = attrs(body.byteslice(8..))
      group = a[NHA_GROUP]&.then { |g| g.unpack('L*').each_slice(2).map(&:first) }
      hops = a[NHA_OIF] ? [[a[NHA_OIF].unpack1('l'), a[NHA_GATEWAY] && IPAddr.new_ntoh(a[NHA_GATEWAY]).to_s]] : []
      { id: a[NHA_ID]&.unpack1('L'), hops: hops, group: group }
    end

    def self.attrs(data)
      all = {}
      while data && data.bytesize >= 4
        len, kind = data.unpack('SS')
        break if len < 4

        all[kind & 0x3fff] = data.byteslice(4, len - 4)
        data = data.byteslice((len + 3) & ~3..)
      end
      all
    end

    # The route, nexthop and link groups. #io is for select; #read
    # answers the kinds of message that came, :route, :nexthop or :link.
    class Monitor
      KINDS = { RTM_NEWROUTE => :route, RTM_DELROUTE => :route, RTM_NEWNEXTHOP => :nexthop,
                RTM_DELNEXTHOP => :nexthop, RTM_NEWLINK => :link, RTM_NEWLINK + 1 => :link }.freeze

      attr_reader :io

      def initialize(io = nil)
        @io = io || Socket.new(Socket::AF_NETLINK, Socket::SOCK_RAW, 0).tap do |s|
          s.bind([Socket::AF_NETLINK, 0, 0, 0].pack('SSLL'))
          [RTNLGRP_LINK, RTNLGRP_IPV4_ROUTE, RTNLGRP_NEXTHOP].each do |g|
            s.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, [g].pack('L'))
          end
        end
      end

      def read
        kinds = []
        Netlink.replies(@io.recv(65_536)) { |type, _seq, _body| kinds << KINDS[type] if KINDS[type] }
        kinds.uniq
      end

      def close = @io.close
    end

    def self.replies(data)
      until data.bytesize < 16
        len, type, _flags, seq = data.unpack('LSSL')
        break if len < 16

        yield type, seq, data.byteslice(16, len - 16)
        data = data.byteslice((len + 3) & ~3..) || ''.b
      end
    end

    private

    def socket
      @socket ||= Socket.new(Socket::AF_NETLINK, Socket::SOCK_RAW, 0).tap do |s|
        s.bind([Socket::AF_NETLINK, 0, 0, 0].pack('SSLL'))
      end
    end

    # Send a request and gather its replies, [type, body] each, until
    # NLMSG_DONE, or the one answer of a request that is not a dump. An
    # error (ENETUNREACH for no route, ENOENT for no nexthop) answers
    # []: no request asks for an acknowledgement, so every NLMSG_ERROR
    # is one.
    def ask(msg)
      sequence = msg.unpack1('@8L')
      dump = msg.unpack1('@6S').anybits?(NLM_F_DUMP)
      socket.send(msg, 0)
      got = []
      loop do
        Netlink.replies(socket.recv(1 << 16)) do |type, seq, body|
          next unless seq == sequence
          return got if type == NLMSG_DONE
          return [] if type == NLMSG_ERROR

          got << [type, body]
          return got unless dump
        end
      end
    end

    def message(type, flags, body)
      @sequence += 1
      [16 + body.bytesize, type, flags, @sequence, 0].pack('LSSLL').b + body
    end

    # struct rtmsg for an IPv4 request.
    def rtmsg(dst_len, flags)
      [Socket::AF_INET, dst_len, 0, 0, 0, 0, 0, 0, flags].pack('C8L').b
    end

    def attr(type, value)
      a = [4 + value.bytesize, type].pack('SS').b + value.b
      a + ("\0".b * (-a.bytesize % 4))
    end
  end
end
