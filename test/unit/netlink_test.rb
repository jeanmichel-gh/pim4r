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

require 'test/unit'
require 'tmpdir'
require 'pim/netlink'

# PIM::Netlink: its numbers against the kernel's headers, compiled
# with cc; its parsers on messages packed as the kernel lays them out
# (struct rtmsg, rtattr, rtnexthop, nhmsg, nexthop_grp); and route's
# answers through a socket that replays the kernel's. The real kernel
# is test/kernel/mrib_test.rb.
class Netlink_Test < Test::Unit::TestCase
  include PIM

  NAMES = %w[NLMSG_ERROR NLMSG_DONE RTM_NEWLINK RTM_GETLINK RTM_NEWROUTE RTM_DELROUTE RTM_GETROUTE
             RTM_NEWNEXTHOP RTM_DELNEXTHOP RTM_GETNEXTHOP NLM_F_REQUEST NLM_F_DUMP RTM_F_FIB_MATCH
             RTA_DST RTA_OIF RTA_GATEWAY RTA_PRIORITY RTA_MULTIPATH RTA_TABLE RTA_NH_ID
             NHA_ID NHA_GROUP NHA_BLACKHOLE NHA_OIF NHA_GATEWAY IFLA_IFNAME RTN_UNICAST RTN_LOCAL
             RTNLGRP_LINK RTNLGRP_IPV4_ROUTE RTNLGRP_NEXTHOP SOL_NETLINK NETLINK_ADD_MEMBERSHIP].freeze

  def test_the_numbers_are_the_headers
    cc = ENV.fetch('CC', 'cc')
    omit('no C compiler') unless system("command -v #{cc} > /dev/null")
    omit('no linux/nexthop.h') unless File.exist?('/usr/include/linux/nexthop.h')
    Dir.mktmpdir do |dir|
      File.write("#{dir}/n.c", <<~C)
        #include <stdio.h>
        #include <sys/socket.h>
        #include <linux/netlink.h>
        #include <linux/rtnetlink.h>
        #include <linux/nexthop.h>
        #include <linux/if_link.h>
        #ifndef SOL_NETLINK
        #define SOL_NETLINK 270
        #endif
        int main(void) {
        #{NAMES.map { "  printf(\"#{_1} %ld\\n\", (long)#{_1});" }.join("\n")}
          printf("sizes %zu %zu %zu %zu\\n", sizeof(struct rtmsg), sizeof(struct rtnexthop),
                 sizeof(struct nhmsg), sizeof(struct nexthop_grp));
          return 0;
        }
      C
      assert system("#{cc} -o #{dir}/n #{dir}/n.c"), 'compiles'
      got = `#{dir}/n`.lines.to_h { |l| k, *v = l.split; [k, v.map(&:to_i)] }
      NAMES.each { assert_equal got.fetch(_1).first, Netlink.const_get(_1), _1 }
      assert_equal [12, 8, 8, 8], got.fetch('sizes')
    end
  end

  def attr(type, value)
    a = [4 + value.bytesize, type].pack('SS').b + value.b
    a + ("\0".b * (-a.bytesize % 4))
  end

  def ip(a) = IPAddr.new(a).hton

  def rtmsg(dst_len, protocol, type, table: 254)
    [Socket::AF_INET, dst_len, 0, 0, table, protocol, 0, type, 0].pack('C8L').b
  end

  def rtnexthop(ifindex, gateway)
    gw = attr(Netlink::RTA_GATEWAY, ip(gateway))
    [8 + gw.bytesize, 0, 0, ifindex].pack('SCCl').b + gw
  end

  def single
    rtmsg(16, 188, 1) + attr(Netlink::RTA_TABLE, [254].pack('L')) + attr(Netlink::RTA_DST, ip('10.5.0.0')) +
      attr(Netlink::RTA_PRIORITY, [20].pack('L')) + attr(Netlink::RTA_GATEWAY, ip('10.1.0.2')) +
      attr(Netlink::RTA_OIF, [2].pack('l'))
  end

  def test_a_route_with_one_next_hop
    r = Netlink.parse_route(single)
    assert_equal ['10.5.0.0', 16, 188, 254, 1, 20, [[2, '10.1.0.2']], nil],
                 [r[:prefix].to_s, r[:prefix].prefix, r[:protocol], r[:table], r[:type], r[:priority], r[:hops], r[:nh_id]]
  end

  def test_a_multipath_route_keeps_the_kernels_order
    body = rtmsg(16, 187, 1) + attr(Netlink::RTA_DST, ip('10.6.0.0')) +
           attr(Netlink::RTA_MULTIPATH, rtnexthop(3, '10.2.0.3') + rtnexthop(2, '10.1.0.3'))
    assert_equal [[3, '10.2.0.3'], [2, '10.1.0.3']], Netlink.parse_route(body)[:hops]
  end

  def test_a_connected_route_has_no_gateway
    body = rtmsg(24, 2, 1) + attr(Netlink::RTA_DST, ip('10.1.0.0')) + attr(Netlink::RTA_OIF, [2].pack('l'))
    assert_equal [[2, nil]], Netlink.parse_route(body)[:hops]
  end

  def test_a_route_on_a_nexthop_object_names_it
    body = rtmsg(16, 188, 1) + attr(Netlink::RTA_DST, ip('10.7.0.0')) + attr(Netlink::RTA_NH_ID, [20].pack('L'))
    r = Netlink.parse_route(body)
    assert_equal [[], 20], [r[:hops], r[:nh_id]]
  end

  def nhmsg = [Socket::AF_INET, 0, 0, 0, 0].pack('C4L').b

  def test_nexthop_objects
    hop = nhmsg + attr(Netlink::NHA_ID, [11].pack('L')) + attr(Netlink::NHA_GATEWAY, ip('10.1.0.4')) +
          attr(Netlink::NHA_OIF, [2].pack('l'))
    assert_equal({ id: 11, hops: [[2, '10.1.0.4']], group: nil }, Netlink.parse_nexthop(hop))
    group = nhmsg + attr(Netlink::NHA_ID, [20].pack('L')) + attr(Netlink::NHA_GROUP, [11, 1, 0, 0, 12, 1, 0, 0].pack('LCCSLCCS'))
    assert_equal [20, [], [11, 12]], Netlink.parse_nexthop(group).values_at(:id, :hops, :group)
    hole = nhmsg + attr(Netlink::NHA_ID, [9].pack('L')) + attr(Netlink::NHA_BLACKHOLE, '')
    assert_equal [], Netlink.parse_nexthop(hole)[:hops]
  end

  def test_a_nested_attribute_flag_is_masked
    assert_equal({ 6 => 'abcd' }, Netlink.attrs(attr(6 | 0x8000, 'abcd')))
  end

  # A socket that answers each request with the kernel's replies, by
  # the request's type: a list of [type, body], or an errno.
  class FakeSocket
    attr_reader :sent

    def initialize(answers) = (@answers = answers) && (@sent = [])

    def send(msg, _flags)
      @sent << msg
      type, seq = msg.unpack('@4S@8L')
      a = @answers.fetch(type).shift
      replies = a.is_a?(Integer) ? [[PIM::Netlink::NLMSG_ERROR, [-a].pack('l') + msg.byteslice(0, 16)]] : a
      @out = replies.map { |t, b| [16 + b.bytesize, t, 0, seq, 0].pack('LSSLL') + b + ("\0" * (-b.bytesize % 4)) }.join
    end

    def recv(_size) = @out
  end

  def test_route_asks_for_the_fib_match_of_the_address
    s = FakeSocket.new(Netlink::RTM_GETROUTE => [[[Netlink::RTM_NEWROUTE, single]]])
    r = Netlink.new(socket: s).route('10.5.1.1')
    assert_equal ['10.5.0.0', 188, [[2, '10.1.0.2']]], [r.prefix.to_s, r.protocol, r.hops]
    type, flags, rtm_flags = s.sent[0].unpack('@4SS@24L')
    assert_equal [Netlink::RTM_GETROUTE, Netlink::NLM_F_REQUEST, Netlink::RTM_F_FIB_MATCH], [type, flags, rtm_flags]
    assert_equal ip('10.5.1.1'), Netlink.attrs(s.sent[0].byteslice(28..))[Netlink::RTA_DST]
  end

  def test_no_route_and_a_blackhole_are_nil
    hole = rtmsg(16, 3, 6) + attr(Netlink::RTA_DST, ip('10.9.0.0'))
    s = FakeSocket.new(Netlink::RTM_GETROUTE => [Errno::ENETUNREACH::Errno, [[Netlink::RTM_NEWROUTE, hole]]])
    nl = Netlink.new(socket: s)
    assert_nil nl.route('192.0.2.1')
    assert_nil nl.route('10.9.0.1')
  end

  def test_a_nexthop_object_is_resolved_to_its_members
    route = rtmsg(16, 188, 1) + attr(Netlink::RTA_DST, ip('10.7.0.0')) + attr(Netlink::RTA_NH_ID, [20].pack('L'))
    nh = lambda do |id, extra|
      [[Netlink::RTM_NEWNEXTHOP, nhmsg + attr(Netlink::NHA_ID, [id].pack('L')) + extra]]
    end
    s = FakeSocket.new(Netlink::RTM_GETROUTE => [[[Netlink::RTM_NEWROUTE, route]]],
                       Netlink::RTM_GETNEXTHOP => [
                         nh.(20, attr(Netlink::NHA_GROUP, [11, 1, 0, 0, 12, 1, 0, 0].pack('LCCSLCCS'))),
                         nh.(11, attr(Netlink::NHA_GATEWAY, ip('10.1.0.4')) + attr(Netlink::NHA_OIF, [2].pack('l'))),
                         nh.(12, attr(Netlink::NHA_GATEWAY, ip('10.2.0.4')) + attr(Netlink::NHA_OIF, [3].pack('l')))
                       ])
    assert_equal [[2, '10.1.0.4'], [3, '10.2.0.4']], Netlink.new(socket: s).route('10.7.0.1').hops
  end

  def test_links_reads_each_name
    link = ->(i, n) { [Netlink::RTM_NEWLINK, [0, 0, 0, i, 0, 0].pack('CCSlLL') + attr(Netlink::IFLA_IFNAME, "#{n}\0")] }
    s = FakeSocket.new(Netlink::RTM_GETLINK => [[link.(1, 'lo'), link.(2, 'x1'), [Netlink::NLMSG_DONE, [0].pack('l')]]])
    assert_equal({ 1 => 'lo', 2 => 'x1' }, Netlink.new(socket: s).links)
  end

  def test_the_monitor_names_what_changed
    io = Object.new
    def io.recv(_)
      [[24, 'r'], [104, 'n'], [24, 'r'], [16, 'l'], [99, 'x']].map { |t, b| [20, t, 0, 0, 0].pack('LSSLL') + b + "\0\0\0" }.join
    end
    assert_equal %i[route nexthop link], Netlink::Monitor.new(io).read
    gone = Object.new
    def gone.recv(_) = [[25, 'r'], [105, 'n'], [17, 'l']].map { |t, b| [20, t, 0, 0, 0].pack('LSSLL') + b + "\0\0\0" }.join
    assert_equal %i[route nexthop link], Netlink::Monitor.new(gone).read, 'a deletion too'
  end
end
