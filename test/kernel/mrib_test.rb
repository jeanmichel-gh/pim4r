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
require_relative '../support/netns'

# Step 0's third contract (routescope docs/design/pim-sm.md, "The MRIB
# adapter"): what a route read by netlink carries for the MRIB.
# Measured on Linux 7.0, 2026-12-15, and held here, root:
# - RTM_GETROUTE with RTM_F_FIB_MATCH answers the route forwarding
#   would use, with every next hop in the kernel's order, its producer
#   (rtm_protocol) and type; no route, or a blackhole, answers none;
# - a route on a nexthop object, as FRR installs them, comes with its
#   hops expanded while net.ipv4.nexthop_compat_mode is 1, the default,
#   and with only RTA_NH_ID when it is 0: then RTM_GETNEXTHOP gives them;
# - a route, a nexthop object or a link that changes sends a message on
#   its group, and the MRIB asked again follows it;
# - the kernel carries no producer's metric: the priority is the
#   installer's, so KernelMrib asks the producer.
#
#   r: d1 10.1.0.1/24, d2 10.2.0.1/24, dummies
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/mrib_test.rb
class KernelMrib_Test < Test::Unit::TestCase
  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('mr')
    @net.add(:r)
    ip 'link add d1 type dummy', 'link add d2 type dummy',
       'addr add 10.1.0.1/24 dev d1', 'addr add 10.2.0.1/24 dev d2', 'link set d1 up', 'link set d2 up',
       'route add 10.5.0.0/16 via 10.1.0.2 proto ospf metric 20',
       'route add 10.6.0.0/16 proto isis nexthop via 10.2.0.3 dev d2 nexthop via 10.1.0.3 dev d1',
       'nexthop add id 11 via 10.1.0.4 dev d1', 'nexthop add id 12 via 10.2.0.4 dev d2',
       'nexthop add id 20 group 11/12', 'route add 10.7.0.0/16 nhid 20 proto ospf',
       'route add blackhole 10.9.0.0/16'
  end

  def teardown
    @net&.stop
  end

  def ip(*cmds) = cmds.each { @net.run(:r, "ip #{_1}") }

  def agent(&) = @net.agent(:r, 'test/kernel/mrib_agent.rb') { |ask| yield ->(**c) { ask.call(**c)['ok'] } }

  def test_a_route_as_forwarding_finds_it
    agent do |ask|
      assert_equal({ 'prefix' => '10.1.0.0/24', 'protocol' => 2, 'type' => 1, 'hops' => [['d1', nil]] },
                   ask.(do: 'route', address: '10.1.0.9'))
      assert_equal [188, [['d1', '10.1.0.2']]], ask.(do: 'route', address: '10.5.3.3').values_at('protocol', 'hops')
      assert_equal [187, [['d2', '10.2.0.3'], ['d1', '10.1.0.3']]],
                   ask.(do: 'route', address: '10.6.0.1').values_at('protocol', 'hops'), "the kernel's order"
      assert_nil ask.(do: 'route', address: '10.9.0.1'), 'a blackhole'
      assert_nil ask.(do: 'route', address: '192.0.2.1'), 'no route'
    end
  end

  def test_a_route_on_a_nexthop_object_in_both_compat_modes
    [1, 0].each do |mode|
      @net.run(:r, "sysctl -qw net.ipv4.nexthop_compat_mode=#{mode}")
      agent do |ask|
        assert_equal [['d1', '10.1.0.4'], ['d2', '10.2.0.4']], ask.(do: 'route', address: '10.7.0.1')['hops'], mode
      end
    end
  end

  def test_the_mrib_on_the_kernels_routes
    agent do |ask|
      r = ask.(do: 'lookup', address: '10.5.0.1')
      assert_equal ['d1', '10.1.0.2', 110, 17], r.values_at('interface', 'next_hop', 'pref', 'metric'),
                   "OSPF's metric from the producer, not the kernel's priority 20"
      r = ask.(do: 'lookup', address: '10.6.0.1')
      assert_equal ['d2', '10.2.0.3', 115, nil], r.values_at('interface', 'next_hop', 'pref', 'metric'),
                   'the highest address; no IS-IS metric given'
      r = ask.(do: 'lookup', address: '10.6.0.1', neighbors: [%w[d1 10.1.0.3]])
      assert_equal %w[d1 10.1.0.3], r.values_at('interface', 'next_hop'), 'the one PIM neighbor'
      assert_equal ['d1', nil, 0, 0], ask.(do: 'lookup', address: '10.1.0.9').values_at('interface', 'next_hop', 'pref', 'metric')
      assert_nil ask.(do: 'lookup', address: '192.0.2.1')
    end
  end

  def test_a_change_is_heard_and_followed
    agent do |ask|
      ask.(do: 'watch')
      assert_equal 'd1', ask.(do: 'lookup', address: '10.5.0.1')['interface']
      ip 'route replace 10.5.0.0/16 via 10.2.0.2 proto ospf metric 20'
      assert_equal ['route'], ask.(do: 'events', seconds: 0.5)
      assert_equal 'd1', ask.(do: 'lookup', address: '10.5.0.1')['interface'], 'until told'
      ask.(do: 'changed')
      assert_equal %w[d2 10.2.0.2], ask.(do: 'lookup', address: '10.5.0.1').values_at('interface', 'next_hop')

      ip 'nexthop replace id 11 via 10.1.0.44 dev d1'
      assert_include ask.(do: 'events', seconds: 0.5), 'nexthop'
      ask.(do: 'changed')
      assert_equal [%w[d1 10.1.0.44], %w[d2 10.2.0.4]], ask.(do: 'lookup', address: '10.7.0.1')['next_hops']

      ip 'route del 10.5.0.0/16'
      assert_equal ['route'], ask.(do: 'events', seconds: 0.5)
      ask.(do: 'changed')
      assert_nil ask.(do: 'lookup', address: '10.5.0.1')

      ip 'link set d2 down'
      assert_include ask.(do: 'events', seconds: 0.5), 'link'
    end
  end
end
