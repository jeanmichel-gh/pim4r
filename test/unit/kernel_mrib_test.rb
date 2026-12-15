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

require 'json'
require 'test/unit'
require 'pim/kernel_mrib'

# PIM::KernelMrib on a fake netlink: the preference table against
# FRR 10.7.1's own distances, the metric's sources, the choice among
# equal-cost next hops, and asking the kernel again after a change.
class KernelMrib_Test < Test::Unit::TestCase
  include PIM

  FRR = JSON.parse(File.read(File.expand_path('../fixtures/frr-routes/routes.json', __dir__)))

  # Routes by prefix as Netlink::Route, and links; counts each question.
  class FakeNetlink
    attr_accessor :routes, :names
    attr_reader :asked

    def initialize(routes, names = { 2 => 'x1', 3 => 'y1' })
      @routes = routes
      @names = names
      @asked = Hash.new(0)
    end

    def route(address)
      @asked[:route] += 1
      @routes.find { |prefix, _| IPAddr.new(prefix).include?(IPAddr.new(address)) }&.last
    end

    def links
      @asked[:links] += 1
      @names.dup
    end
  end

  def route(prefix, protocol, *hops)
    Netlink::Route.new(IPAddr.new(prefix), protocol, 254, 1, 20, hops)
  end

  def mrib(routes, **opts) = KernelMrib.new(netlink: FakeNetlink.new(routes), **opts)

  def test_the_preferences_are_frrs_distances
    by = { 'connected' => 2, 'static' => 4, 'isis' => 187, 'ospf' => 188 }
    seen = FRR.values.flatten.filter_map { |r| [by[r['protocol']], r['distance']] if by[r['protocol']] }.uniq
    assert_equal by.values.sort, seen.map(&:first).sort, 'one distance each'
    seen.each { |proto, distance| assert_equal distance, KernelMrib::PREFERENCES.fetch(proto), proto }
  end

  # ospfv2's ospfd writes its routes as protocol 89, FRR's ospfd as 188:
  # both are OSPF's routes.
  def test_ospfds_own_protocol_is_ospf
    assert_equal KernelMrib::PREFERENCES.fetch(188), KernelMrib::PREFERENCES.fetch(89)
  end

  def test_connected_and_static_routes_have_metric_0_as_in_frr
    assert_equal [0], FRR.values.flatten.select { %w[connected static].include?(_1['protocol']) }.map { _1['metric'] }.uniq
    m = mrib({ '10.0.12.0/24' => route('10.0.12.0/24', 2, [2, nil]),
               '10.0.77.0/24' => route('10.0.77.0/24', 4, [2, '10.0.12.9']) }, metric: ->(_) { raise 'not asked' })
    c = m.lookup('10.0.12.7')
    assert_equal ['x1', nil, true, 0, 0], [c.interface, c.next_hop, c.connected?, c.pref, c.metric]
    s = m.lookup('10.0.77.1')
    assert_equal ['10.0.12.9', 1, 0], [s.next_hop, s.pref, s.metric]
  end

  def test_the_metric_is_the_producers_never_the_kernels_priority
    asked = []
    m = mrib({ '10.0.99.0/24' => route('10.0.99.0/24', 188, [2, '10.0.12.2']) },
             metric: ->(r) { asked << r.prefix.to_s && 17 })
    r = m.lookup('10.0.99.50')
    assert_equal [110, 17, 188, ['10.0.99.0']], [r.pref, r.metric, r.protocol, asked]
  end

  def test_an_unknown_producer_or_metric_is_unavailable
    m = mrib({ '10.0.99.0/24' => route('10.0.99.0/24', 188, [2, '10.0.12.2']),
               '10.0.88.0/24' => route('10.0.88.0/24', 186, [2, '10.0.12.2']) })
    assert_equal [110, nil], m.lookup('10.0.99.50').then { [_1.pref, _1.metric] }
    assert_equal [nil, nil], m.lookup('10.0.88.1').then { [_1.pref, _1.metric] }, 'BGP: later'
  end

  def test_a_device_route_of_an_unknown_producer_is_unavailable
    r = mrib({ '10.0.8.0/24' => route('10.0.8.0/24', 3, [2, nil]) }).lookup('10.0.8.1')
    assert_equal [nil, true, nil, nil], [r.next_hop, r.connected?, r.pref, r.metric]
  end

  def test_a_hop_on_a_gone_interface_is_left_out
    m = mrib({ '10.0.99.0/24' => route('10.0.99.0/24', 188, [9, '10.0.19.9'], [2, '10.0.12.2']),
               '10.0.98.0/24' => route('10.0.98.0/24', 188, [9, '10.0.19.9']) })
    assert_equal [['x1', '10.0.12.2']], m.lookup('10.0.99.50').next_hops
    assert_nil m.lookup('10.0.98.1')
  end

  def test_no_route_is_nil
    assert_nil mrib({}).lookup('192.0.2.1')
  end

  # The kernel lists the lower address first: the choice is not its order.
  def ecmp = { '10.0.99.0/24' => route('10.0.99.0/24', 188, [2, '10.0.12.2'], [3, '10.0.13.3']) }

  def test_equal_cost_takes_the_highest_pim_neighbor
    m = mrib(ecmp, neighbor: ->(_i, _a) { true })
    r = m.lookup('10.0.99.50')
    assert_equal ['y1', '10.0.13.3'], [r.interface, r.next_hop]
    assert_equal [['x1', '10.0.12.2'], ['y1', '10.0.13.3']], r.next_hops, "the kernel's order"
  end

  def test_equal_cost_passes_a_higher_address_that_is_no_neighbor
    m = mrib(ecmp, neighbor: ->(i, a) { [i, a] == ['x1', '10.0.12.2'] })
    assert_equal ['x1', '10.0.12.2'], m.lookup('10.0.99.50').then { [_1.interface, _1.next_hop] }
  end

  def test_equal_cost_with_no_neighbor_takes_the_highest_address
    assert_equal '10.0.13.3', mrib(ecmp).lookup('10.0.99.50').next_hop
  end

  # The choice is made on each lookup: a neighbor that comes moves it
  # without asking the kernel again.
  def test_a_new_neighbor_moves_the_choice
    known = [['x1', '10.0.12.2']]
    m = mrib(ecmp, neighbor: ->(i, a) { known.include?([i, a]) })
    assert_equal '10.0.12.2', m.lookup('10.0.99.50').next_hop
    known << ['y1', '10.0.13.3']
    assert_equal '10.0.13.3', m.lookup('10.0.99.50').next_hop
  end

  def test_the_kernel_is_asked_again_only_after_a_change
    nl = FakeNetlink.new({ '10.0.99.0/24' => route('10.0.99.0/24', 188, [2, '10.0.12.2']) })
    m = KernelMrib.new(netlink: nl)
    3.times { m.lookup('10.0.99.50') }
    assert_equal({ route: 1, links: 1 }, nl.asked)
    nl.routes = { '10.0.99.0/24' => route('10.0.99.0/24', 187, [3, '10.0.13.3']) }
    assert_equal 'x1', m.lookup('10.0.99.50').interface, 'not yet'
    m.changed
    r = m.lookup('10.0.99.50')
    assert_equal ['y1', 115], [r.interface, r.pref]
    assert_equal({ route: 2, links: 2 }, nl.asked)
  end

  def test_an_interface_not_yet_known_reads_the_links_again
    nl = FakeNetlink.new({ '10.0.12.0/24' => route('10.0.12.0/24', 2, [2, nil]),
                           '10.0.99.0/24' => route('10.0.99.0/24', 188, [4, '10.0.14.4']) })
    m = KernelMrib.new(netlink: nl)
    assert_equal 'x1', m.lookup('10.0.12.1').interface
    nl.names = nl.names.merge(4 => 'w1')
    assert_equal 'w1', m.lookup('10.0.99.50').interface
    assert_equal 2, nl.asked[:links]
  end
end
