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
require 'pim/mrib'

class Mrib_Test < Test::Unit::TestCase
  include PIM

  def setup
    @mrib = Mrib.new
    @mrib.add('10.0.0.0/8', interface: 'eth0', next_hop: '10.0.12.2', pref: 110, metric: 20)
    @mrib.add('10.1.0.0/16', interface: 'eth1', next_hop: '10.0.13.3')
    @mrib.add('10.0.12.0/24', interface: 'eth0')
  end

  def test_the_longest_prefix_wins
    assert_equal ['eth1', '10.0.13.3'], @mrib.lookup('10.1.2.3').then { [_1.interface, _1.next_hop] }
    assert_equal ['eth0', '10.0.12.2', 110, 20], @mrib.lookup('10.2.0.1').to_h.values_at(:interface, :next_hop, :pref, :metric)
  end

  def test_a_connected_prefix_has_no_next_hop
    route = @mrib.lookup('10.0.12.9')
    assert route.connected?
    assert_nil route.next_hop
    assert_equal '10.0.12.0/24 connected on eth0', route.to_s
  end

  def test_no_route_and_another_family
    assert_nil @mrib.lookup('192.0.2.1')
    assert_nil @mrib.lookup('2001:db8::1')
  end

  def test_remove_and_replace
    @mrib.remove('10.1.0.0/16')
    assert_equal 'eth0', @mrib.lookup('10.1.2.3').interface
    @mrib.add('10.0.0.0/8', interface: 'eth2', next_hop: '10.0.14.4')
    assert_equal '10.0.0.0/8 via 10.0.14.4 on eth2', @mrib.lookup('10.1.2.3').to_s
    assert_equal 2, @mrib.routes.size
  end

  # Each lookup after a change sees it: the table, longest prefix
  # first, is made again.
  def test_a_lookup_after_each_change
    assert_equal 'eth1', @mrib.lookup('10.1.2.3').interface
    @mrib.add('10.1.2.0/24', interface: 'eth3')
    assert_equal 'eth3', @mrib.lookup('10.1.2.3').interface
    @mrib.remove('10.1.2.0/24')
    assert_equal 'eth1', @mrib.lookup('10.1.2.3').interface
    @mrib.remove('10.1.0.0/16')
    assert_equal 'eth0', @mrib.lookup('10.1.2.3').interface
  end

  def test_the_shortest_and_longest_prefixes_and_ipv6
    @mrib.add('0.0.0.0/0', interface: 'eth9', next_hop: '10.0.12.9')
    @mrib.add('10.1.2.3/32', interface: 'eth4')
    @mrib.add('2001:db8::/32', interface: 'eth5')
    assert_equal %w[eth9 eth4 eth1 eth5], %w[192.0.2.1 10.1.2.3 10.1.2.4 2001:db8::1].map { @mrib.lookup(_1).interface }
    assert_nil @mrib.lookup('2001:db9::1')
    assert_equal 'eth4', @mrib.lookup(IPAddr.new('10.1.2.3')).interface
  end

  # The addresses parsed are kept, up to Mrib::PARSED: a stream of new
  # ones starts the table again.
  def test_the_addresses_kept_stay_few
    5000.times { @mrib.lookup("10.2.#{_1 / 256}.#{_1 % 256}") }
    assert_operator Mrib.instance_variable_get(:@parsed).size, :<=, Mrib::PARSED
    assert_equal 'eth0', @mrib.lookup('10.2.19.135').interface
  end

end
