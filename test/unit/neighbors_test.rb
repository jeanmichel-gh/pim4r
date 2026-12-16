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
require 'pim4r'
require_relative '../support/pcap'

# PIM::Neighbors on a manual clock, RFC 7761 4.3, rule by rule.
class Neighbors_Test < Test::Unit::TestCase
  include PIM
  N = Neighbors

  ME = '10.0.0.5'

  def neighbors(**opts)
    N.new(interface: 'eth0', address: ME, random: Random.new(7), **opts)
  end

  # A started interface whose first Hello has gone, at time 10.
  def running(**opts)
    n = neighbors(**opts)
    n.start(0.0)
    n.tick(n.hello_at)
    n
  end

  def hello(holdtime: 105, priority: 1, genid: 0xaa, lan: [0.5, 2.5, false], list: nil)
    options = []
    options << { type: :holdtime, value: holdtime } if holdtime
    if lan
      options << { type: :lan_prune_delay, propagation_delay: (lan[0] * 1000).round,
                   override_interval: (lan[1] * 1000).round, t: lan[2] }
    end
    options << { type: :dr_priority, value: priority } if priority
    options << { type: :genid, value: genid } if genid
    options << { type: :address_list, addresses: list } if list
    Hello.new(options: options)
  end

  def sends(actions)
    actions.grep(N::Send)
  end

  def events(actions)
    actions.reject { _1.is_a?(N::Send) }
  end

  # ---- 4.3.1, sending Hellos ----

  # The first Hello at a random time between 0 and Triggered_Hello_Delay,
  # then every Hello_Period.
  def test_the_first_hello_is_random_then_periodic
    n = neighbors
    assert_equal [], n.start(100.0)
    assert_operator n.hello_at, :>=, 100.0
    assert_operator n.hello_at, :<, 105.0
    assert_equal [], n.tick(n.hello_at - 0.001)
    first = n.hello_at
    assert_equal 1, sends(n.tick(first)).size
    assert_equal first + 30, n.hello_at
    assert_equal 1, sends(n.tick(first + 30)).size
    assert_equal first + 60, n.next_due
  end

  # The same seed gives the same times, as a test needs.
  def test_a_seed_gives_the_same_times
    a = neighbors.tap { _1.start(0.0) }
    b = neighbors.tap { _1.start(0.0) }
    assert_equal a.hello_at, b.hello_at
    assert_equal a.genid, b.genid
  end

  # Holdtime 3.5 x Hello_Period, the LAN Prune Delay, the DR Priority and
  # the GenID in every Hello, as FRR 10.7.1 orders them.
  def test_what_a_hello_carries
    n = running
    m = n.build
    assert_equal %i[holdtime lan_prune_delay dr_priority genid], m.options.map(&:name)
    assert_equal 105, m.holdtime
    lan = m.option(:lan_prune_delay)
    assert_equal [false, 500, 2500], [lan.t?, lan.propagation_delay, lan.override_interval]
    assert_equal 1, m.option(:dr_priority).value
    assert_equal n.genid, m.option(:genid).value
  end

  def test_the_options_follow_the_settings
    n = running(hello_period: 10, dr_priority: 9, propagation_delay: 1.0, override_interval: 3.0, tracking: true,
                secondary: ['10.0.0.6'])
    m = n.build
    assert_equal 35, m.holdtime
    assert_equal 9, m.option(:dr_priority).value
    lan = m.option(:lan_prune_delay)
    assert_equal [true, 1000, 3000], [lan.t?, lan.propagation_delay, lan.override_interval]
    assert_equal ['10.0.0.6'], m.option(:address_list).addresses.map(&:address)
  end

  # No LAN Prune Delay when it is turned off: it is a SHOULD on
  # multi-access LANs only.
  def test_no_lan_prune_delay_when_off
    assert_nil running(lan_prune_delay: false).build.option(:lan_prune_delay)
  end

  def test_a_holdtime_above_16_bits_is_refused
    assert_raise(ArgumentError) { neighbors(holdtime: 65_536) }
    assert_raise(ArgumentError) { neighbors(hello_period: 20_000) }
    assert_equal 0xffff, neighbors(holdtime: 0xffff).holdtime
  end

  # A new neighbor: a triggered Hello within rand(0, 5) s, which leaves
  # the periodic Hello where it was.
  def test_a_new_neighbor_triggers_a_hello
    n = running
    periodic = n.hello_at
    out = n.receive(hello, src: '10.0.0.9', now: 12.0)
    assert_equal [N::NeighborUp.new('10.0.0.9')], out.grep(N::NeighborUp)
    assert_operator n.triggered_at, :>=, 12.0
    assert_operator n.triggered_at, :<, 17.0
    assert_equal 1, sends(n.tick(n.triggered_at)).size
    assert_nil n.triggered_at
    assert_equal periodic, n.hello_at
  end

  # Two new neighbors before the triggered Hello: one Hello, at the
  # earlier time.
  def test_one_triggered_hello_for_two_neighbors
    n = running
    n.receive(hello, src: '10.0.0.9', now: 12.0)
    first = n.triggered_at
    n.receive(hello, src: '10.0.0.8', now: 12.5)
    assert_operator n.triggered_at, :<=, first
    assert_equal 1, sends(n.tick(n.triggered_at)).size
    assert_nil n.triggered_at
  end

  # A periodic Hello that goes first makes the triggered one needless.
  def test_the_periodic_hello_takes_the_triggered_ones_place
    n = running
    n.receive(hello, src: '10.0.0.9', now: n.hello_at - 0.1)
    assert_equal 1, sends(n.tick(n.hello_at)).size
    assert_nil n.triggered_at
  end

  # The same neighbor again, same GenID: no triggered Hello.
  def test_a_known_neighbor_triggers_nothing
    n = running
    n.receive(hello, src: '10.0.0.9', now: 12.0)
    n.tick(n.triggered_at)
    assert_equal [], n.receive(hello, src: '10.0.0.9', now: 40.0)
    assert_nil n.triggered_at
  end

  # A Join/Prune or an Assert before the first Hello, or while a
  # triggered Hello waits, needs a Hello at once.
  def test_hello_first
    n = neighbors
    n.start(0.0)
    assert_equal 1, n.hello_first(0.5).size
    assert_equal [], n.hello_first(0.6), 'this address has sent one'
    n.receive(hello, src: '10.0.0.9', now: 1.0)
    periodic = n.hello_at
    assert_equal 1, n.hello_first(1.1).size
    assert_nil n.triggered_at
    assert_equal periodic, n.hello_at
    assert_equal [], n.hello_first(1.2)
  end

  def test_hello_first_before_start_is_nothing
    assert_equal [], neighbors.hello_first(0.0)
  end

  # Our own Hello, looped back, is not a neighbor.
  def test_our_own_hello_is_ignored
    n = running
    assert_equal [], n.receive(n.build, src: ME, now: 12.0)
    assert_equal [], n.neighbors
  end

  # Nothing is heard or sent before start.
  def test_nothing_before_start
    n = neighbors
    assert_equal [], n.receive(hello, src: '10.0.0.9', now: 0.0)
    assert_equal [], n.tick(100.0)
    assert_nil n.next_due
  end

  # ---- 4.3.2, the Neighbor Liveness Timer ----

  def test_the_holdtime_sets_the_liveness_timer
    n = running
    n.receive(hello(holdtime: 20), src: '10.0.0.9', now: 12.0)
    assert_equal 32.0, n.neighbor('10.0.0.9').expires
    n.receive(hello(holdtime: 20), src: '10.0.0.9', now: 25.0)
    assert_equal 45.0, n.neighbor('10.0.0.9').expires
    assert_equal 12.0, n.neighbor('10.0.0.9').since
  end

  # Without a Holdtime option, Default_Hello_Holdtime, 105 s.
  def test_no_holdtime_is_105_seconds
    n = running
    n.receive(hello(holdtime: nil), src: '10.0.0.9', now: 12.0)
    assert_equal [105, 117.0], n.neighbor('10.0.0.9').to_h.values_at(:holdtime, :expires)
  end

  def test_a_neighbor_expires
    n = running(dr_priority: 0, hello_period: 100)
    n.receive(hello(holdtime: 20), src: '10.0.0.9', now: 12.0)
    assert_equal '10.0.0.9', n.dr
    assert_equal 32.0, n.neighbor('10.0.0.9').expires
    n.tick(n.triggered_at)
    assert_equal 32.0, n.next_due
    out = n.tick(32.0)
    assert_equal [N::NeighborDown.new('10.0.0.9', :expired), N::DrChange.new('10.0.0.9', ME)], events(out)
    assert_false n.neighbor?('10.0.0.9')
  end

  # A Hello that comes after the timer ran out, before tick saw it,
  # brings back a new neighbor.
  def test_a_hello_after_expiry_is_a_new_neighbor
    n = running
    n.receive(hello(holdtime: 20), src: '10.0.0.9', now: 12.0)
    out = n.receive(hello(holdtime: 20), src: '10.0.0.9', now: 33.0)
    assert_equal [N::NeighborDown.new('10.0.0.9', :expired), N::NeighborUp.new('10.0.0.9')],
                 out.grep(N::NeighborDown) + out.grep(N::NeighborUp)
    assert_equal 33.0, n.neighbor('10.0.0.9').since
  end

  # Holdtime 0xffff: never timed out (4.9.2).
  def test_holdtime_ffff_never_expires
    n = running
    n.receive(hello(holdtime: 0xffff), src: '10.0.0.9', now: 12.0)
    assert_nil n.neighbor('10.0.0.9').expires
    n.tick(1e9)
    assert_true n.neighbor?('10.0.0.9')
  end

  # Holdtime 0: a goodbye, the neighbor removed at once (4.9.2).
  def test_holdtime_0_removes_the_neighbor
    n = running(dr_priority: 0)
    n.receive(hello, src: '10.0.0.9', now: 12.0)
    out = n.receive(hello(holdtime: 0), src: '10.0.0.9', now: 13.0)
    assert_equal [N::NeighborDown.new('10.0.0.9', :goodbye), N::DrChange.new('10.0.0.9', ME)], out
    assert_false n.neighbor?('10.0.0.9')
  end

  def test_a_goodbye_from_a_stranger_is_nothing
    assert_equal [], running.receive(hello(holdtime: 0), src: '10.0.0.9', now: 12.0)
  end

  # ---- 4.3.1, the GenID ----

  # A new GenID: the old Hello information goes, and a triggered Hello.
  def test_a_new_genid_supersedes_the_old_information
    n = running
    n.receive(hello(genid: 1, list: ['10.0.0.19']), src: '10.0.0.9', now: 12.0)
    n.tick(n.triggered_at)
    out = n.receive(hello(genid: 2, priority: nil, lan: nil), src: '10.0.0.9', now: 20.0)
    assert_equal [N::NeighborRestart.new('10.0.0.9', 1, 2)], out.grep(N::NeighborRestart)
    nb = n.neighbor('10.0.0.9')
    assert_equal [2, nil, nil, [], 20.0], nb.to_h.values_at(:genid, :dr_priority, :propagation_delay, :secondary, :since)
    assert_not_nil n.triggered_at
  end

  # A neighbor that sent no GenID and now sends one has restarted; one
  # that stops sending it has not.
  def test_a_genid_that_appears_is_new
    n = running
    n.receive(hello(genid: nil), src: '10.0.0.9', now: 12.0)
    out = n.receive(hello(genid: 5), src: '10.0.0.9', now: 13.0)
    assert_equal 1, out.grep(N::NeighborRestart).size
    assert_equal 'neighbor 10.0.0.9 restarted, GenID none -> 0x00000005', out.grep(N::NeighborRestart)[0].to_s
    assert_equal [], n.receive(hello(genid: nil), src: '10.0.0.9', now: 14.0).grep(N::NeighborRestart)
  end

  # Every start is a new GenID; genid: names only the first.
  def test_a_restart_draws_a_new_genid
    n = neighbors(genid: 0x1234)
    n.start(0.0)
    assert_equal 0x1234, n.genid
    n.stop(1.0)
    n.start(2.0)
    assert_not_equal 0x1234, n.genid
  end

  # ---- 4.3.2, the DR ----

  def test_alone_i_am_dr
    n = running
    assert_equal ME, n.dr
    assert_true n.i_am_dr?
  end

  def test_the_higher_priority_is_dr
    n = running(dr_priority: 5)
    out = n.receive(hello(priority: 6), src: '10.0.0.1', now: 12.0)
    assert_equal [N::DrChange.new(ME, '10.0.0.1')], out.grep(N::DrChange)
    assert_false n.i_am_dr?
    n.receive(hello(priority: 4), src: '10.0.0.200', now: 12.0)
    assert_equal '10.0.0.1', n.dr
  end

  def test_equal_priorities_go_to_the_higher_address
    n = running
    n.receive(hello, src: '10.0.0.9', now: 12.0)
    n.receive(hello, src: '10.0.0.3', now: 12.0)
    assert_equal '10.0.0.9', n.dr
  end

  # The highest address compares as a number, not as text.
  def test_addresses_compare_as_numbers
    n = running
    n.receive(hello, src: '10.0.0.10', now: 12.0)
    assert_equal '10.0.0.10', n.dr
  end

  # One neighbor without a DR Priority: the address alone decides.
  def test_a_neighbor_without_priority_means_the_address_alone
    n = running(dr_priority: 100)
    n.receive(hello(priority: 1), src: '10.0.0.9', now: 12.0)
    assert_equal ME, n.dr
    n.receive(hello(priority: nil), src: '10.0.0.2', now: 12.0)
    assert_equal '10.0.0.9', n.dr
    n.receive(hello(holdtime: 0), src: '10.0.0.2', now: 13.0)
    assert_equal ME, n.dr
  end

  # The DR Priority is 32 bits unsigned.
  def test_the_priority_is_unsigned
    n = running
    n.receive(hello(priority: 0xffffffff), src: '10.0.0.1', now: 12.0)
    assert_equal '10.0.0.1', n.dr
  end

  # A change of our own priority moves the DR.
  def test_our_priority_moves_the_dr
    n = running
    n.receive(hello, src: '10.0.0.9', now: 12.0)
    assert_equal [N::DrChange.new('10.0.0.9', ME)], n.set(13.0, dr_priority: 2)
    assert_equal 2, n.build.option(:dr_priority).value
    assert_equal [], n.set(14.0, dr_priority: 3)
  end

  def test_ipv6_addresses
    n = N.new(interface: 'eth0', address: 'fe80::5', random: Random.new(1))
    n.start(0.0)
    n.receive(hello, src: 'fe80::10', now: 1.0)
    n.receive(hello, src: 'fe80::9', now: 1.0)
    assert_equal 'fe80::10', n.dr
  end

  # ---- 4.3.3, the LAN Prune Delay ----

  def test_with_no_neighbor_our_own_values
    n = running(propagation_delay: 1.0, override_interval: 3.0)
    assert_true n.lan_delay_enabled?
    assert_equal [1.0, 3.0], [n.effective_propagation_delay, n.effective_override_interval]
  end

  def test_the_largest_values_are_effective
    n = running
    n.receive(hello(lan: [0.7, 2.0, false]), src: '10.0.0.9', now: 12.0)
    n.receive(hello(lan: [0.2, 4.0, false]), src: '10.0.0.8', now: 12.0)
    assert_equal [0.7, 4.0], [n.effective_propagation_delay, n.effective_override_interval]
  end

  # One neighbor without the option: the defaults, and suppression.
  def test_one_neighbor_without_the_option_means_the_defaults
    n = running(propagation_delay: 1.0, override_interval: 3.0, tracking: true)
    n.receive(hello(lan: [0.7, 4.0, true]), src: '10.0.0.9', now: 12.0)
    assert_false n.suppression_enabled?
    n.receive(hello(lan: nil), src: '10.0.0.8', now: 12.0)
    assert_false n.lan_delay_enabled?
    assert_equal [0.5, 2.5], [n.effective_propagation_delay, n.effective_override_interval]
    assert_true n.suppression_enabled?
  end

  # Join suppression stays on unless every neighbor sets the T bit.
  def test_suppression_needs_every_t_bit
    n = running(tracking: true)
    n.receive(hello(lan: [0.5, 2.5, true]), src: '10.0.0.9', now: 12.0)
    assert_false n.suppression_enabled?
    n.receive(hello(lan: [0.5, 2.5, false]), src: '10.0.0.8', now: 12.0)
    assert_true n.suppression_enabled?
  end

  # ---- 4.3.4, secondary addresses ----

  def test_the_address_list_replaces_and_its_absence_deletes
    n = running
    n.receive(hello(list: %w[10.1.0.9 10.2.0.9]), src: '10.0.0.9', now: 12.0)
    assert_equal %w[10.1.0.9 10.2.0.9], n.neighbor('10.0.0.9').secondary
    n.receive(hello(list: %w[10.3.0.9]), src: '10.0.0.9', now: 13.0)
    assert_equal %w[10.3.0.9], n.neighbor('10.0.0.9').secondary
    n.receive(hello, src: '10.0.0.9', now: 14.0)
    assert_equal [], n.neighbor('10.0.0.9').secondary
  end

  # The primary address in the list is left out.
  def test_the_primary_is_left_out
    n = running
    n.receive(hello(list: %w[10.0.0.9 10.1.0.9]), src: '10.0.0.9', now: 12.0)
    assert_equal %w[10.1.0.9], n.neighbor('10.0.0.9').secondary
  end

  # Another family's addresses are not secondary addresses here.
  def test_another_family_is_left_out
    n = running
    n.receive(hello(list: %w[fd99::2 10.1.0.9]), src: '10.0.0.9', now: 12.0)
    assert_equal %w[10.1.0.9], n.neighbor('10.0.0.9').secondary
  end

  # An address another neighbor listed moves: the newest mapping only.
  def test_a_conflict_keeps_the_newest
    n = running
    n.receive(hello(list: %w[10.1.0.1 10.1.0.2]), src: '10.0.0.9', now: 12.0)
    out = n.receive(hello(list: %w[10.1.0.2]), src: '10.0.0.8', now: 13.0)
    assert_equal [N::AddressConflict.new('10.1.0.2', '10.0.0.9', '10.0.0.8')], out.grep(N::AddressConflict)
    assert_equal %w[10.1.0.1], n.neighbor('10.0.0.9').secondary
    assert_equal '10.0.0.8', n.nbr('10.1.0.2')
  end

  # NBR(I, A): a primary or secondary address to the primary.
  def test_nbr
    n = running
    n.receive(hello(list: %w[10.1.0.9]), src: '10.0.0.9', now: 12.0)
    assert_equal '10.0.0.9', n.nbr('10.0.0.9')
    assert_equal '10.0.0.9', n.nbr('10.1.0.9')
    assert_nil n.nbr('10.1.0.8')
    assert_true n.neighbor?('10.0.0.9')
    assert_false n.neighbor?('10.1.0.9'), 'a Hello comes from the primary address'
  end

  # A new secondary list is sent at once.
  def test_a_new_secondary_list_is_sent_at_once
    n = running
    out = n.set(12.0, secondary: %w[10.0.1.5])
    assert_equal ['10.0.1.5'], sends(out)[0].message.option(:address_list).addresses.map(&:address)
    assert_equal ME, sends(out)[0].src
  end

  # ---- stopping, and a new address ----

  # A goodbye with Holdtime 0 at once, every neighbor forgotten.
  def test_stop_sends_a_goodbye
    n = running(dr_priority: 0)
    n.receive(hello, src: '10.0.0.9', now: 12.0)
    out = n.stop(13.0)
    assert_equal 0, sends(out)[0].message.holdtime
    assert_equal [N::NeighborDown.new('10.0.0.9', :stopped), N::DrChange.new('10.0.0.9', ME)], events(out)
    assert_nil n.next_due
    assert_equal [], n.stop(14.0)
  end

  # A new address: a goodbye from the old one, then a Hello from the
  # new one.
  def test_readdress
    n = running
    out = n.readdress(12.0, '10.0.0.6')
    assert_equal [[0, ME], [105, '10.0.0.6']], sends(out).map { [_1.message.holdtime, _1.src] }
    assert_equal [N::DrChange.new(ME, '10.0.0.6')], events(out)
    assert_equal [], n.hello_first(12.1)
    assert_equal [], n.readdress(13.0, '10.0.0.6')
  end

  # Before start a new address is only noted.
  def test_readdress_before_start
    n = neighbors
    assert_equal [N::DrChange.new(ME, '10.0.0.6')], n.readdress(0.0, '10.0.0.6')
    n.start(0.0)
    assert_equal '10.0.0.6', sends(n.tick(n.hello_at))[0].src
  end

  # ---- FRR's Hellos ----

  # FRR 10.7.1's Hello as a neighbor: its values recorded, its IPv6
  # address in the Address List left out.
  def test_frr_hello
    pk = Pcap.packets(File.expand_path('../fixtures/frr-pim.pcap', __dir__))
             .find { _1.source == '10.99.0.11' && Message.new(_1.payload).is_a?(Hello) }
    n = running
    assert_equal [N::NeighborUp.new('10.99.0.11'), N::DrChange.new(ME, '10.99.0.11')],
                 n.receive(Message.new(pk.payload), src: pk.source, now: 12.0)
    nb = n.neighbor('10.99.0.11')
    assert_equal [105, 1, 0.5, 2.5, false, []],
                 nb.to_h.values_at(:holdtime, :dr_priority, :propagation_delay, :override_interval, :tracking,
                                   :secondary)
    assert_equal 0x7e1fecb0, nb.genid
    assert_equal '10.99.0.11', n.dr
  end

  # ---- what the owner logs ----

  def test_the_actions_read_as_text
    assert_equal 'neighbor 10.0.0.9 up', N::NeighborUp.new('10.0.0.9').to_s
    assert_equal 'neighbor 10.0.0.9 down, expired', N::NeighborDown.new('10.0.0.9', :expired).to_s
    assert_equal 'DR 10.0.0.5 -> 10.0.0.9', N::DrChange.new(ME, '10.0.0.9').to_s
    assert_equal 'secondary address 10.1.0.2 moved from 10.0.0.9 to 10.0.0.8',
                 N::AddressConflict.new('10.1.0.2', '10.0.0.9', '10.0.0.8').to_s
    assert_equal 'send PIMv2, Hello, length 34 from 10.0.0.5', N::Send.new(running.build, ME).to_s
  end
end
