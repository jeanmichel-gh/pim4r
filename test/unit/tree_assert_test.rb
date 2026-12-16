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
require 'pim/tree'

# PIM::Tree's Assert machines (RFC 7761 4.6) on two LANs:
#
#   eth0 10.0.0.1, upstream: U 10.0.0.2, the MRIB's next hop to S and
#        the RP, and V 10.0.0.3, another router
#   eth1 10.0.1.1, downstream: X 10.0.1.9, another forwarder, and D
#        10.0.1.5, a downstream router; this router is the DR
#
#   S 10.8.1.1 via U, preference 110, metric 20; RP 10.9.9.9 via U,
#   preference 110, metric 30
class TreeAssert_Test < Test::Unit::TestCase
  include PIM

  G = '239.1.1.1'
  S = '10.8.1.1'
  RP = '10.9.9.9'
  ME0 = '10.0.0.1'
  ME1 = '10.0.1.1'
  U = '10.0.0.2'
  V = '10.0.0.3'
  X = '10.0.1.9'
  D = '10.0.1.5'
  STAR = { source: RP, wildcard: true, rpt: true }.freeze

  # t_override 1.25 s, the middle of Effective_Override_Interval.
  class Half
    def rand(*) = 0.5
  end

  def setup
    rps = RpSet.new
    rps.add(group: '224.0.0.0/4', rp: RP)
    @mrib = Mrib.new
    @mrib.add('10.0.0.0/24', interface: 'eth0')
    @mrib.add('10.0.1.0/24', interface: 'eth1')
    @mrib.add('10.8.0.0/16', interface: 'eth0', next_hop: U, pref: 110, metric: 20)
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U, pref: 110, metric: 30)
    @tree = Tree.new(rp_set: rps, mrib: @mrib, random: Half.new)
    @n = { 'eth0' => interface('eth0', ME0), 'eth1' => interface('eth1', ME1) }
    hear('eth0', U)
    hear('eth0', V)
    hear('eth1', X)
    hear('eth1', D)
  end

  def interface(name, address)
    n = Neighbors.new(interface: name, address: address, dr_priority: 100, random: Random.new(1))
    n.start(0)
    @tree.add_interface(n)
    n
  end

  def hear(iface, address, genid: 1, holdtime: 105, now: 0)
    hello = Hello.new(options: [{ type: :holdtime, value: holdtime }, { type: :genid, value: genid },
                                { type: :dr_priority, value: 1 }])
    @tree.neighbors_changed(iface, @n[iface].receive(hello, src: address, now: now), now: now)
  end

  def join(iface, entry, now: 1, src: D, upstream: ME1, prune: false)
    jp = JoinPrune.new(upstream: upstream, holdtime: 210,
                       groups: [{ group: "#{G}/32", (prune ? :prunes : :joins) => [entry] }])
    @tree.receive_join_prune(jp, interface: iface, src: src, now: now)
  end

  def assert_msg(source: S, rpt: false, pref: 110, metric: 20)
    Assert.new(group: "#{G}/32", source: source, rpt: rpt, preference: pref, metric: metric)
  end

  def rx(message, from: X, iface: 'eth1', now: 5)
    @tree.receive_assert(message, interface: iface, src: from, now: now)
  end

  def data(iface, now: 3, source: S)
    @tree.receive_data(source: source, group: G, interface: iface, now: now)
  end

  def changes(actions) = actions.grep(Tree::AssertChange).map(&:to_s)

  def sent(actions) = actions.grep(Tree::Send).map { [_1.message.to_hash, _1.interface] }

  def asserts_sent(actions) = sent(actions).select { _1[0][:type] == :assert }

  def jps(actions) = sent(actions).select { _1[0][:type] == :join_prune }.map(&:first)

  # D joins (S,G) on eth1; S's packets on eth0 set the SPT bit.
  def sg_forwarder
    join('eth1', S)
    data('eth0', now: 2)
    assert @tree.spt_bit(S, G)
  end

  # ---- (S,G) on a downstream LAN (4.6.1).

  def test_data_on_an_olist_interface_wins_the_sg_assert
    sg_forwarder
    assert @tree.could_assert(S, G, 'eth1')
    actions = data('eth1')
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> winner"], changes(actions)
    assert_equal [[{ type: :assert, group: "#{G}/32", source: S, preference: 110, metric: 20 }, 'eth1']],
                 asserts_sent(actions)
    assert_equal [{ kind: :sg, source: S, group: G, interface: 'eth1', state: :winner, winner: ME1,
                    metric: Tree::AssertMetric.new(false, 110, 20, ME1), assert_timer: 180, yielded: false }],
                 @tree.asserts
  end

  def test_no_assert_before_the_spt_bit
    join('eth1', S)
    assert_false @tree.could_assert(S, G, 'eth1')
    assert_empty changes(data('eth1'))
    assert_empty @tree.asserts
  end

  def test_a_preferred_assert_loses_and_prunes_upstream
    sg_forwarder
    data('eth1')
    actions = rx(assert_msg(pref: 100))
    assert_equal ["(#{S},#{G}) assert on eth1: winner -> loser"], changes(actions)
    assert @tree.lost_assert(S, G, 'eth1')
    assert_equal [], @tree.inherited_olist(S, G)
    assert_equal [{ type: :join_prune, upstream: U, holdtime: 210, groups: [{ group: "#{G}/32", prunes: [S] }] }],
                 jps(actions), 'JoinDesired(S,G) -> FALSE'
    assert_equal 185, @tree.asserts.first[:assert_timer], 'Assert_Time'
  end

  def test_an_equal_metric_is_won_by_the_higher_address
    sg_forwarder
    data('eth1')
    assert_equal ["(#{S},#{G}) assert on eth1: winner -> loser"], changes(rx(assert_msg))
    assert_equal X, @tree.assert_winner(S, G, 'eth1')
  end

  def test_an_inferior_assert_is_answered
    sg_forwarder
    data('eth1')
    actions = rx(assert_msg(pref: 120), now: 50)
    assert_empty changes(actions)
    assert_equal 1, asserts_sent(actions).size
    assert_equal 227, @tree.asserts.first[:assert_timer]
  end

  def test_an_inferior_assert_in_no_info_wins
    sg_forwarder
    actions = rx(assert_msg(pref: 120))
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> winner"], changes(actions)
    assert_equal 1, asserts_sent(actions).size
  end

  def test_the_winner_resends_before_the_losers_forget
    sg_forwarder
    data('eth1')
    assert_equal 180, @tree.asserts.first[:assert_timer], 'Assert_Time - Assert_Override_Interval'
    assert_empty asserts_sent(@tree.tick(179.9))
    actions = @tree.tick(180)
    assert_equal 1, asserts_sent(actions).size
    assert_equal 357, @tree.asserts.first[:assert_timer]
  end

  def test_the_loser_forgets_on_its_timer_and_joins_again
    sg_forwarder
    data('eth1')
    rx(assert_msg(pref: 100))
    actions = @tree.tick(185)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(actions)
    assert_equal ['eth1'], @tree.inherited_olist(S, G)
  end

  def test_the_winners_cancel_ends_the_loss
    sg_forwarder
    data('eth1')
    rx(assert_msg(pref: 100))
    actions = rx(assert_msg(rpt: true, pref: Assert::INFINITE_PREFERENCE, metric: Assert::INFINITE_METRIC), now: 9)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(actions)
  end

  def test_a_cancel_from_another_router_makes_the_forwarder_assert
    sg_forwarder
    actions = rx(assert_msg(rpt: true, pref: Assert::INFINITE_PREFERENCE, metric: Assert::INFINITE_METRIC))
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> winner"], changes(actions)
    assert_empty @tree.asserts.select { _1[:kind] == :star_g }, 'it changed (S,G): (*,G) does not see it'
  end

  def test_the_winner_cancels_when_it_stops_forwarding
    sg_forwarder
    data('eth1')
    actions = join('eth1', S, prune: true, now: 10)
    assert_empty changes(actions), 'Prune-Pending: still forwarding'
    actions = @tree.tick(13)
    assert_equal ["(#{S},#{G}) assert on eth1: winner -> no_info"], changes(actions)
    assert_equal [[{ type: :assert, group: "#{G}/32", source: S, rpt: true, preference: Assert::INFINITE_PREFERENCE,
                     metric: Assert::INFINITE_METRIC }, 'eth1']], asserts_sent(actions)
  end

  # 4.6.1, "Receive Join(S,G) on Interface I".
  def test_a_join_to_the_loser_ends_its_loss
    sg_forwarder
    data('eth1')
    rx(assert_msg(pref: 100))
    actions = join('eth1', S, now: 20)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(actions)
    assert_equal ['eth1'], @tree.inherited_olist(S, G)
  end

  def test_the_winners_restart_or_death_ends_the_loss
    sg_forwarder
    data('eth1')
    rx(assert_msg(pref: 100))
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(hear('eth1', X, genid: 2, now: 30))
    data('eth1', now: 31)
    rx(assert_msg(pref: 100), now: 32)
    hear('eth1', X, genid: 2, holdtime: 0, now: 33)
    assert_empty @tree.asserts
  end

  def test_an_assert_from_a_stranger_is_dropped
    sg_forwarder
    actions = rx(assert_msg(pref: 100), from: '10.0.1.77')
    assert_equal ['not_a_neighbor'], actions.grep(Tree::Findings).flat_map { _1.findings.map(&:name) }.map(&:to_s)
    assert_empty @tree.asserts
  end

  # ---- (S,G) on the upstream LAN: tracking, RPF' and A6.

  def test_an_upstream_assert_moves_the_join_to_the_winner
    @tree.local_include('eth1', G, S)
    actions = @tree.refresh(1)
    assert_equal [{ type: :join_prune, upstream: U, holdtime: 210, groups: [{ group: "#{G}/32", joins: [S] }] }],
                 jps(actions)
    assert @tree.assert_tracking_desired(S, G, 'eth0')
    actions = rx(assert_msg(pref: 100), from: V, iface: 'eth0', now: 5)
    assert_equal ["(#{S},#{G}) assert on eth0: no_info -> loser"], changes(actions)
    assert @tree.spt_bit(S, G), 'A6: on RPF_interface(S), joined'
    assert_equal Tree::Rpf.new('eth0', V), @tree.rpf_prime(S, G)
    assert_false @tree.lost_assert(S, G, 'eth0'), 'never on RPF_interface(S)'
    assert_empty jps(actions), 'due to an Assert: no Join yet'
    assert_equal 6.25, @tree.upstream.find { _1[:kind] == :sg }[:join_timer], 't_override'
    assert_equal [{ type: :join_prune, upstream: V, holdtime: 210, groups: [{ group: "#{G}/32", joins: [S] }] }],
                 jps(@tree.tick(6.25))
  end

  def test_the_upstream_loss_ends_when_the_route_moves
    @tree.local_include('eth1', G, S)
    @tree.refresh(1)
    rx(assert_msg(pref: 100), from: V, iface: 'eth0', now: 5)
    @mrib.add('10.8.0.0/16', interface: 'eth1', next_hop: X, pref: 110, metric: 20)
    actions = @tree.refresh(6)
    assert_includes changes(actions), "(#{S},#{G}) assert on eth0: loser -> no_info"
  end

  def test_the_upstream_loss_ends_when_we_no_longer_want_s
    @tree.local_include('eth1', G, S)
    @tree.refresh(1)
    rx(assert_msg(pref: 100), from: V, iface: 'eth0', now: 5)
    @tree.local_clear('eth1', G, S)
    assert_includes changes(@tree.refresh(6)), "(#{S},#{G}) assert on eth0: loser -> no_info"
  end

  # Tracking by its last line: on RPF_interface(RP(G)), (*,G) joined,
  # no SPT bit. A6 sets no SPT bit, since (S,G) is not joined; when S's
  # route moves, "RPF_interface(S) stops being I" ends the loss though
  # the tracking holds.
  def test_an_sg_assert_on_the_shared_trees_interface
    @tree.local_include('eth1', G)
    @tree.refresh(1)
    assert @tree.assert_tracking_desired(S, G, 'eth0')
    actions = rx(assert_msg(pref: 100), from: V, iface: 'eth0', now: 5)
    assert_equal ["(#{S},#{G}) assert on eth0: no_info -> loser"], changes(actions)
    assert_false @tree.spt_bit(S, G)
    assert_equal Tree::Rpf.new('eth0', V), @tree.rpf_prime_rpt(S, G)
    @mrib.add('10.8.0.0/16', interface: 'eth1', next_hop: X, pref: 110, metric: 20)
    assert @tree.assert_tracking_desired(S, G, 'eth0')
    assert_equal ["(#{S},#{G}) assert on eth0: loser -> no_info"], changes(@tree.refresh(6))
  end

  def test_an_untracked_upstream_assert_is_ignored
    assert_empty changes(rx(assert_msg(pref: 100), from: V, iface: 'eth0'))
    assert_empty @tree.asserts
  end

  # 4.6.5's note: a loss to a metric worse than this router's SPT metric
  # is no loss for lost_assert(S,G,I); it stays one for (S,G,rpt).
  def test_lost_assert_ignores_a_winner_worse_than_my_spt_metric
    join('eth1', STAR)
    @tree.refresh(1)
    rx(assert_msg(pref: 120), now: 2)
    assert @tree.i_am_assert_loser(S, G, 'eth1'), 'acceptable against my RPT metric'
    assert_false @tree.lost_assert(S, G, 'eth1')
    assert @tree.lost_assert_rpt(S, G, 'eth1')
    assert_equal [], @tree.inherited_olist_rpt(S, G)
  end

  # ---- Update_SPTbit (4.2.2).

  def test_the_first_packet_of_a_connected_source_sets_the_spt_bit
    @tree.local_include('eth0', G, '10.0.1.50')
    data('eth1', source: '10.0.1.50')
    assert @tree.spt_bit('10.0.1.50', G)
  end

  def test_no_spt_bit_while_both_trees_share_an_interface_and_differ
    join('eth1', STAR)
    join('eth1', S)
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: V, pref: 110, metric: 30)
    @tree.refresh(2)
    data('eth0')
    assert_false @tree.spt_bit(S, G), 'same interface, RPF\' differs, the olist not NULL'
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U, pref: 110, metric: 30)
    @tree.refresh(3)
    data('eth0', now: 4)
    assert @tree.spt_bit(S, G), 'RPF\'(S,G) == RPF\'(*,G)'
  end

  def test_the_spt_bit_when_the_trees_use_other_interfaces
    @n['eth2'] = interface('eth2', '10.0.2.1')
    hear('eth2', '10.0.2.2')
    @mrib.add('10.9.0.0/16', interface: 'eth2', next_hop: '10.0.2.2', pref: 110, metric: 30)
    join('eth1', STAR)
    join('eth1', S)
    data('eth0')
    assert @tree.spt_bit(S, G)
    assert_false @tree.lost_assert_rpt(S, G, 'eth0')
    rx(assert_msg(pref: 100), from: V, iface: 'eth0', now: 5)
    assert @tree.i_am_assert_loser(S, G, 'eth0')
    assert_false @tree.lost_assert_rpt(S, G, 'eth0'), 'RPF_interface(S), with the SPT bit'
  end

  # ---- (*,G) (4.6.2).

  def star_forwarder
    join('eth1', STAR)
    @tree.refresh(1)
  end

  def test_data_on_an_olist_interface_wins_the_star_assert
    star_forwarder
    actions = data('eth1')
    assert_equal ["(*,#{G}) assert on eth1: no_info -> winner"], changes(actions)
    assert_equal [[{ type: :assert, group: "#{G}/32", source: '0.0.0.0', rpt: true, preference: 110, metric: 30 },
                   'eth1']], asserts_sent(actions)
  end

  def test_a_preferred_star_assert_loses_and_prunes_upstream
    star_forwarder
    data('eth1')
    actions = rx(assert_msg(source: '0.0.0.0', rpt: true, pref: 100, metric: 30))
    assert_equal ["(*,#{G}) assert on eth1: winner -> loser"], changes(actions)
    assert_equal ['eth1'], @tree.lost_assert_star(G)
    assert_equal [{ type: :join_prune, upstream: U, holdtime: 210,
                    groups: [{ group: "#{G}/32", prunes: [STAR] }] }], jps(actions)
  end

  # A router on the RP tree alone, with no (S,G) state, loses an (S,G)
  # Assert on its one downstream LAN: inherited_olist(S,G,rpt) empties,
  # so PruneDesired(S,G,rpt) prunes S off the RP tree (4.5.7), and the
  # periodic Join(*,G) carries the Prune(S,G,rpt), since the Assert
  # winner state is (S,G) state (4.1.3, 4.5.6). Found by the property
  # test's seed 38, where the RP kept forwarding S to a loser.
  def test_an_sg_assert_lost_on_the_rp_tree_alone_prunes_s_upstream
    star_forwarder
    actions = rx(assert_msg(pref: 100))
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> loser"], changes(actions)
    assert_equal [], @tree.inherited_olist_rpt(S, G)
    assert_equal [{ type: :join_prune, upstream: U, holdtime: 210,
                    groups: [{ group: "#{G}/32", prunes: [{ source: S, rpt: true }] }] }], jps(actions)
    periodic = jps(@tree.tick(@tree.next_due))
    assert_equal [{ type: :join_prune, upstream: U, holdtime: 210,
                    groups: [{ group: "#{G}/32", joins: [STAR], prunes: [{ source: S, rpt: true }] }] }],
                 periodic, 'the Join(*,G) with its Prune(S,G,rpt)'
  end

  def test_an_rpt_assert_naming_s_reaches_star_when_sg_stays_no_info
    star_forwarder
    actions = rx(assert_msg(rpt: true, pref: 100, metric: 30))
    assert_equal ["(*,#{G}) assert on eth1: no_info -> loser"], changes(actions)
  end

  def test_an_spt_assert_is_not_a_star_assert
    star_forwarder
    data('eth1')
    actions = rx(assert_msg(pref: 200))
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> loser"], changes(actions),
                 'acceptable against my RPT metric; tracked by joins(*,G)'
    assert_equal :winner, @tree.assert_state_star(G, 'eth1')
  end

  # The (S,G) loss ends on the winner's inferior RPT assert naming S;
  # since that changed (S,G), (*,G) does not see it (4.6.2).
  def test_the_sg_winners_inferior_rpt_assert_ends_the_loss_and_stops_there
    star_forwarder
    rx(assert_msg(pref: 200))
    actions = rx(assert_msg(rpt: true, pref: 120, metric: 30), now: 6)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(actions)
    assert_equal :no_info, @tree.assert_state_star(G, 'eth1')
  end

  def test_an_spt_assert_naming_no_source_changes_nothing
    star_forwarder
    assert_empty changes(rx(assert_msg(source: '0.0.0.0', pref: 1)))
    assert_empty @tree.asserts
  end

  def test_an_untracked_spt_assert_does_not_reach_star
    star_forwarder
    data('eth1', now: 1.5)
    join('eth1', { source: S, rpt: true }, prune: true, now: 2)
    @tree.tick(6)
    assert_equal ['eth1'], @tree.prunes_rpt(S, G), 'after the override interval'
    assert_false @tree.assert_tracking_desired(S, G, 'eth1')
    assert_empty changes(rx(assert_msg(pref: 200), now: 7))
    assert_equal [[:star_g, :winner]], @tree.asserts.map { _1.values_at(:kind, :state) }
  end

  # A Join(*,G) heard on RPF_interface(RP(G)) gives no CouldAssert
  # there: my metric is infinite, so even a worse assert wins, since I
  # track asserts on the RP's interface.
  def test_no_star_assert_on_the_rps_interface
    join('eth0', STAR, src: V, upstream: ME0)
    @tree.refresh(1)
    assert_false @tree.could_assert_star(G, 'eth0')
    assert_equal ["(*,#{G}) assert on eth0: no_info -> loser"],
                 changes(rx(assert_msg(source: '0.0.0.0', rpt: true, pref: 200, metric: 30), from: V, iface: 'eth0'))
  end

  def test_a_join_star_to_the_star_loser_ends_its_loss
    star_forwarder
    rx(assert_msg(source: '0.0.0.0', rpt: true, pref: 100, metric: 30))
    actions = join('eth1', STAR, now: 20)
    assert_equal ["(*,#{G}) assert on eth1: loser -> no_info"], changes(actions)
  end

  def test_the_star_winner_cancels_when_it_stops_forwarding
    star_forwarder
    data('eth1')
    join('eth1', STAR, prune: true, now: 10)
    actions = @tree.tick(13)
    assert_equal ["(*,#{G}) assert on eth1: winner -> no_info"], changes(actions)
    assert_equal [[{ type: :assert, group: "#{G}/32", source: '0.0.0.0', rpt: true,
                     preference: Assert::INFINITE_PREFERENCE, metric: Assert::INFINITE_METRIC }, 'eth1']],
                 asserts_sent(actions)
  end

  def test_an_upstream_star_assert_moves_the_join_to_the_winner
    @tree.local_include('eth1', G)
    @tree.refresh(1)
    actions = rx(assert_msg(source: '0.0.0.0', rpt: true, pref: 100, metric: 30), from: V, iface: 'eth0', now: 5)
    assert_equal ["(*,#{G}) assert on eth0: no_info -> loser"], changes(actions)
    assert_equal Tree::Rpf.new('eth0', V), @tree.rpf_prime_star(G)
    assert_equal [], @tree.lost_assert_star(G), 'never on RPF_interface(RP(G))'
    assert_empty jps(actions)
    assert_equal [{ type: :join_prune, upstream: V, holdtime: 210,
                    groups: [{ group: "#{G}/32", joins: [STAR] }] }], jps(@tree.tick(6.25))
  end

  def test_my_metric_better_than_the_winners_ends_the_loss
    star_forwarder
    rx(assert_msg(source: '0.0.0.0', rpt: true, pref: 100, metric: 30))
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U, pref: 50, metric: 30)
    assert_equal ["(*,#{G}) assert on eth1: loser -> no_info"], changes(@tree.refresh(6))
  end

  # ---- Listings and the guards.

  def test_tick_refuses_an_assert_timer_left_due
    sg_forwarder
    data('eth1')
    m = @tree.instance_variable_get(:@assert_sg).values.first.values.first
    def m.assert_timer_expires(_now) = []
    e = assert_raise(RuntimeError) { @tree.tick(180) }
    assert_match(/assert_timer_expires left its timer due/, e.message)
  end

  # ---- An unavailable metric (routescope docs/design/pim-sm.md, "An
  # unavailable field"): no Assert at all, and a yield to a valid one.

  CANCEL = { rpt: true, pref: Assert::INFINITE_PREFERENCE, metric: Assert::INFINITE_METRIC }.freeze

  # The route to S, or with a prefix the RP's, with no preference and no
  # metric: a producer pim4rd does not know.
  def unknown(prefix = '10.8.0.0/16') = @mrib.add(prefix, interface: 'eth0', next_hop: U)

  def unavailable(actions) = actions.grep(Tree::MribUnavailable).map(&:to_s)

  # The (S,G) forwarder on eth1, S's metric unknown, has yielded to X's
  # Assert(*,G) naming S.
  def sg_yield(now: 5)
    unknown
    sg_forwarder
    actions = rx(assert_msg(rpt: true, metric: 30), now: now)
    assert @tree.lost_assert(S, G, 'eth1')
    actions
  end

  def test_an_sg_forwarder_with_no_metric_yields_to_a_star_assert
    actions = sg_yield
    assert_empty asserts_sent(actions)
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> loser"], changes(actions)
    assert_equal ["(#{S},#{G}) on eth1: no preference or metric for #{S}, yielded"], unavailable(actions)
    assert_equal [], @tree.inherited_olist(S, G)
    assert_equal [{ kind: :sg, source: S, group: G, interface: 'eth1', state: :loser, winner: X,
                    metric: Tree::AssertMetric.new(true, 110, 30, X), assert_timer: 185, yielded: true }],
                 @tree.asserts
    largest = Tree::AssertMetric.new(false, Codec::U31, Codec::U32, ME1)
    assert largest.better_than?(Tree::AssertMetric.new(true, 110, 30, X)),
           'the largest values with the RPT bit clear would have won'
  end

  def test_an_sg_forwarder_with_no_metric_yields_to_an_sg_assert
    unknown
    sg_forwarder
    actions = rx(assert_msg(pref: 200, metric: 900))
    assert_empty asserts_sent(actions)
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> loser"], changes(actions)
    assert @tree.lost_assert(S, G, 'eth1')
  end

  # The packet on eth1 is the other forwarder's: with no metric on
  # either router, both forward and neither asserts.
  def test_data_on_an_olist_interface_with_no_metric_is_a_duplicate_not_an_assert
    unknown
    sg_forwarder
    [3, 4].each do |now|
      actions = data('eth1', now: now)
      assert_empty asserts_sent(actions)
      assert_empty changes(actions)
      assert_equal ["(#{S},#{G}) on eth1: no preference or metric for #{S}, data"], unavailable(actions)
    end
    assert_empty @tree.asserts
    assert_equal ['eth1'], data('eth0', now: 5).grep(Tree::Forward).first.olist
    assert_empty asserts_sent(@tree.tick(400))
  end

  def test_a_star_forwarder_with_no_metric_sends_no_cancel_and_yields
    unknown('10.9.0.0/16')
    star_forwarder
    assert_equal ["(*,#{G}) on eth1: no preference or metric for #{RP}, data"], unavailable(data('eth1'))
    actions = rx(assert_msg(source: '0.0.0.0', rpt: true, pref: 110, metric: 30))
    assert_empty asserts_sent(actions), 'no Assert, and no AssertCancel'
    assert_equal ["(*,#{G}) assert on eth1: no_info -> loser"], changes(actions)
    assert_equal ["(*,#{G}) on eth1: no preference or metric for #{RP}, yielded"], unavailable(actions)
    assert_equal ['eth1'], @tree.lost_assert_star(G)
    assert Tree::AssertMetric.new(true, Codec::U31, Codec::U32, ME1).infinite?,
           'the largest values with the RPT bit set are an AssertCancel'
  end

  def test_a_cancel_is_not_yielded_to_and_not_answered
    unknown
    sg_forwarder
    actions = rx(assert_msg(**CANCEL))
    assert_empty asserts_sent(actions)
    assert_empty changes(actions)
    refute @tree.lost_assert(S, G, 'eth1')
  end

  def test_the_yield_ends_on_the_winners_cancel_not_anothers
    sg_yield
    actions = rx(assert_msg(**CANCEL), from: D, now: 6)
    assert_empty changes(actions)
    assert @tree.lost_assert(S, G, 'eth1')
    actions = rx(assert_msg(**CANCEL), now: 7)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(actions)
    assert_empty asserts_sent(actions)
    assert_equal ['eth1'], @tree.inherited_olist(S, G)
  end

  def test_the_winners_asserts_restart_the_yield_until_assert_time
    sg_yield
    assert_empty changes(rx(assert_msg(rpt: true, metric: 30), now: 20))
    assert_equal 200, @tree.asserts.first[:assert_timer]
    hear('eth1', X, now: 100)
    assert_empty changes(@tree.tick(199.9))
    actions = @tree.tick(200)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(actions)
    assert_equal ['eth1'], @tree.inherited_olist(S, G)
  end

  def test_the_yield_ends_when_the_winner_restarts_or_leaves
    sg_yield
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(hear('eth1', X, genid: 2, now: 30))
    data('eth0', now: 31)
    sg_again = rx(assert_msg(rpt: true, metric: 30), now: 32)
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> loser"], changes(sg_again)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"],
                 changes(hear('eth1', X, genid: 2, holdtime: 0, now: 33))
    assert_equal ['eth1'], @tree.inherited_olist(S, G)
  end

  # The yield is eth1's: eth2's receiver is still served, and the Join
  # upstream stays with RPF'(S,G).
  def test_the_yield_is_one_interfaces_and_keeps_the_upstream_join
    @mrib.add('10.0.2.0/24', interface: 'eth2')
    @n['eth2'] = interface('eth2', '10.0.2.1')
    hear('eth2', '10.0.2.5')
    join('eth2', S, src: '10.0.2.5', upstream: '10.0.2.1')
    unknown
    sg_forwarder
    assert_equal %w[eth1 eth2], @tree.inherited_olist(S, G)
    actions = rx(assert_msg(rpt: true, metric: 30))
    assert_equal ['eth2'], @tree.inherited_olist(S, G)
    assert_empty jps(actions), 'JoinDesired(S,G) holds: no Prune'
    assert_equal Tree::Rpf.new('eth0', U), @tree.rpf_prime(S, G)
    assert_equal ['eth2'], data('eth0', now: 6).grep(Tree::Forward).first.olist
  end

  def test_a_winner_whose_metric_goes_leaves_with_no_cancel
    sg_forwarder
    data('eth1')
    unknown
    actions = @tree.refresh(10)
    assert_equal ["(#{S},#{G}) assert on eth1: winner -> no_info"], changes(actions)
    assert_empty asserts_sent(actions)
    assert_equal ["(#{S},#{G}) on eth1: no preference or metric for #{S}, withheld"], unavailable(actions)
    assert_equal ['eth1'], @tree.inherited_olist(S, G)
  end

  # Whatever reaches a Winner whose metric went before step_assert saw
  # it, nothing goes on the wire.
  def test_a_send_is_withheld_whatever_reaches_the_machine_first
    sg_forwarder
    data('eth1')
    unknown
    def @tree.step_assert(*) = []
    actions = @tree.tick(180)
    assert_empty asserts_sent(actions)
    assert_equal ["(#{S},#{G}) assert on eth1: winner -> no_info"], changes(actions)
    assert_equal ["(#{S},#{G}) on eth1: no preference or metric for #{S}, withheld"], unavailable(actions)
  end

  # With its metric back, the loser is 4.6.1's: the winner's RPT
  # Assert no longer restarts Assert_Time, and after it this router
  # asserts.
  def test_with_its_metric_back_the_loser_asserts_after_assert_time
    sg_yield
    @mrib.add('10.8.0.0/16', interface: 'eth0', next_hop: U, pref: 110, metric: 20)
    assert_empty changes(@tree.refresh(10))
    hear('eth1', X, now: 100)
    rx(assert_msg(rpt: true, metric: 30), now: 100)
    assert_equal ["(#{S},#{G}) assert on eth1: loser -> no_info"], changes(@tree.tick(185))
    data('eth0', now: 186)
    actions = data('eth1', now: 187)
    assert_equal ["(#{S},#{G}) assert on eth1: no_info -> winner"], changes(actions)
    assert_equal [[{ type: :assert, group: "#{G}/32", source: S, preference: 110, metric: 20 }, 'eth1']],
                 asserts_sent(actions)
  end

  def test_my_own_address_has_a_zero_metric
    @mrib.add('10.0.0.0/24', interface: 'eth0', pref: 5, metric: 5)
    assert_equal Tree::AssertMetric.new(false, 0, 0, ME1), @tree.spt_assert_metric(ME0, 'eth1')
    assert_equal Tree::AssertMetric.new(false, 5, 5, ME1), @tree.spt_assert_metric('10.0.0.7', 'eth1')
  end

  def test_the_override_interval_must_be_under_the_assert_time
    assert_raise(ArgumentError) { Tree.new(assert_time: 3, assert_override_interval: 3) }
  end
end
