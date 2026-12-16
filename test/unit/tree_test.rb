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

class Tree_Test < Test::Unit::TestCase
  include PIM

  G = '239.1.1.1'
  S = '10.1.1.1'
  RP = '10.9.9.9'
  ME = '10.0.0.1'

  def setup
    rps = RpSet.new
    rps.add(group: '224.0.0.0/4', rp: RP)
    @tree = Tree.new(rp_set: rps)
    @eth0 = interface('eth0', ME)
  end

  def interface(name, address, point_to_point: false)
    n = Neighbors.new(interface: name, address: address, dr_priority: 100, random: Random.new(1))
    n.start(0)
    @tree.add_interface(n, point_to_point: point_to_point)
    n
  end

  # A neighbor heard on n; lan: [propagation ms, override ms].
  def hear(n, address, lan: nil)
    opts = [{ type: :holdtime, value: 105 }, { type: :genid, value: 1 }]
    opts << { type: :lan_prune_delay, propagation_delay: lan[0], override_interval: lan[1] } if lan
    n.receive(Hello.new(options: opts), src: address, now: 0)
  end

  def star(rp = RP) = { source: "#{rp}/32", wildcard: true, rpt: true }
  def sg(s = S) = { source: "#{s}/32" }
  def rpt(s = S) = { source: "#{s}/32", rpt: true }

  def jp(joins: [], prunes: [], group: G, upstream: ME, holdtime: 210)
    JoinPrune.new(upstream: upstream, holdtime: holdtime,
                  groups: [{ group: "#{group}/32", joins: joins, prunes: prunes }])
  end

  def receive(message, now: 10, src: '10.0.0.2', interface: 'eth0')
    @tree.receive_join_prune(message, interface: interface, src: src, now: now)
  end

  def changes(actions) = actions.grep(Tree::DownstreamChange).map(&:to_s)

  def test_a_join_star_g_from_a_neighbor
    hear(@eth0, '10.0.0.2')
    actions = receive(jp(joins: [star]))
    assert_equal ['(*,239.1.1.1) on eth0: no_info -> join'], changes(actions)
    assert_equal ['eth0'], @tree.joins_star(G)
    assert_equal :join, @tree.downstream_jp_state_star(G, 'eth0')
    assert_equal [220], @tree.downstream.map { _1[:expiry] }
  end

  # 4.5: "SHOULD be discarded without further processing".
  def test_a_join_from_a_router_with_no_hello_state_is_dropped
    actions = receive(jp(joins: [star]))
    f = actions.grep(Tree::Findings).first
    assert_equal [:not_a_neighbor], f.findings.map(&:name)
    assert f.discarded
    assert_empty @tree.joins_star(G)
  end

  # "If the upstream neighbor address field is not correct, these state
  # transitions in this state machine MUST NOT occur" (4.5.1).
  def test_a_join_for_another_router_moves_no_downstream_machine
    hear(@eth0, '10.0.0.2')
    assert_equal [], receive(jp(joins: [star, sg], upstream: '10.0.0.3'))
    assert_empty @tree.joins_star(G)
    assert_empty @tree.joins(S, G)
  end

  def test_all_zeros_upstream_only_on_a_point_to_point_link
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [sg], upstream: '0.0.0.0'))
    assert_empty @tree.joins(S, G), 'a LAN'
    p2p = interface('p2p0', '10.0.1.1', point_to_point: true)
    hear(p2p, '10.0.1.2')
    receive(jp(joins: [sg], upstream: '0.0.0.0'), src: '10.0.1.2', interface: 'p2p0')
    assert_equal ['p2p0'], @tree.joins(S, G)
  end

  # 4.5.1: a Join(*,G) naming another RP is dropped; "other source list
  # entries ... in the same Group-Specific Set should still be
  # processed", and a Prune(*,G) is processed whatever its RP.
  def test_a_join_star_g_for_another_rp_is_left_out_and_the_rest_read
    hear(@eth0, '10.0.0.2')
    actions = receive(jp(joins: [star('10.8.8.8'), sg]))
    assert_equal [:rp_mismatch], actions.grep(Tree::Findings).first.findings.map(&:name)
    assert_empty @tree.joins_star(G)
    assert_equal ['eth0'], @tree.joins(S, G)
    receive(jp(joins: [star]))
    receive(jp(prunes: [star('10.8.8.8')]))
    assert_empty @tree.joins_star(G), 'one neighbor: the Prune took it at once'
  end

  # 4.8.1: (*,G) and (S,G,rpt) entries for an SSM group are left out;
  # (S,G) ones are read.
  def test_ssm_groups_take_only_source_specific_entries
    hear(@eth0, '10.0.0.2')
    receive(jp(group: '232.1.1.1', joins: [star, sg]))
    receive(jp(group: '232.1.1.1', prunes: [rpt('10.1.1.2')]))
    assert_equal :no_info, @tree.downstream_jp_state_star('232.1.1.1', 'eth0')
    assert_equal :no_info, @tree.downstream_jp_state_rpt('10.1.1.2', '232.1.1.1', 'eth0')
    assert_equal ['eth0'], @tree.joins(S, '232.1.1.1')
  end

  # One neighbor: PPT is "set to zero, causing it to expire
  # immediately", and no PruneEcho is needed.
  def test_a_prune_with_one_neighbor_takes_effect_at_once
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [sg]))
    actions = receive(jp(prunes: [sg]), now: 20)
    assert_equal ['(10.1.1.1,239.1.1.1) on eth0: join -> prune_pending',
                  '(10.1.1.1,239.1.1.1) on eth0: prune_pending -> no_info'], changes(actions)
    assert_empty actions.grep(Tree::Send)
    assert_empty @tree.joins(S, G)
  end

  # Two neighbors: PPT is J/P_Override_Interval(I), 0.5 + 2.5 s with
  # no LAN Prune Delay option, then a PruneEcho.
  def test_a_prune_on_a_lan_waits_the_override_interval_then_echoes
    hear(@eth0, '10.0.0.2')
    hear(@eth0, '10.0.0.3')
    receive(jp(joins: [star]))
    message = jp(prunes: [star], holdtime: 180)
    receive(message, now: 20)
    assert_equal :prune_pending, @tree.downstream_jp_state_star(G, 'eth0')
    assert_equal ['eth0'], @tree.joins_star(G), 'Prune-Pending forwards as Join'
    assert_equal 23.0, @tree.next_due
    assert_empty @tree.tick(22.9)
    actions = @tree.tick(23.0)
    send = actions.grep(Tree::Send).first
    assert_equal ['eth0', ME], [send.interface, send.src]
    assert_equal message.encode, send.message.encode, 'the Prune, with our address'
    assert_empty @tree.joins_star(G)
  end

  def test_the_override_interval_follows_the_lan_prune_delay
    @eth0 = Neighbors.new(interface: 'eth0', address: ME, lan_prune_delay: true, propagation_delay: 0.5,
                          override_interval: 2.5, random: Random.new(1))
    @eth0.start(0)
    @tree.add_interface(@eth0)
    hear(@eth0, '10.0.0.2', lan: [1000, 4000])
    hear(@eth0, '10.0.0.3', lan: [500, 2500])
    receive(jp(joins: [sg]))
    receive(jp(prunes: [sg]), now: 20)
    assert_equal 25.0, @tree.next_due, '1 s + 4 s, the largest'
  end

  def test_a_join_overrides_a_pending_prune
    hear(@eth0, '10.0.0.2')
    hear(@eth0, '10.0.0.3')
    receive(jp(joins: [sg]))
    receive(jp(prunes: [sg]), now: 20)
    receive(jp(joins: [sg]), src: '10.0.0.3', now: 21)
    assert_equal :join, @tree.downstream_jp_state(S, G, 'eth0')
    assert_empty @tree.tick(23.0).grep(Tree::Send)
  end

  # 4.5.3: a compound message with Join(*,G) and Prune(S,G,rpt) keeps
  # the prune; one with Join(*,G) alone ends it.
  def test_a_join_star_g_keeps_a_prune_rpt_only_if_the_message_repeats_it
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [star], prunes: [rpt]))
    @tree.tick(10)
    assert_equal :prune, @tree.downstream_jp_state_rpt(S, G, 'eth0')
    actions = receive(jp(joins: [star], prunes: [rpt]), now: 70)
    assert_empty changes(actions), "P -> P' -> P is no change"
    assert_equal :prune, @tree.downstream_jp_state_rpt(S, G, 'eth0')
    actions = receive(jp(joins: [star]), now: 130)
    assert_equal ['(10.1.1.1,239.1.1.1,rpt) on eth0: prune -> no_info'], changes(actions)
  end

  def test_a_join_star_g_alone_ends_a_pending_prune_rpt
    hear(@eth0, '10.0.0.2')
    hear(@eth0, '10.0.0.3')
    receive(jp(joins: [star]))
    receive(jp(prunes: [rpt]), now: 20)
    assert_equal :prune_pending, @tree.downstream_jp_state_rpt(S, G, 'eth0')
    receive(jp(joins: [star]), now: 21)
    assert_equal :no_info, @tree.downstream_jp_state_rpt(S, G, 'eth0')
  end

  def test_a_join_rpt_ends_a_prune_rpt
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [star], prunes: [rpt]))
    @tree.tick(10)
    receive(jp(joins: [rpt]), now: 20)
    assert_equal :no_info, @tree.downstream_jp_state_rpt(S, G, 'eth0')
  end

  # End of Message is the message's interface's: another interface's
  # Prune stays.
  def test_end_of_message_touches_only_its_interface
    eth1 = interface('eth1', '10.0.1.1')
    hear(@eth0, '10.0.0.2')
    hear(eth1, '10.0.1.2')
    receive(jp(joins: [star], prunes: [rpt]))
    receive(jp(joins: [star], prunes: [rpt], upstream: '10.0.1.1'), src: '10.0.1.2', interface: 'eth1')
    @tree.tick(10)
    receive(jp(joins: [star]), now: 20)
    assert_equal :no_info, @tree.downstream_jp_state_rpt(S, G, 'eth0')
    assert_equal :prune, @tree.downstream_jp_state_rpt(S, G, 'eth1')
  end

  def test_a_group_range_moves_no_machine
    hear(@eth0, '10.0.0.2')
    m = JoinPrune.new(upstream: ME, holdtime: 210, groups: [{ group: '239.0.0.0/8', joins: [sg] }])
    receive(m)
    assert_nil @tree.next_due
  end

  def test_holdtime_0xffff_holds_until_cancelled
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [sg], holdtime: 0xffff))
    assert_equal [Float::INFINITY], @tree.downstream.map { _1[:expiry] }
    assert_equal [70], @tree.upstream.map { _1[:join_timer] }, 'JT(S,G) is the one timer due'
    assert_equal 70, @tree.next_due
    assert_equal ['eth0'], @tree.joins(S, G)
  end

  def test_tick_fires_timers_in_time_order_and_forgets_no_info
    eth1 = interface('eth1', '10.0.1.1')
    hear(@eth0, '10.0.0.2')
    hear(eth1, '10.0.1.2')
    receive(jp(joins: [sg], holdtime: 60))
    receive(jp(joins: [star], upstream: '10.0.1.1', holdtime: 30), src: '10.0.1.2', interface: 'eth1')
    assert_equal 40, @tree.next_due
    assert_equal 2, @tree.downstream.size
    assert_equal ['(*,239.1.1.1) on eth1: join -> no_info', '(10.1.1.1,239.1.1.1) on eth0: join -> no_info'],
                 changes(@tree.tick(100))
    assert_nil @tree.next_due
    assert_empty @tree.downstream, 'NoInfo is forgotten'
  end

  def test_downstream_lists_each_machine_and_its_timers
    hear(@eth0, '10.0.0.2')
    hear(@eth0, '10.0.0.3')
    receive(jp(joins: [star], prunes: [rpt]))
    assert_equal [{ kind: :star_g, source: nil, group: G, interface: 'eth0', state: :join, expiry: 220,
                    prune_pending: nil },
                  { kind: :sg_rpt, source: S, group: G, interface: 'eth0', state: :prune_pending, expiry: 220,
                    prune_pending: 13.0 }], @tree.downstream
  end

  # A timer event that left its own timer due would fire for ever.
  def test_tick_refuses_a_timer_left_due
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [sg]))
    m = @tree.instance_variable_get(:@sg).values.first['eth0']
    def m.expiry_timer_expires(_now) = []
    e = assert_raise(RuntimeError) { @tree.tick(300) }
    assert_match(/expiry_timer_expires left its timer due/, e.message)
  end

  def test_remove_interface_forgets_its_state
    hear(@eth0, '10.0.0.2')
    receive(jp(joins: [sg]))
    @tree.local_include('eth0', G)
    @tree.remove_interface('eth0')
    assert_equal [], @tree.interfaces
    assert_equal ['(10.1.1.1,239.1.1.1) upstream: joined -> not_joined'], @tree.refresh(20).map(&:to_s),
                 'JoinDesired went false, with RPF\' NULL: nothing to send'
    assert_nil @tree.next_due
    assert_false @tree.local_receiver_include_star(G, 'eth0')
  end

  # ---- The macros of 4.1.5.

  def test_local_receiver_exclude_needs_include_star_g
    @tree.local_exclude('eth0', G, S)
    assert_false @tree.local_receiver_exclude(S, G, 'eth0')
    @tree.local_include('eth0', G)
    assert @tree.local_receiver_exclude(S, G, 'eth0')
    @tree.local_clear('eth0', G)
    assert_false @tree.local_receiver_include_star(G, 'eth0')
    assert_false @tree.local_receiver_exclude(S, G, 'eth0')
  end

  # pim_include and pim_exclude count local members only where this
  # router is the DR (no assert is won or lost until 3e).
  def test_pim_include_and_exclude_only_where_i_am_dr
    eth1 = Neighbors.new(interface: 'eth1', address: '10.0.1.1', dr_priority: 1, random: Random.new(1))
    eth1.start(0)
    @tree.add_interface(eth1)
    eth1.receive(Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :dr_priority, value: 200 }]),
                 src: '10.0.1.2', now: 0)
    assert @tree.i_am_dr('eth0')
    assert_false @tree.i_am_dr('eth1')
    %w[eth0 eth1].each do |i|
      @tree.local_include(i, G)
      @tree.local_include(i, G, '10.1.1.9')
      @tree.local_exclude(i, G, S)
    end
    assert_equal ['eth0'], @tree.pim_include_star(G)
    assert_equal ['eth0'], @tree.pim_include('10.1.1.9', G)
    assert_equal ['eth0'], @tree.pim_exclude(S, G)
  end

  def test_the_olists
    eth1 = interface('eth1', '10.0.1.1')
    eth2 = interface('eth2', '10.0.2.1')
    hear(@eth0, '10.0.0.2')
    hear(eth1, '10.0.1.2')
    hear(eth2, '10.0.2.2')
    receive(jp(joins: [star], prunes: [rpt]))
    receive(jp(joins: [star], upstream: '10.0.1.1'), src: '10.0.1.2', interface: 'eth1')
    receive(jp(joins: [sg], upstream: '10.0.2.1'), src: '10.0.2.2', interface: 'eth2')
    @tree.tick(10)
    eth3 = interface('eth3', '10.0.3.1')
    assert eth3.i_am_dr?
    @tree.local_include('eth3', G)
    @tree.local_exclude('eth3', G, S)

    assert_equal %w[eth0 eth1 eth3], @tree.immediate_olist_star(G)
    assert_equal %w[eth2], @tree.immediate_olist(S, G)
    assert_equal %w[eth1], @tree.inherited_olist_rpt(S, G), 'eth0 pruned (S,G,rpt), eth3 excludes S'
    assert_equal %w[eth1 eth2], @tree.inherited_olist(S, G)
    assert_equal %w[eth0 eth1 eth3], @tree.inherited_olist('10.1.1.2', G), 'another source'
  end

  # 4.8.1: "The (*,G)- and (S,G,rpt)-related state summarization macros
  # are NULL for any SSM address."
  def test_the_shared_tree_macros_are_empty_for_ssm
    g = '232.1.1.1'
    @tree.local_include('eth0', g)
    @tree.local_include('eth0', g, S)
    assert_equal [], @tree.pim_include_star(g)
    assert_equal [], @tree.immediate_olist_star(g)
    assert_equal [], @tree.inherited_olist_rpt(S, g)
    assert_equal ['eth0'], @tree.inherited_olist(S, g)
  end

  def test_the_assert_macros_are_empty_until_3e
    assert_equal [false, [], nil], [@tree.lost_assert_star(G, 'eth0'), @tree.lost_assert_star(G),
                                     @tree.assert_winner_star(G, 'eth0')]
    assert_equal [false, []], [@tree.lost_assert(S, G, 'eth0'), @tree.lost_assert_rpt(S, G)]
  end

  def test_the_changes_name_their_entry
    c = Tree::DownstreamChange.new('eth0', :sg_rpt, S, G, :no_info, :prune_pending)
    assert_equal '(10.1.1.1,239.1.1.1,rpt) on eth0: no_info -> prune_pending', c.to_s
  end

  # An address in its one written form, kept for the next ask, up to
  # Tree::FORMS of them.
  def test_an_address_in_its_one_form
    assert_equal '10.0.0.1', PIM::Tree.addr(IPAddr.new('10.0.0.1'))
    assert_equal '2001:db8::1', PIM::Tree.addr('2001:DB8:0::1')
    assert PIM::Tree.addr('10.0.0.1').frozen?
    assert_raise(IPAddr::InvalidAddressError) { PIM::Tree.addr('nope') }
    5000.times { PIM::Tree.addr("10.1.#{_1 / 256}.#{_1 % 256}") }
    assert_operator PIM::Tree.instance_variable_get(:@forms).size, :<=, PIM::Tree::FORMS
    assert_equal '10.1.19.135', PIM::Tree.addr('10.1.19.135')
  end

end
