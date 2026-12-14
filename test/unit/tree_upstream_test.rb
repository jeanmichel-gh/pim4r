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

# PIM::Tree's upstream side: RPF' (4.1.5, 4.1.6), the upstream machines
# driven by the macros (4.5.4 to 4.5.7), the Join/Prunes they send, and
# what they overhear from other routers on the upstream LAN.
#
#   eth0 10.0.0.1, upstream: U 10.0.0.2 and U2 10.0.0.3, routers
#   eth1 10.0.1.1, downstream: D 10.0.1.2, a router, or local members
#   RP 10.9.9.9 via U; S 10.8.1.1 via U
class TreeUpstream_Test < Test::Unit::TestCase
  include PIM

  G = '239.1.1.1'
  G2 = '239.2.2.2'
  SSM_G = '232.1.1.1'
  S = '10.8.1.1'
  RP = '10.9.9.9'
  ME = '10.0.0.1'
  U = '10.0.0.2'
  U2 = '10.0.0.3'
  D = '10.0.1.2'

  # t_override and t_suppressed at the middle of their ranges: 1.25 s
  # (Effective_Override_Interval 2.5 s) and 75 s (t_periodic 60 s).
  class Half
    def rand(*) = 0.5
  end

  def setup
    @rps = RpSet.new
    @rps.add(group: '224.0.0.0/4', rp: RP)
    @mrib = Mrib.new
    @mrib.add('10.0.0.0/24', interface: 'eth0')
    @mrib.add('10.0.1.0/24', interface: 'eth1')
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U)
    @mrib.add('10.8.0.0/16', interface: 'eth0', next_hop: U)
    @tree = Tree.new(rp_set: @rps, mrib: @mrib, random: Half.new)
    @eth0 = interface('eth0', ME)
    @eth1 = interface('eth1', '10.0.1.1')
  end

  def interface(name, address)
    n = Neighbors.new(interface: name, address: address, dr_priority: 100, random: Random.new(1))
    n.start(0)
    @tree.add_interface(n)
    n
  end

  # A Hello from address on n, given to Tree as Neighbors answered it.
  def hear(n, address, now: 0, genid: 1, lan: nil, secondary: nil, holdtime: 105)
    opts = [{ type: :holdtime, value: holdtime }, { type: :genid, value: genid }]
    opts << { type: :lan_prune_delay, propagation_delay: lan[0], override_interval: lan[1], t: lan[2] } if lan
    opts << { type: :address_list, addresses: secondary } if secondary
    @tree.neighbors_changed(n.interface, n.receive(Hello.new(options: opts), src: address, now: now), now: now)
  end

  def star(rp = RP) = { source: rp, wildcard: true, rpt: true }
  def rpt(s = S) = { source: s, rpt: true }

  def jp(upstream:, joins: [], prunes: [], group: G, holdtime: 210)
    JoinPrune.new(upstream: upstream, holdtime: holdtime,
                  groups: [{ group: "#{group}/32", joins: joins, prunes: prunes }])
  end

  def receive(message, src:, interface:, now: 10)
    @tree.receive_join_prune(message, interface: interface, src: src, now: now)
  end

  # Each Send as [interface, src, upstream, holdtime, group sets].
  def sent(actions)
    actions.grep(Tree::Send).map do |a|
      h = a.message.to_hash
      [a.interface, a.src, h[:upstream], h[:holdtime], h[:groups]]
    end
  end

  def ups(actions) = actions.grep(Tree::UpstreamChange).map(&:to_s)

  def set(group = G, joins: nil, prunes: nil)
    { group: "#{group}/32", joins: joins, prunes: prunes }.compact
  end

  def joined_star(now: 5)
    hear(@eth0, U)
    @tree.local_include('eth1', G)
    @tree.refresh(now)
  end

  # ---- RPF' (4.1.5, 4.1.6).

  def test_rpf_prime_star_is_the_neighbor_toward_the_rp
    assert_equal ['eth0', U], [@tree.rpf_interface(RP), @tree.mrib_next_hop(RP)]
    assert_nil @tree.rpf_prime_star(G), 'U is not a PIM neighbor yet'
    hear(@eth0, U)
    assert_equal Tree::Rpf.new('eth0', U), @tree.rpf_prime_star(G)
    assert_equal @tree.rpf_prime_star(G), @tree.rpf_prime_rpt(S, G), 'no assert: RPF\'(S,G,rpt) is RPF\'(*,G)'
    assert_equal Tree::Rpf.new('eth0', U), @tree.rpf_prime(S, G)
  end

  def test_nbr_maps_a_secondary_address_to_the_primary
    hear(@eth0, U2, secondary: ['10.0.0.33'])
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: '10.0.0.33')
    assert_equal Tree::Rpf.new('eth0', U2), @tree.rpf_prime_star(G)
  end

  # MRIB.next_hop is NULL for a connected address (4.1.5): the RP on the
  # next router is still joined, a host source is not.
  def test_a_connected_rp_is_its_own_neighbor_a_connected_host_has_none
    hear(@eth0, U)
    @rps.add(group: G, rp: U)
    assert_nil @tree.mrib_next_hop(U)
    assert_equal Tree::Rpf.new('eth0', U), @tree.rpf_prime_star(G)
    assert_equal 'eth1', @tree.rpf_interface('10.0.1.50')
    assert_nil @tree.rpf_prime('10.0.1.50', G)
  end

  def test_at_the_rp_rpf_is_null
    @rps.add(group: G, rp: ME)
    assert @tree.i_am_rp(G)
    assert_nil @tree.rpf_interface(ME)
    assert_nil @tree.mrib_next_hop(ME)
    assert_nil @tree.rpf_prime_star(G)
  end

  def test_a_loopback_rp_is_mine_too
    tree = Tree.new(rp_set: @rps.tap { _1.add(group: G, rp: '10.255.0.1') }, addresses: ['10.255.0.1'])
    assert tree.i_am_rp(G)
    assert_false tree.i_am_rp(G2)
  end

  def test_no_route_or_a_route_off_pim_gives_no_rpf
    hear(@eth0, U)
    assert_nil @tree.rpf_prime('192.0.2.1', G)
    @mrib.add('10.8.0.0/16', interface: 'eth9', next_hop: U)
    assert_nil @tree.rpf_interface(S)
    assert_nil @tree.rpf_prime(S, G)
  end

  # ---- Figure 5: JoinDesired(*,G).

  def test_a_local_member_joins_the_rp_tree_and_refreshes_it
    actions = joined_star
    assert_equal ['(*,239.1.1.1) upstream: not_joined -> joined'], ups(actions)
    assert_equal [['eth0', ME, U, 210, [set(joins: [star])]]], sent(actions)
    assert_equal [{ kind: :star_g, source: nil, group: G, state: :joined, rpf: Tree::Rpf.new('eth0', U),
                    join_timer: 65 }], @tree.upstream
    assert_equal 65, @tree.next_due
    assert_equal [['eth0', ME, U, 210, [set(joins: [star])]]], sent(@tree.tick(65)), 't_periodic'
    assert_equal 125, @tree.next_due
  end

  def test_the_last_member_gone_prunes
    joined_star
    @tree.local_clear('eth1', G)
    actions = @tree.refresh(70)
    assert_equal ['(*,239.1.1.1) upstream: joined -> not_joined'], ups(actions)
    assert_equal [['eth0', ME, U, 210, [set(prunes: [star])]]], sent(actions)
    assert_empty @tree.upstream
    assert_nil @tree.next_due
  end

  def test_a_downstream_join_is_sent_on_and_its_expiry_prunes
    hear(@eth0, U)
    hear(@eth1, D)
    actions = receive(jp(upstream: '10.0.1.1', joins: [star]), src: D, interface: 'eth1')
    assert_equal [['eth0', ME, U, 210, [set(joins: [star])]]], sent(actions)
    assert_equal 70, @tree.next_due
    @tree.tick(70)
    assert_equal [['eth0', ME, U, 210, [set(prunes: [star])]]], sent(@tree.tick(220)),
                 'the Joins of 130 and 190, then the Prune at 220: the last word'
  end

  def test_the_join_waits_for_its_rpf_neighbor
    @tree.local_include('eth1', G)
    actions = @tree.refresh(5)
    assert_equal ['(*,239.1.1.1) upstream: not_joined -> joined'], ups(actions)
    assert_empty sent(actions), 'RPF\'(*,G) is NULL'
    assert_equal [['eth0', ME, U, 210, [set(joins: [star])]]], sent(hear(@eth0, U, now: 8)),
                 'RPF\' changes from NULL to U'
    assert_equal 68, @tree.next_due
  end

  def test_an_mrib_change_moves_the_join
    joined_star
    hear(@eth0, U2)
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U2)
    actions = @tree.refresh(30)
    assert_equal [['eth0', ME, U2, 210, [set(joins: [star])]], ['eth0', ME, U, 210, [set(prunes: [star])]]],
                 sent(actions)
    assert_equal 90, @tree.next_due
  end

  # JoinDesired -> False prunes where the last Join went, even when RPF'
  # moved since.
  def test_the_prune_goes_where_the_join_went
    joined_star
    hear(@eth0, U2)
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U2)
    @tree.local_clear('eth1', G)
    assert_equal [['eth0', ME, U, 210, [set(prunes: [star])]]], sent(@tree.refresh(30))
  end

  def test_the_rpf_neighbor_gone_is_pruned_and_nothing_joined
    joined_star
    assert_equal [['eth0', ME, U, 210, [set(prunes: [star])]]], sent(hear(@eth0, U, now: 30, holdtime: 0))
    assert_nil @tree.rpf_prime_star(G)
  end

  # 4.5.4: "Use the new value of RP(G) in the Prune(*,G) message or all
  # zeros if RP(G) becomes unknown".
  def test_an_unknown_rp_prunes_with_all_zeros
    joined_star
    @rps.remove(group: '224.0.0.0/4')
    assert_equal [['eth0', ME, U, 210, [set(prunes: [star('0.0.0.0')])]]], sent(@tree.refresh(30))
  end

  def test_at_the_rp_the_machine_joins_and_sends_nothing
    @rps.add(group: G, rp: ME)
    actions = joined_star
    assert_equal ['(*,239.1.1.1) upstream: not_joined -> joined'], ups(actions)
    assert_empty sent(actions)
    assert_empty sent(@tree.tick(65))
  end

  def test_one_message_for_each_rpf_neighbor
    hear(@eth0, U)
    @tree.local_include('eth1', G)
    @tree.local_include('eth1', G2)
    assert_equal [['eth0', ME, U, 210, [set(joins: [star]), set(G2, joins: [star])]]], sent(@tree.refresh(5))
  end

  def test_the_period_sets_the_holdtime
    tree = Tree.new(rp_set: @rps, mrib: @mrib, period: 2)
    assert_equal [2, 7], [tree.period, tree.holdtime]
  end

  # ---- Figure 6: JoinDesired(S,G).

  def test_a_member_of_an_ssm_group_joins_the_source
    hear(@eth0, U)
    @tree.local_include('eth1', SSM_G)
    @tree.local_include('eth1', SSM_G, S)
    actions = @tree.refresh(5)
    assert_equal ['(10.8.1.1,232.1.1.1) upstream: not_joined -> joined'], ups(actions), 'no (*,G) in SSM'
    assert_equal [['eth0', ME, U, 210, [set(SSM_G, joins: [S])]]], sent(actions)
    @tree.local_clear('eth1', SSM_G, S)
    assert_equal [['eth0', ME, U, 210, [set(SSM_G, prunes: [S])]]], sent(@tree.refresh(9))
  end

  # ---- What the machines overhear on the upstream LAN.

  def test_a_join_to_rpf_prime_suppresses_ours
    joined_star
    hear(@eth0, U2)
    receive(jp(upstream: U, joins: [star]), src: U2, interface: 'eth0')
    assert_equal 85, @tree.next_due, 't_joinsuppress = min(t_suppressed 75, Holdtime 210)'
    receive(jp(upstream: U, joins: [star], holdtime: 30), src: U2, interface: 'eth0', now: 20)
    assert_equal 85, @tree.next_due, 'a JT later than 20 + 30 is left'
  end

  def test_a_join_to_another_neighbor_suppresses_nothing
    joined_star
    hear(@eth0, U2)
    receive(jp(upstream: U2, joins: [star]), src: '10.0.0.2', interface: 'eth0')
    assert_equal 65, @tree.next_due
  end

  # 4.3.3: Suppression_Enabled(I) is false when every neighbor sets the
  # T bit, and t_suppressed is then 0.
  def test_no_suppression_when_every_neighbor_tracks
    hear(@eth0, U, lan: [500, 2500, true])
    hear(@eth0, U2, lan: [500, 2500, true])
    @tree.local_include('eth1', G)
    @tree.refresh(5)
    receive(jp(upstream: U, joins: [star]), src: U2, interface: 'eth0')
    assert_equal 65, @tree.next_due
  end

  def test_a_prune_to_rpf_prime_is_overridden
    joined_star
    hear(@eth0, U2)
    receive(jp(upstream: U, prunes: [star]), src: U2, interface: 'eth0')
    assert_equal 11.25, @tree.next_due, 't_override = rand(0, 2.5)'
    assert_equal [['eth0', ME, U, 210, [set(joins: [star])]]], sent(@tree.tick(11.25))
    assert_equal 71.25, @tree.next_due
  end

  def test_an_sg_join_hears_prunes_of_all_three_trees
    [[star, G], [S, G], [rpt, G]].each do |entry, group|
      setup
      hear(@eth0, U)
      hear(@eth0, U2)
      @tree.local_include('eth1', G, S)
      @tree.refresh(5)
      receive(jp(upstream: U, prunes: [entry], group: group), src: U2, interface: 'eth0')
      assert_equal 11.25, @tree.upstream.find { _1[:kind] == :sg }[:join_timer], entry.inspect
    end
  end

  def test_a_new_genid_of_rpf_prime_brings_the_join_forward
    joined_star
    assert_equal ['neighbor 10.0.0.2 restarted, GenID 0x00000001 -> 0x00000002'],
                 @eth0.receive(Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :genid, value: 2 }]),
                               src: U, now: 10).map(&:to_s).grep(/restarted/)
    restart = [Neighbors::NeighborRestart.new(U, 1, 2)]
    @tree.neighbors_changed('eth0', restart, now: 10)
    assert_equal 11.25, @tree.next_due
  end

  def test_a_genid_change_of_another_neighbor_changes_nothing
    joined_star
    hear(@eth0, U2)
    @tree.neighbors_changed('eth0', [Neighbors::NeighborRestart.new(U2, 1, 2)], now: 10)
    assert_equal 65, @tree.next_due
  end

  # ---- 4.5.6 and Figure 7: (S,G,rpt).

  def test_a_join_star_carries_the_prune_rpt_of_4_5_6
    hear(@eth0, U)
    hear(@eth1, D)
    actions = receive(jp(upstream: '10.0.1.1', joins: [star], prunes: [rpt]), src: D, interface: 'eth1')
    assert_equal [['eth0', ME, U, 210, [set(joins: [star], prunes: [rpt])]]], sent(actions),
                 'the Join(*,G) and the Prune(S,G,rpt) Figure 7 sends from NotPruned, in one message'
    assert_equal [:pruned], @tree.upstream.select { _1[:kind] == :sg_rpt }.map { _1[:state] }
    assert_equal [['eth0', ME, U, 210, [set(joins: [star], prunes: [rpt])]]], sent(@tree.tick(70)),
                 'the periodic Join(*,G) carries it'
  end

  def test_prune_desired_false_sends_join_rpt
    hear(@eth0, U)
    hear(@eth1, D)
    receive(jp(upstream: '10.0.1.1', joins: [star], prunes: [rpt]), src: D, interface: 'eth1')
    actions = receive(jp(upstream: '10.0.1.1', joins: [rpt]), src: D, interface: 'eth1', now: 20)
    assert_equal ['(10.8.1.1,239.1.1.1,rpt) upstream: pruned -> not_pruned'], ups(actions)
    assert_equal [['eth0', ME, U, 210, [set(joins: [rpt])]]], sent(actions)
    assert_empty @tree.upstream.select { _1[:kind] == :sg_rpt }, 'NotPruned with no timer holds nothing'
  end

  def test_rpt_join_desired_false_leaves_pruned
    hear(@eth0, U)
    hear(@eth1, D)
    receive(jp(upstream: '10.0.1.1', joins: [star], prunes: [rpt]), src: D, interface: 'eth1')
    actions = receive(jp(upstream: '10.0.1.1', prunes: [star]), src: D, interface: 'eth1', now: 20)
    assert_equal ['(*,239.1.1.1) upstream: joined -> not_joined',
                  '(10.8.1.1,239.1.1.1,rpt) upstream: pruned -> rpt_not_joined'], ups(actions)
    assert_equal [['eth0', ME, U, 210, [set(prunes: [star])]]], sent(actions)
    assert_empty @tree.upstream
  end

  def test_a_lan_prune_rpt_we_want_is_overridden
    joined_star
    hear(@eth0, U2)
    receive(jp(upstream: U, prunes: [rpt]), src: U2, interface: 'eth0')
    assert_equal [{ kind: :sg_rpt, source: S, group: G, state: :not_pruned, rpf: Tree::Rpf.new('eth0', U),
                    override_timer: 11.25 }], @tree.upstream.select { _1[:kind] == :sg_rpt }
    assert_equal [['eth0', ME, U, 210, [set(joins: [rpt])]]], sent(@tree.tick(11.25))
    assert_empty @tree.upstream.select { _1[:kind] == :sg_rpt }
  end

  def test_a_prune_rpt_to_another_neighbor_is_not_ours_to_override
    joined_star
    hear(@eth0, U2)
    hear(@eth0, '10.0.0.4')
    receive(jp(upstream: '10.0.0.4', prunes: [rpt]), src: U2, interface: 'eth0')
    assert_empty @tree.upstream.select { _1[:kind] == :sg_rpt }
    assert_empty sent(@tree.tick(12))
  end

  def test_a_prune_sg_is_overridden_on_the_rp_tree_too
    joined_star
    hear(@eth0, U2)
    receive(jp(upstream: U, prunes: [S]), src: U2, interface: 'eth0')
    assert_equal [['eth0', ME, U, 210, [set(joins: [rpt])]]], sent(@tree.tick(11.25))
  end

  def test_another_routers_join_rpt_cancels_our_override
    joined_star
    hear(@eth0, U2)
    hear(@eth0, '10.0.0.4')
    receive(jp(upstream: U, prunes: [rpt]), src: U2, interface: 'eth0')
    receive(jp(upstream: U, joins: [rpt]), src: '10.0.0.4', interface: 'eth0', now: 10.5)
    assert_empty sent(@tree.tick(12))
    assert_equal 65, @tree.next_due
  end

  def test_no_rpt_state_in_ssm_or_before_the_rp_tree_is_joined
    hear(@eth0, U)
    hear(@eth0, U2)
    receive(jp(upstream: U, prunes: [rpt]), src: U2, interface: 'eth0')
    assert_empty @tree.upstream, 'not joined to (*,G): nothing to override'
    receive(jp(upstream: U, prunes: [rpt], group: SSM_G), src: U2, interface: 'eth0')
    assert_empty @tree.upstream
  end

  # A timer event that left its own timer due would fire for ever.
  def test_tick_refuses_an_upstream_timer_left_due
    joined_star
    m = @tree.instance_variable_get(:@up_star).values.first
    def m.join_timer_expires(_now) = []
    e = assert_raise(RuntimeError) { @tree.tick(65) }
    assert_match(/join_timer_expires left its timer due/, e.message)
  end
end
