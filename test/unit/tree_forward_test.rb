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

# PIM::Tree's data path (RFC 7761 4.2): the RPF check, the olist a
# packet is forwarded on, CheckSwitchToSpt (4.2.1) and the SPT bit that
# moves the packet from the RP tree to the source tree (4.2.2).
#
#   eth0 10.0.0.1, toward the RP: U 10.0.0.2, a router
#   eth2 10.0.2.1, toward S: W 10.0.2.2, a router
#   eth1 10.0.1.1, the receivers' LAN, or D 10.0.1.2, a router
#   eth3 10.0.3.1, a source's LAN: S3 10.0.3.50, a host
#   RP 10.9.9.9 via U, preference 110, metric 30; S 10.8.1.1 via W,
#   preference 110, metric 20
class TreeForward_Test < Test::Unit::TestCase
  include PIM

  G = '239.1.1.1'
  SSM_G = '232.1.1.1'
  S = '10.8.1.1'
  S3 = '10.0.3.50'
  RP = '10.9.9.9'
  U = '10.0.0.2'
  W = '10.0.2.2'
  D = '10.0.1.2'

  # t_override at the middle of its range, 1.25 s.
  class Half
    def rand(*) = 0.5
  end

  def setup(addresses: [], **opts)
    @rps = RpSet.new
    @rps.add(group: '224.0.0.0/4', rp: RP)
    @mrib = Mrib.new
    %w[0 1 2 3].each { @mrib.add("10.0.#{_1}.0/24", interface: "eth#{_1}") }
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U, pref: 110, metric: 30)
    @mrib.add('10.8.0.0/16', interface: 'eth2', next_hop: W, pref: 110, metric: 20)
    @tree = Tree.new(rp_set: @rps, mrib: @mrib, random: Half.new, addresses: addresses, **opts)
    @n = %w[0 1 2 3].to_h { ["eth#{_1}", interface("eth#{_1}", "10.0.#{_1}.1")] }
    hear('eth0', U)
    hear('eth2', W)
  end

  def interface(name, address)
    n = Neighbors.new(interface: name, address: address, dr_priority: 100, random: Random.new(1))
    n.start(0)
    @tree.add_interface(n)
    n
  end

  def hear(interface, address, now: 0)
    hello = Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :genid, value: 1 }])
    n = @n.fetch(interface)
    @tree.neighbors_changed(interface, n.receive(hello, src: address, now: now), now: now)
  end

  def data(now, interface:, s: S, g: G)
    @tree.receive_data(source: s, group: g, interface: interface, now: now)
  end

  def forwards(actions) = actions.grep(Tree::Forward).map(&:to_s)

  # Each Join/Prune sent, as [interface, upstream, group sets].
  def sent(actions)
    actions.grep(Tree::Send).map { [_1.interface, _1.message.to_hash[:upstream], _1.message.to_hash[:groups]] }
  end

  def ups(actions) = actions.grep(Tree::UpstreamChange).map(&:to_s)

  def receivers(now = 5)
    @tree.local_include('eth1', G)
    @tree.refresh(now)
  end

  # ---- The RP tree (4.2, the second branch).

  def test_rp_tree_data_is_forwarded_on_inherited_olist_rpt
    setup(spt_switch: :never)
    receivers
    assert_equal ["forward (#{S},#{G}) from eth0 on [eth1]"], forwards(data(10, interface: 'eth0'))
    assert_nil @tree.keepalive_timer(S, G), 'the infinite threshold: no switch'
    assert_false @tree.spt_bit(S, G)
  end

  def test_nothing_is_forwarded_without_state
    assert_equal [], data(10, interface: 'eth0')
    assert_equal [], data(10, interface: 'eth2')
  end

  # oiflist (-) iif: a Join(*,G) from U puts eth0 in joins(*,G), but a
  # packet that came in on eth0 does not go back out of it.
  def test_the_incoming_interface_leaves_the_olist
    setup(spt_switch: :never)
    receivers
    @tree.receive_join_prune(JoinPrune.new(upstream: '10.0.0.1', holdtime: 210,
                                           groups: [{ group: "#{G}/32", joins: [{ source: RP, wildcard: true, rpt: true }] }]),
                             interface: 'eth0', src: U, now: 6)
    assert_equal %w[eth0 eth1], @tree.inherited_olist_rpt(S, G)
    assert_equal ["forward (#{S},#{G}) from eth0 on [eth1]"], forwards(data(10, interface: 'eth0'))
  end

  # ---- CheckSwitchToSpt (4.2.1).

  # "Switch on first packet": the packet on the RP tree starts the
  # Keepalive Timer, which makes JoinDesired(S,G) true and sends the
  # Join(S,G) to W at once (4.5.5, NotJoined -> Joined).
  def test_the_first_packet_starts_the_switch
    receivers
    acts = data(10, interface: 'eth0')
    assert_equal ["forward (#{S},#{G}) from eth0 on [eth1]"], forwards(acts)
    assert_equal 220, @tree.keepalive_timer(S, G)
    assert_equal ["(#{S},#{G}) upstream: not_joined -> joined"], ups(acts)
    assert_equal [['eth2', W, [{ group: "#{G}/32", joins: [S] }]]], sent(acts)
    assert_false @tree.spt_bit(S, G), 'the packet came on the RP tree'
  end

  # The policy changed while the Tree runs (pim4rd's policy.spt_switch):
  # held on the RP tree, the next packet after first_packet starts the
  # switch.
  def test_first_packet_after_never_switches_on_the_next_packet
    setup(spt_switch: :never)
    receivers
    data(10, interface: 'eth0')
    assert_nil @tree.keepalive_timer(S, G), 'held on the RP tree'
    @tree.spt_switch = :first_packet
    acts = data(11, interface: 'eth0')
    assert_equal 221, @tree.keepalive_timer(S, G)
    assert_equal ["(#{S},#{G}) upstream: not_joined -> joined"], ups(acts)
  end

  # never after the switch leaves the entry where it is: the policy is
  # asked of an entry not yet switched, and this one's Keepalive Timer
  # runs.
  def test_never_after_the_switch_keeps_the_entry_on_the_spt
    receivers
    data(10, interface: 'eth0')
    data(11, interface: 'eth2')
    assert @tree.spt_bit(S, G)
    @tree.spt_switch = :never
    acts = data(12, interface: 'eth2')
    assert_equal ["forward (#{S},#{G}) from eth2 on [eth1]"], forwards(acts)
    assert @tree.spt_bit(S, G)
    assert_equal [], ups(acts)
  end

  def test_a_policy_it_does_not_know_is_refused
    setup
    assert_raise(ArgumentError) { @tree.spt_switch = :later }
    assert_equal :first_packet, @tree.spt_switch
  end

  # No local receiver wants S: CheckSwitchToSpt's first term is NULL,
  # even when a downstream router's Join(*,G) forwards the packet.
  def test_a_router_downstream_starts_no_switch
    @tree.receive_join_prune(JoinPrune.new(upstream: '10.0.1.1', holdtime: 210,
                                           groups: [{ group: "#{G}/32", joins: [{ source: RP, wildcard: true, rpt: true }] }]),
                             interface: 'eth1', src: hear('eth1', D) && D, now: 5)
    acts = data(10, interface: 'eth0')
    assert_equal ["forward (#{S},#{G}) from eth0 on [eth1]"], forwards(acts)
    assert_nil @tree.keepalive_timer(S, G)
  end

  # pim_exclude(S,G) takes eth1 out of the first term; pim_include(S,G)
  # puts it back.
  def test_check_switch_reads_the_local_receivers
    @tree.local_include('eth1', G)
    @tree.local_exclude('eth1', G, S)
    @tree.refresh(5)
    acts = data(10, interface: 'eth0')
    assert_equal [], forwards(acts), 'eth1 excludes S'
    assert_nil @tree.keepalive_timer(S, G), 'eth1 excludes S'
    @tree.local_include('eth1', G, S)
    @tree.refresh(11)
    data(12, interface: 'eth0')
    assert_equal 222, @tree.keepalive_timer(S, G), 'pim_include(S,G) puts eth1 back'
  end

  # ---- The source tree (4.2, the first branch; 4.2.2).

  # The packet from W, on RPF_interface(S), sets the SPT bit (its RPF
  # interface is not the RP's) and is forwarded on inherited_olist(S,G);
  # then PruneDesired(S,G,rpt) sends the Prune(S,G,rpt) to U.
  def test_the_spt_packet_sets_the_bit_and_prunes_the_rp_tree
    receivers
    data(10, interface: 'eth0')
    acts = data(11, interface: 'eth2')
    assert @tree.spt_bit(S, G)
    assert_equal ["forward (#{S},#{G}) from eth2 on [eth1]"], forwards(acts)
    acts += @tree.tick(11 + 1.25)
    assert_include sent(acts), ['eth0', U, [{ group: "#{G}/32", prunes: [{ source: S, rpt: true }] }]]
  end

  # Once the SPT bit is set, a copy from the RP tree fails the RPF
  # check: dropped, "the DR ... starts to drop the packets for G from S
  # that arrive via the RP tree" (3.3). eth0 is no olist interface, so
  # it starts no Assert.
  def test_with_the_bit_the_rp_tree_copy_is_dropped
    receivers
    data(10, interface: 'eth0')
    data(11, interface: 'eth2')
    acts = data(12, interface: 'eth0')
    assert_equal [], forwards(acts)
    assert_equal [], acts.grep(Tree::AssertChange)
  end

  # S behind U2 on the RP's LAN: the RPF interfaces are the same and
  # RPF'(S,G) is not RPF'(*,G), but nobody wants S on the RP tree, so
  # the first packet sets the bit (4.2.2, case 3) and goes out on
  # (S,G) state. Without the bit it would go nowhere.
  def test_the_bit_is_set_when_the_rp_tree_wants_nothing
    hear('eth0', '10.0.0.3')
    @mrib.add('10.8.0.0/16', interface: 'eth0', next_hop: '10.0.0.3')
    @tree.local_include('eth1', G, S)
    @tree.refresh(5)
    assert_equal [], @tree.inherited_olist_rpt(S, G)
    acts = data(10, interface: 'eth0')
    assert @tree.spt_bit(S, G)
    assert_equal ["forward (#{S},#{G}) from eth0 on [eth1]"], forwards(acts)
  end

  # Until the SPT bit is set, a packet forwards on (*,G) state alone
  # (4.2.2): a router's Join(S,G) on eth3 does not take the packet from
  # the RP tree.
  def test_before_the_bit_only_the_rp_tree_olist
    setup(spt_switch: :never)
    receivers
    hear('eth3', '10.0.3.2')
    @tree.receive_join_prune(JoinPrune.new(upstream: '10.0.3.1', holdtime: 210,
                                           groups: [{ group: "#{G}/32", joins: [S] }]),
                             interface: 'eth3', src: '10.0.3.2', now: 6)
    assert_equal %w[eth1 eth3], @tree.inherited_olist(S, G)
    assert_equal ["forward (#{S},#{G}) from eth0 on [eth1]"], forwards(data(10, interface: 'eth0'))
    assert_equal ["forward (#{S},#{G}) from eth2 on [eth1, eth3]"], forwards(data(11, interface: 'eth2')),
                 'from W, the SPT bit: both'
  end

  # Before the bit, a packet on RPF_interface(S) is not forwarded:
  # neither branch holds, and eth2 is in no olist.
  def test_without_the_bit_or_the_join_a_packet_from_w_is_dropped
    setup(spt_switch: :never)
    receivers
    assert_equal [], forwards(data(10, interface: 'eth2'))
    assert_false @tree.spt_bit(S, G), 'JoinDesired(S,G) is false'
  end

  # A packet on an olist interface fails the RPF check: no forwarding,
  # and the (*,G) Assert machine's data event (4.6.2).
  def test_a_packet_on_an_olist_interface_is_not_forwarded
    receivers
    acts = data(10, interface: 'eth1')
    assert_equal [], forwards(acts)
    assert_equal ["(*,#{G}) assert on eth1: no_info -> winner"], acts.grep(Tree::AssertChange).map(&:to_s)
  end

  # The policy changes at run time, from the next packet; an unknown
  # one is refused.
  def test_the_policy_changes_from_the_next_packet
    setup(spt_switch: :never)
    receivers
    data(10, interface: 'eth0')
    assert_nil @tree.keepalive_timer(S, G)
    @tree.spt_switch = :first_packet
    data(11, interface: 'eth0')
    assert_equal 221, @tree.keepalive_timer(S, G)
    assert_raise(ArgumentError) { @tree.spt_switch = :sometimes }
    assert_equal :first_packet, @tree.spt_switch
  end

  # ---- A source on a LAN of ours.

  # The DR's own source on an SSM group: the Keepalive Timer, the SPT
  # bit of a directly connected source, and the packet on the
  # receivers' LAN.
  def test_a_connected_source_is_forwarded_on_its_spt_at_once
    @tree.local_include('eth1', SSM_G, S3)
    @tree.refresh(5)
    acts = data(10, interface: 'eth3', s: S3, g: SSM_G)
    assert @tree.spt_bit(S3, SSM_G)
    assert_equal ["forward (#{S3},#{SSM_G}) from eth3 on [eth1]"], forwards(acts)
  end

  # The RP behind a router on S3's own LAN: the RPF interfaces are the
  # same, RPF'(S,G) is NULL, and the RP tree wants the packet, so only
  # DirectlyConnected(S) sets the bit (4.2.2, case 1). The packet goes
  # out on (S,G) state, and RPF'(*,G) differs from RPF'(S,G), so the
  # Prune(S,G,rpt) goes to the router on eth3. That router is the DR
  # (its Hello has no DR Priority, so addresses decide, 4.3.2): no
  # register tunnel.
  def test_a_connected_source_sets_the_bit_with_the_rp_on_its_lan
    hear('eth3', '10.0.3.2')
    @mrib.add('10.9.0.0/16', interface: 'eth3', next_hop: '10.0.3.2')
    receivers
    acts = data(10, interface: 'eth3', s: S3)
    assert @tree.spt_bit(S3, G)
    assert_equal ["forward (#{S3},#{G}) from eth3 on [eth1]"], forwards(acts)
    assert_equal [['eth3', '10.0.3.2', [{ group: "#{G}/32", prunes: [{ source: S3, rpt: true }] }]]], sent(acts)
  end

  # On a group with an RP, the register tunnel joins the olist; the
  # owner encapsulates for it (4.4.1).
  def test_a_registering_dr_forwards_into_the_register_tunnel
    acts = data(10, interface: 'eth3', s: S3)
    assert_equal ["forward (#{S3},#{G}) from eth3 on [#{Tree::REGISTER_VIF}]"], forwards(acts)
  end

  # ---- At the RP: phase two in one router (3.2).

  # A Register from the DR is decapsulated onto the RP tree and starts
  # the Join(S,G) toward S; the native packet that follows sets the SPT
  # bit, since the RP's RPF interface is none of its interfaces; the
  # next Register is answered with a Register-Stop and not forwarded.
  def test_at_the_rp_the_native_packet_ends_the_registers
    setup(addresses: [RP])
    receivers
    packet = [0x45, 0, 32, 0, 0, 63, 17, 0].pack('CCnnnCCn').b << IPAddr.new(S).hton << IPAddr.new(G).hton
    packet[10, 2] = [Codec.checksum(packet)].pack('n')
    packet << [5000, 5000, 12, 0].pack('nnnn') << 'data'
    register = Register.new(packet: packet)
    acts = @tree.receive_register(register, src: W, dst: RP, now: 10)
    assert_equal ["decapsulate (#{S},#{G}) on [eth1]"], acts.grep(Tree::Decapsulate).map(&:to_s)
    assert_equal [['eth2', W, [{ group: "#{G}/32", joins: [S] }]]], sent(acts)
    assert_equal ["forward (#{S},#{G}) from eth2 on [eth1]"], forwards(data(11, interface: 'eth2'))
    assert @tree.spt_bit(S, G)
    acts = @tree.receive_register(register, src: W, dst: RP, now: 12)
    assert_equal [], acts.grep(Tree::Decapsulate)
    assert_equal [RegisterStop], acts.grep(Tree::Unicast).map { _1.message.class }
  end
  # ---- The kernel's entry, ahead of a packet (Tree#forwarding).

  # Before the SPT bit, the entry expects the RP tree, as the packet
  # from U is forwarded; after it, the source tree.
  def test_the_entry_follows_the_spt_bit
    receivers
    assert_equal ['eth0', ['eth1']], @tree.forwarding(S, G)
    data(10, interface: 'eth0')
    assert_equal ['eth0', ['eth1']], @tree.forwarding(S, G)
    data(11, interface: 'eth2')
    assert_equal ['eth2', ['eth1']], @tree.forwarding(S, G)
  end

  # Each Forward receive_data answers is the entry's: the kernel then
  # forwards the next packet as Tree would.
  def test_every_forward_is_the_entry
    receivers
    hear('eth3', '10.0.3.2')
    [[10, 'eth1'], [11, 'eth0'], [12, 'eth3'], [13, 'eth2'], [14, 'eth0'], [15, 'eth2']].each do |t, i|
      data(t, interface: i).grep(Tree::Forward).each do |f|
        assert_equal [f.iif, f.olist], @tree.forwarding(S, G), "at #{t} on #{i}"
      end
    end
  end

  # A registering DR's entry goes into the register tunnel.
  def test_a_registering_drs_entry_holds_the_tunnel
    data(10, interface: 'eth3', s: S3)
    assert_equal ['eth3', [Tree::REGISTER_VIF]], @tree.forwarding(S3, G)
  end

  # At the RP, before the native packet, the entry is the tunnel's with
  # nowhere to go, a Register's packet forwarded as Decapsulate says.
  def test_at_the_rp_the_entry_is_the_tunnels_until_the_bit
    setup(addresses: [RP])
    receivers
    assert_equal [Tree::REGISTER_VIF, []], @tree.forwarding(S, G)
    packet = [0x45, 0, 32, 0, 0, 63, 17, 0].pack('CCnnnCCn').b << IPAddr.new(S).hton << IPAddr.new(G).hton
    packet[10, 2] = [Codec.checksum(packet)].pack('n')
    packet << [5000, 5000, 12, 0].pack('nnnn') << 'data'
    acts = @tree.receive_register(Register.new(packet: packet), src: W, dst: RP, now: 10)
    assert_equal ["decapsulate (#{S},#{G}) on [eth1]"], acts.grep(Tree::Decapsulate).map(&:to_s)
    assert_equal [Tree::REGISTER_VIF, []], @tree.forwarding(S, G)
    data(11, interface: 'eth2')
    assert_equal ['eth2', ['eth1']], @tree.forwarding(S, G)
  end

  # No route toward the RP, and no SPT bit: no entry.
  def test_no_route_no_entry
    tree = Tree.new(rp_set: RpSet.new, mrib: @mrib, random: Half.new)
    assert_nil tree.forwarding(S, G)
  end
end
