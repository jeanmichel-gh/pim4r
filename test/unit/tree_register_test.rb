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

# PIM::Tree's Register side (RFC 7761 4.4): the DR's Register machine
# on CouldRegister, the Keepalive Timer from data (4.2), encapsulation,
# Register-Stops; and the RP's answer to a Register, with erratum 5342.
#
#   eth0 10.0.0.1, toward the RP: U 10.0.0.2, a router
#   eth1 10.0.1.1, the source's LAN: S 10.0.1.50, a host
#   RP 10.9.9.9 via U, for 224.0.0.0/4
class TreeRegister_Test < Test::Unit::TestCase
  include PIM

  G = '239.1.1.1'
  G2 = '239.2.2.2'
  SSM_G = '232.1.1.1'
  S = '10.0.1.50'
  S2 = '10.0.1.51'
  RP = '10.9.9.9'
  ME = '10.0.0.1'
  DR = '10.0.1.1'
  U = '10.0.0.2'

  # The Register-Stop Timer of note (*) at the middle of its range:
  # (0.5 + 0.5) * 60 - 5 = 55 s; t_override 1.25 s.
  class Half
    def rand(*) = 0.5
  end

  def setup(**opts)
    @rps = RpSet.new
    @rps.add(group: '224.0.0.0/4', rp: RP)
    @mrib = Mrib.new
    @mrib.add('10.0.0.0/24', interface: 'eth0')
    @mrib.add('10.0.1.0/24', interface: 'eth1')
    @mrib.add('10.9.0.0/16', interface: 'eth0', next_hop: U)
    @mrib.add('10.8.0.0/16', interface: 'eth0', next_hop: U)
    @tree = Tree.new(rp_set: @rps, mrib: @mrib, random: Half.new, **opts)
    @eth0 = interface('eth0', ME)
    @eth1 = interface('eth1', DR)
    hear(@eth0, U)
  end

  def interface(name, address)
    n = Neighbors.new(interface: name, address: address, dr_priority: 100, random: Random.new(1))
    n.start(0)
    @tree.add_interface(n)
    n
  end

  def hear(n, address, priority: 1)
    hello = Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :genid, value: 1 },
                                { type: :dr_priority, value: priority }])
    @tree.neighbors_changed(n.interface, n.receive(hello, src: address, now: 0), now: 0)
  end

  # An IPv4 UDP packet from s to g, TTL 63.
  def packet(s = S, g = G)
    head = [0x45, 0, 32, 0, 0, 63, 17, 0].pack('CCnnnCCn').b << IPAddr.new(s).hton << IPAddr.new(g).hton
    head[10, 2] = [Codec.checksum(head)].pack('n')
    head << [5000, 5000, 12, 0].pack('nnnn') << 'data'
  end

  def data(now = 10, s: S, g: G, interface: 'eth1')
    @tree.receive_data(source: s, group: g, interface: interface, now: now)
  end

  def regs(actions) = actions.grep(Tree::RegisterChange).map(&:to_s)

  def unicast(actions)
    actions.grep(Tree::Unicast).map { [_1.message.to_hash, _1.dst, _1.src] }
  end

  def stop(s = S, g = G, now: 20, src: RP)
    @tree.receive_register_stop(RegisterStop.new(group: "#{g}/32", source: s), src: src, dst: DR, now: now)
  end

  # ---- At the DR (4.4.1).

  def test_the_first_packet_starts_the_keepalive_timer_and_the_tunnel
    actions = data
    assert_equal ['(10.0.1.50,239.1.1.1) register: no_info -> join'], regs(actions)
    assert_equal 220, @tree.keepalive_timer(S, G)
    assert @tree.could_register(S, G)
    assert_equal ['pimreg'], @tree.joins(S, G)
    assert_equal :join, @tree.downstream_jp_state(S, G, 'pimreg')
    assert_equal ['pimreg'], @tree.inherited_olist(S, G)
    assert_empty actions.grep(Tree::Send), 'S is connected: RPF\'(S,G) is NULL'
  end

  def test_the_tunnel_carries_the_packet_to_the_rp
    data
    u = @tree.encapsulate(packet)
    assert_equal [RP, DR], [u.dst, u.src]
    assert_equal packet, u.message.packet
    assert_false u.message.null?
    assert_nil @tree.encapsulate(packet(S2)), 'no tunnel for (S2,G)'
  end

  def test_a_packet_on_another_interface_starts_nothing
    assert_empty regs(data(interface: 'eth0'))
    assert_nil @tree.keepalive_timer(S, G)
  end

  def test_a_source_not_connected_starts_nothing
    assert_empty regs(data(s: '10.8.1.1', interface: 'eth0'))
    assert_false @tree.directly_connected('10.8.1.1')
    tree = Tree.new(mrib: @mrib, addresses: ['10.255.0.1'])
    assert tree.directly_connected('10.255.0.1'), 'a packet of this router\'s own, on no route'
  end

  # 4.2: on RPF_interface(S), with (S,G) Joined upstream and
  # inherited_olist(S,G) not NULL, the packet restarts the timer too.
  def test_data_on_the_spt_restarts_the_keepalive_timer
    @tree.local_include('eth1', G, '10.8.1.1')
    @tree.refresh(5)
    data(10, s: '10.8.1.1', interface: 'eth1')
    assert_nil @tree.keepalive_timer('10.8.1.1', G), 'not its RPF interface'
    data(10, s: '10.8.1.1', interface: 'eth0')
    assert_equal 220, @tree.keepalive_timer('10.8.1.1', G)
    @tree.local_clear('eth1', G, '10.8.1.1')
    @tree.refresh(20)
    data(30, s: '10.8.1.1', interface: 'eth0')
    assert_equal 220, @tree.keepalive_timer('10.8.1.1', G), 'not Joined, olist empty: left'
  end

  # The shared tree's members put eth1 in inherited_olist(S,G), but
  # (S,G) is not Joined upstream: the packet starts no timer by 4.2's
  # Keepalive rules. With the infinite threshold, CheckSwitchToSpt
  # starts none either (tree_forward_test.rb has the other policy).
  def test_data_on_the_rp_tree_starts_no_keepalive_timer
    setup(spt_switch: :never)
    @tree.local_include('eth1', G)
    @tree.refresh(5)
    assert_equal ['eth1'], @tree.inherited_olist('10.8.1.1', G)
    data(10, s: '10.8.1.1', interface: 'eth0')
    assert_nil @tree.keepalive_timer('10.8.1.1', G)
  end

  def test_only_the_dr_registers
    hear(@eth1, '10.0.1.2', priority: 200)
    assert_empty regs(data)
    assert_false @tree.could_register(S, G)
    assert @tree.keepalive_timer_running(S, G)
  end

  # 4.8.1: "MUST NOT send a Register message for any packet that is
  # destined to an SSM address".
  def test_no_register_for_an_ssm_group
    assert_empty regs(data(g: SSM_G))
    assert_nil @tree.encapsulate(packet(S, SSM_G))
  end

  def test_a_register_stop_prunes_the_tunnel_for_55_s
    data
    actions = stop
    assert_equal ['(10.0.1.50,239.1.1.1) register: join -> prune'], regs(actions)
    assert_equal [{ source: S, group: G, state: :prune, rp: RP, register_stop_timer: 75 }], @tree.registers
    assert_empty @tree.joins(S, G)
    assert_nil @tree.encapsulate(packet)
  end

  def test_rst_sends_a_null_register_then_joins_unless_stopped
    data
    stop
    data(70)
    actions = @tree.tick(75)
    assert_equal ['(10.0.1.50,239.1.1.1) register: prune -> join_pending'], regs(actions)
    assert_equal [[{ type: :register, null: true, packet: Register.dummy_header(source: S, group: G) }, RP, DR]],
                 unicast(actions).map { [_1[0].merge(packet: Register.new(_1[0]).packet), _1[1], _1[2]] }
    assert_equal 80, @tree.next_due, 'Register_Probe_Time'
    assert_equal ['(10.0.1.50,239.1.1.1) register: join_pending -> join'], regs(@tree.tick(80))
  end

  def test_a_register_stop_in_join_pending_prunes_again
    data
    stop
    data(70)
    @tree.tick(75)
    assert_equal ['(10.0.1.50,239.1.1.1) register: join_pending -> prune'], regs(stop(now: 77))
    assert_equal 132, @tree.registers.first[:register_stop_timer]
  end

  # A Register-Stop(*,G), source all zeros: "treated as a
  # Register-Stop(S,G) for all (S,G) Register state machines that are
  # not in the NoInfo state" (4.4.1).
  def test_a_register_stop_star_g_stops_every_source_of_g_active_now
    data
    data(s: S2)
    data(g: G2)
    actions = stop('0.0.0.0')
    assert_equal ['(10.0.1.50,239.1.1.1) register: join -> prune', '(10.0.1.51,239.1.1.1) register: join -> prune'],
                 regs(actions)
    assert_equal :join, @tree.register_state(S, G2)
    assert_equal ['(10.0.1.52,239.1.1.1) register: no_info -> join'], regs(data(21, s: '10.0.1.52')),
                 'a source active after it'
  end

  def test_a_register_stop_for_no_state_changes_nothing
    assert_empty regs(stop)
    assert_empty @tree.registers
  end

  def test_the_keepalive_timer_expired_ends_the_registering
    data
    assert_equal ['(10.0.1.50,239.1.1.1) register: join -> no_info'], regs(@tree.tick(220))
    assert_empty @tree.registers
    assert_false @tree.switch_to_spt_desired(S, G), 'the packet seen is forgotten with its state'
    assert_nil @tree.next_due
  end

  def test_each_packet_restarts_the_keepalive_timer
    data
    data(100)
    assert_equal 310, @tree.keepalive_timer(S, G)
  end

  def test_rp_changed_rejoins_from_prune_and_moves_the_tunnel
    data
    stop
    @rps.add(group: G, rp: '10.9.9.10')
    actions = @tree.refresh(30)
    assert_equal ['(10.0.1.50,239.1.1.1) register: prune -> join'], regs(actions)
    assert_equal '10.9.9.10', @tree.encapsulate(packet).dst
    assert_nil @tree.registers.first[:register_stop_timer]
  end

  def test_no_rp_no_register_and_no_null_register
    data
    stop
    @rps.remove(group: '224.0.0.0/4')
    assert_nil @tree.encapsulate(packet)
    actions = @tree.tick(75)
    assert_empty unicast(actions)
  end

  # ---- At the RP (4.4.2): this router, 10.0.0.1, is RP(G).

  def rp_setup(**opts)
    setup(**opts)
    @rps.add(group: G, rp: ME)
  end

  def register(s = '10.8.1.1', g = G, null: false, now: 10, dst: ME)
    m = null ? Register.new(null: true, packet: Register.dummy_header(source: s, group: g)) : Register.new(packet: packet(s, g))
    @tree.receive_register(m, src: '10.0.5.1', dst: dst, now: now)
  end

  def test_with_no_receiver_the_rp_stops_the_dr
    rp_setup
    actions = register
    assert_equal [[{ type: :register_stop, group: "#{G}/32", source: '10.8.1.1' }, '10.0.5.1', ME]], unicast(actions)
    assert_empty actions.grep(Tree::Decapsulate), 'nowhere to forward it'
    assert_equal 220, @tree.keepalive_timer('10.8.1.1', G), 'max(Keepalive_Period, RP_Keepalive_Period) = 210'
  end

  # Erratum 5342: max(Keepalive_Period, RP_Keepalive_Period) where the
  # RFC had RP_Keepalive_Period, which would be 185 s by default.
  def test_erratum_5342_the_longer_keepalive_when_a_register_stop_is_sent
    rp_setup(keepalive_period: 100)
    assert_equal 185, @tree.rp_keepalive_period
    register
    assert_equal 195, @tree.keepalive_timer('10.8.1.1', G), 'max(100, 185)'
    rp_setup(keepalive_period: 300)
    register
    assert_equal 310, @tree.keepalive_timer('10.8.1.1', G), 'max(300, 185), where the RFC\'s text gave 185'
  end

  def test_with_a_receiver_the_rp_forwards_and_joins_the_source
    rp_setup
    @tree.local_include('eth1', G)
    @tree.refresh(5)
    actions = register
    assert_empty unicast(actions), 'no SPT bit yet: no Register-Stop'
    assert_equal ['decapsulate (10.8.1.1,239.1.1.1) on [eth1]'], actions.grep(Tree::Decapsulate).map(&:to_s)
    assert_equal 220, @tree.keepalive_timer('10.8.1.1', G), 'Keepalive_Period'
    jp = actions.grep(Tree::Send).map { _1.message.to_hash }
    assert_equal [{ type: :join_prune, upstream: U, holdtime: 210,
                    groups: [{ group: "#{G}/32", joins: ['10.8.1.1'] }] }], jp,
                 'KAT running and inherited_olist(S,G) not NULL: JoinDesired(S,G)'
  end

  def test_a_null_register_is_not_forwarded
    rp_setup
    @tree.local_include('eth1', G)
    @tree.refresh(5)
    actions = register(null: true)
    assert_empty actions.grep(Tree::Decapsulate)
    assert_nil @tree.keepalive_timer('10.8.1.1', G), 'a Null-Register is no packet for SwitchToSptDesired'
  end

  def test_a_null_register_is_answered_once_the_switch_is_desired
    rp_setup
    register
    assert_equal [[{ type: :register_stop, group: "#{G}/32", source: '10.8.1.1' }, '10.0.5.1', ME]],
                 unicast(register(null: true, now: 70))
    assert_equal 280, @tree.keepalive_timer('10.8.1.1', G)
  end

  def test_with_an_infinite_threshold_the_rp_keeps_forwarding
    rp_setup(spt_switch: :never)
    @tree.local_include('eth1', G)
    @tree.refresh(5)
    actions = register
    assert_empty unicast(actions)
    assert_nil @tree.keepalive_timer('10.8.1.1', G)
    assert_equal 1, actions.grep(Tree::Decapsulate).size
    assert_empty actions.grep(Tree::Send)
  end

  def test_a_register_not_for_this_router_is_dropped_silently
    rp_setup
    assert_equal [], register(dst: '10.0.0.99')
  end

  def test_a_register_for_another_rp_or_an_ssm_group_is_stopped
    rp_setup
    actions = register('10.8.1.1', G2)
    assert_equal ['register_not_rp'], actions.grep(Tree::Findings).flat_map { _1.findings.map(&:name) }.map(&:to_s)
    assert_equal [[{ type: :register_stop, group: "#{G2}/32", source: '10.8.1.1' }, '10.0.5.1', ME]], unicast(actions)
    actions = register('10.8.1.1', SSM_G)
    assert_includes unicast(actions).map { _1[0][:group] }, "#{SSM_G}/32"
    assert_empty actions.grep(Tree::Decapsulate)
    assert_nil @tree.keepalive_timer('10.8.1.1', G2)
  end

  def test_a_loopback_rp
    rp_setup(addresses: ['10.255.0.1'])
    @rps.add(group: G, rp: '10.255.0.1')
    assert_equal '10.255.0.1', unicast(register(dst: '10.255.0.1')).first[2]
  end

  # ---- Listings and the time guard.

  def test_registers_lists_each_machine
    data
    assert_equal [{ source: S, group: G, state: :join, rp: RP, register_stop_timer: nil }], @tree.registers
    assert_equal :no_info, @tree.register_state(S2, G)
  end

  def test_tick_refuses_a_register_timer_left_due
    data
    stop
    m = @tree.instance_variable_get(:@reg).values.first
    def m.register_stop_timer_expires(_now) = []
    e = assert_raise(RuntimeError) { @tree.tick(75) }
    assert_match(/register_stop_timer_expires left its timer due/, e.message)
  end

  def test_the_probe_time_must_be_under_half_the_suppression_time
    assert_raise(ArgumentError) { Tree.new(register_suppression_time: 10, register_probe_time: 5) }
    assert_raise(ArgumentError) { Tree.new(spt_switch: :sometimes) }
  end
end
