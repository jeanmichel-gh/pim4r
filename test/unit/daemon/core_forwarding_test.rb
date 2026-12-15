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
require 'pim/runtime/clock'
require 'pim/daemon/core'
require 'pim/daemon/kernel'

# pim4rd's Core and the kernel's forwarding (docs/kernel.md, "What
# pim4rd forwards"), on a manual clock, the kernel a fake.
#
#   S 10.0.99.50 -- eth0 D 10.0.99.1                     the DR
#                   eth1 D 10.0.12.1 -- eth0 R 10.0.12.2  the RP, 10.255.0.1
#                                       eth2 R 10.0.98.1  receivers of G
#
# L is a last-hop router of an SSM group: eth1 toward S, eth2 its
# receivers.
class DaemonCoreForwarding_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  S = '10.0.99.50'
  G = '239.1.1.1'
  SSM = '232.1.1.1'
  RP = '10.255.0.1'

  # Counters by (S,G), set by a test; entries to list.
  class FakeKernel
    attr_accessor :counts, :entries

    def initialize
      @counts = {}
      @entries = []
    end

    # Kernel#counts with two arguments; the Hash without.
    def counts(*args)
      return @counts if args.empty?

      @counts[args]
    end
  end

  def setup
    @clock = Runtime::ManualClock.new(100)
    @kernel = FakeKernel.new
    rps = [{ 'group' => '224.0.0.0/4', 'rp' => RP }]
    @d = core(interfaces: { 'eth0' => { 'address' => '10.0.99.1' }, 'eth1' => { 'address' => '10.0.12.1' } },
              static_rps: rps)
    @d.mrib.add('10.0.99.0/24', interface: 'eth0', pref: 0, metric: 0)
    @d.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    @d.mrib.add('10.255.0.0/16', interface: 'eth1', next_hop: '10.0.12.2', pref: 110, metric: 10)
    @r = core(interfaces: { 'eth0' => { 'address' => '10.0.12.2' }, 'eth2' => { 'address' => '10.0.98.1' } },
              addresses: [RP], static_rps: rps, static_joins: [{ 'interface' => 'eth2', 'group' => G }])
    @r.mrib.add('10.0.99.0/24', interface: 'eth0', next_hop: '10.0.12.1', pref: 110, metric: 10)
    @r.mrib.add('10.0.12.0/24', interface: 'eth0', pref: 0, metric: 0)
    @r.mrib.add('10.0.98.0/24', interface: 'eth2', pref: 0, metric: 0)
    @l = core(interfaces: { 'eth1' => { 'address' => '10.0.12.3' }, 'eth2' => { 'address' => '10.0.97.1' } },
              static_joins: [{ 'interface' => 'eth2', 'group' => SSM, 'source' => S }])
    @l.mrib.add('10.0.99.0/24', interface: 'eth1', next_hop: '10.0.12.1', pref: 110, metric: 10)
    @l.mrib.add('10.0.97.0/24', interface: 'eth2', pref: 0, metric: 0)
    [@d, @r, @l].each(&:start)
  end

  def core(**file)
    file = file.transform_keys(&:to_s)
    Core.new(config: Config.new(file), clock: @clock, mrib: Mrib.new, producers: Producers.new({}),
             random: Random.new(1), kernel: @kernel)
  end

  # A UDP packet from S to group with ttl.
  def udp(ttl, group = G)
    packet = [0x45, 0, 32, 0, 0, ttl, 17, 0].pack('CCnnnCCn').b << IPAddr.new(S).hton << IPAddr.new(group).hton
    packet[10, 2] = [Codec.checksum(packet)].pack('n')
    packet << [5000, 5000, 12, 0].pack('nnnn') << 'data'
  end

  # A Register carrying packet, from D to dst, as an IP packet.
  def register(packet, dst: RP, null: false)
    reg = null ? Register.new(null: true, packet: packet.byteslice(0, 20)) : Register.new(packet: packet)
    payload = reg.encode
    head = [0x45, 0, 20 + payload.bytesize, 0, 0, 64, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
           IPAddr.new('10.0.12.1').hton << IPAddr.new(dst).hton
    head + payload
  end

  def mfcs(actions) = actions.grep(Core::Mfc).map(&:to_s)

  # The register tunnel is never an entry's way in with somewhere to go:
  # Linux would forward every Register for it, unchecked.
  def teardown
    (@seen || []).each { |m| assert(!(m.iif == Tree::REGISTER_VIF && !m.olist.empty?), m.to_s) }
  end

  def note(actions)
    (@seen ||= []).concat(actions.grep(Core::Mfc))
    actions
  end

  # ---- The source tree, SSM.

  def test_a_packet_with_no_entry_sets_the_tree_s_entry
    acts = note(@l.upcall(:nocache, 'eth1', S, SSM))
    assert_equal ["(#{S},#{SSM}) from eth1 on [eth2]"], mfcs(acts)
    assert_equal %i[spt mfc], @l.events.since(0).map(&:kind) & %i[spt mfc]
  end

  def test_the_same_entry_is_not_set_twice
    note(@l.upcall(:nocache, 'eth1', S, SSM))
    assert_equal [], mfcs(note(@l.upcall(:nocache, 'eth1', S, SSM)))
  end

  # A route change moves the entry's incoming VIF with the Join.
  def test_a_route_change_moves_the_incoming_vif
    note(@l.upcall(:nocache, 'eth1', S, SSM))
    @l.mrib.add('10.0.99.0/24', interface: 'eth2', next_hop: '10.0.97.2', pref: 110, metric: 10)
    acts = note(@l.routes_changed)
    assert_equal ["(#{S},#{SSM}) from eth2 on []"], mfcs(acts)
  end

  # No route to S: the entry goes, with an rpf_missing event.
  def test_no_route_removes_the_entry
    note(@l.upcall(:nocache, 'eth1', S, SSM))
    mrib = Mrib.new
    mrib.add('10.0.97.0/24', interface: 'eth2', pref: 0, metric: 0)
    @l.instance_variable_set(:@mrib, mrib)
    @l.tree.instance_variable_set(:@mrib, mrib)
    acts = @l.routes_changed
    assert_equal ["(#{S},#{SSM}) removed"], acts.grep(Core::MfcGone).map(&:to_s)
    assert_include @l.events.since(0).map(&:kind), :rpf_missing
  end

  # ---- A packet nobody wanted yet (docs/kernel.md).

  # A first-hop router of an SSM group: fa on S's LAN, fb toward a
  # downstream router, 10.0.16.2.
  def first_hop
    f = core(interfaces: { 'fa' => { 'address' => '10.0.99.1' }, 'fb' => { 'address' => '10.0.16.1' } })
    f.mrib.add('10.0.99.0/24', interface: 'fa', pref: 0, metric: 0)
    f.mrib.add('10.0.16.0/24', interface: 'fb', pref: 0, metric: 0)
    f.start
    f.receive('fb', ip('10.0.16.2', Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :genid, value: 1 }])))
    f
  end

  def ip(src, message)
    payload = message.encode(src: src, dst: Core::ALL_PIM_ROUTERS)
    [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
      IPAddr.new(src).hton << IPAddr.new(Core::ALL_PIM_ROUTERS).hton << payload
  end

  def join(upstream = '10.0.16.1')
    ip('10.0.16.2', JoinPrune.new(upstream: upstream, groups: [{ group: "#{SSM}/32", joins: [{ source: "#{S}/32" }] }]))
  end

  # S's first packet comes before the Join: no entry, and the kernel
  # holds S's packets 10 s with no upcall. The Join lets them go, once:
  # an entry that goes nowhere, set and deleted. The next packet's
  # NOCACHE sets the source tree's entry.
  def test_a_join_after_the_first_packet_lets_the_kernel_go
    f = first_hop
    assert_equal [], mfcs(note(f.upcall(:nocache, 'fa', S, SSM))), 'nobody joined'
    acts = note(f.receive('fb', join))
    assert_equal ["(#{S},#{SSM}) from #{Tree::REGISTER_VIF} on []", "(#{S},#{SSM}) removed"],
                 acts.grep(Core::Mfc).map(&:to_s) + acts.grep(Core::MfcGone).map(&:to_s)
    again = note(f.receive('fb', join))
    assert_equal [], again.grep(Core::Mfc) + again.grep(Core::MfcGone), 'once'
    assert_equal ["(#{S},#{SSM}) from fa on [fb]"], mfcs(note(f.upcall(:nocache, 'fa', S, SSM)))
    assert f.tree.spt_bit(S, SSM), "the packet's NOCACHE set the SPT bit"
  end

  # The kernel lets go by itself after 10 s: a Join after that sets
  # nothing, and the next packet makes its NOCACHE anyway.
  def test_a_held_key_is_forgotten_after_10_s
    f = first_hop
    note(f.upcall(:nocache, 'fa', S, SSM))
    @clock.advance(Core::HELD)
    acts = note(f.receive('fb', join))
    assert_equal [], acts.grep(Core::Mfc) + acts.grep(Core::MfcGone)
  end

  # The (S,G) state gone with a route to S standing (here the Join's
  # Prune; after a lost Assert in test/interop/mixed_assert_test.rb):
  # the entry goes, and no rpf_missing says the route is missing.
  def test_state_gone_with_a_route_is_no_rpf_missing
    f = first_hop
    note(f.receive('fb', join))
    note(f.upcall(:nocache, 'fa', S, SSM))
    prune = ip('10.0.16.2', JoinPrune.new(upstream: '10.0.16.1', groups: [{ group: "#{SSM}/32", prunes: [{ source: "#{S}/32" }] }]))
    acts = note(f.receive('fb', prune))
    @clock.advance(4)
    acts += note(f.tick)
    assert_equal ["(#{S},#{SSM}) removed"], acts.grep(Core::MfcGone).map(&:to_s)
    assert_not_include f.events.since(0).map(&:kind), :rpf_missing
  end

  # Released once in 10 s: S's packets on another interface than
  # RPF_interface(S), with the Join standing, make NOCACHEs Tree does
  # not forward. Let go each time, every packet would make one.
  def test_released_at_most_once_in_10_s
    f = first_hop
    note(f.upcall(:nocache, 'fa', S, SSM))
    note(f.receive('fb', join))
    acts = note(f.upcall(:nocache, 'fb', S, SSM))
    assert_equal [], acts.grep(Core::Mfc) + acts.grep(Core::MfcGone), 'not let go again'
    @clock.advance(Core::HELD)
    acts = note(f.upcall(:nocache, 'fb', S, SSM))
    assert_equal ["(#{S},#{SSM}) removed"], acts.grep(Core::MfcGone).map(&:to_s), 'once more after 10 s'
  end

  # Nothing to let go with no route to S.
  def test_no_route_no_release
    f = first_hop
    f.mrib.remove('10.0.99.0/24')
    note(f.routes_changed)
    acts = note(f.upcall(:nocache, 'fa', S, SSM)) + note(f.receive('fb', join))
    assert_equal [], acts.grep(Core::MfcGone)
  end

  # ---- The switch to the source tree, at an ASM last-hop router.

  # A last-hop router of G: lr toward the RP, neighbor 10.0.13.1; ld
  # toward S, neighbor 10.0.15.1; lb its receivers.
  def last_hop
    a = core(interfaces: { 'lr' => { 'address' => '10.0.13.2' }, 'ld' => { 'address' => '10.0.15.2' },
                           'lb' => { 'address' => '10.0.14.1' } },
             static_rps: [{ 'group' => '224.0.0.0/4', 'rp' => RP }], static_joins: [{ 'interface' => 'lb', 'group' => G }])
    a.mrib.add('10.255.0.0/16', interface: 'lr', next_hop: '10.0.13.1', pref: 1, metric: 0)
    a.mrib.add('10.0.99.0/24', interface: 'ld', next_hop: '10.0.15.1', pref: 1, metric: 0)
    a.mrib.add('10.0.14.0/24', interface: 'lb', pref: 0, metric: 0)
    a.start
    { 'lr' => '10.0.13.1', 'ld' => '10.0.15.1' }.each do |i, n|
      hello = Hello.new(options: [{ type: :holdtime, value: 105 }, { type: :genid, value: 1 }])
      payload = hello.encode(src: n, dst: Core::ALL_PIM_ROUTERS)
      head = [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
             IPAddr.new(n).hton << IPAddr.new(Core::ALL_PIM_ROUTERS).hton
      a.receive(i, head + payload)
    end
    a
  end

  # The native packet that comes up whole sets the SPT bit, moves the
  # entry, and is forwarded from pim4rd, its TTL one less: it is not
  # lost to the move.
  def test_the_first_native_packet_moves_the_entry_and_is_forwarded
    l = last_hop
    assert_equal ["(#{S},#{G}) from lr on [lb]"], mfcs(note(l.upcall(:nocache, 'lr', S, G)))
    acts = note(l.upcall(:wrongvif, 'ld', S, G))
    assert_equal [], mfcs(acts), 'the WRONGVIF before the packet is no packet for Tree'
    refute l.tree.spt_bit(S, G)
    acts = note(l.upcall(:wrvifwhole, 'ld', S, G, udp(8)))
    assert l.tree.spt_bit(S, G)
    assert_equal ["(#{S},#{G}) from ld on [lb]"], mfcs(acts)
    out = acts.grep(Core::Forwarded)
    assert_equal ['lb'], out.map(&:interface)
    assert_equal 7, out.first.packet.getbyte(8)
  end

  # A packet up whole from an olist interface is an assert's, and goes
  # nowhere.
  def test_a_whole_packet_on_the_olist_is_not_forwarded
    l = last_hop
    note(l.upcall(:nocache, 'lr', S, G))
    acts = note(l.upcall(:wrvifwhole, 'lb', S, G, udp(8)))
    assert_equal [], acts.grep(Core::Forwarded)
    refute l.tree.spt_bit(S, G)
  end

  # ---- The counters.

  # Packets the kernel forwarded keep the Keepalive Timer running, as a
  # packet Tree saw would.
  def test_forwarded_packets_keep_the_keepalive_timer
    note(@d.upcall(:nocache, 'eth0', S, G))
    kat = @d.tree.keepalive_timer(S, G)
    @kernel.counts[[S, G]] = Mroute::Counts.new(5, 500, 0)
    @clock.advance(Core::COUNT_PERIOD)
    note(@d.tick)
    assert_equal kat + Core::COUNT_PERIOD, @d.tree.keepalive_timer(S, G)
  end

  # Packets on a wrong VIF are no packet for Tree.
  def test_wrong_vif_packets_do_not_count
    note(@d.upcall(:nocache, 'eth0', S, G))
    kat = @d.tree.keepalive_timer(S, G)
    @kernel.counts[[S, G]] = Mroute::Counts.new(5, 500, 5)
    @clock.advance(Core::COUNT_PERIOD)
    note(@d.tick)
    assert_equal kat, @d.tree.keepalive_timer(S, G)
  end

  # An entry with no packet for Keepalive_Period goes; the next packet
  # asks again.
  def test_an_idle_entry_goes
    note(@l.upcall(:nocache, 'eth1', S, SSM))
    @kernel.counts[[S, SSM]] = Mroute::Counts.new(0, 0, 0)
    gone = []
    25.times do
      @clock.advance(Core::COUNT_PERIOD)
      gone.concat(note(@l.tick).grep(Core::MfcGone))
    end
    assert_equal ["(#{S},#{SSM}) removed"], gone.map(&:to_s)
    assert_equal [], @l.mfc_view
  end

  # Packets that keep coming keep the entry, even on a wrong VIF alone:
  # it goes only when no packet at all came for Keepalive_Period.
  def test_an_entry_with_packets_stays
    note(@l.upcall(:nocache, 'eth1', S, SSM))
    gone = []
    25.times do |i|
      @kernel.counts[[S, SSM]] = Mroute::Counts.new(10 * (i + 1), 1000 * (i + 1), 10 * (i + 1))
      @clock.advance(Core::COUNT_PERIOD)
      gone.concat(note(@l.tick).grep(Core::MfcGone))
    end
    assert_equal [], gone
    assert_equal [S], @l.mfc_view.map { _1[:source] }
  end

  # show.interfaces gives each interface its VIF, in the file's order.
  def test_each_interface_s_vif
    assert_equal [%w[eth0 0], %w[eth1 1]], @d.interfaces_view.map { [_1[:name], _1[:vif].to_s] }
  end

  # ---- Registering, at the DR (4.4.1).

  def test_the_dr_s_entry_goes_into_the_tunnel
    acts = note(@d.upcall(:nocache, 'eth0', S, G))
    assert_equal ["(#{S},#{G}) from eth0 on [#{Tree::REGISTER_VIF}]"], mfcs(acts)
  end

  # A WHOLEPKT is sent to the RP in a Register, its TTL one less.
  def test_a_wholepkt_is_registered_with_one_less_ttl
    note(@d.upcall(:nocache, 'eth0', S, G))
    acts = note(@d.upcall(:wholepkt, Tree::REGISTER_VIF, S, G, udp(8)))
    reg = acts.grep(Tree::Unicast).find { _1.message.is_a?(Register) }
    assert_equal RP, reg.dst.to_s
    assert_equal 7, reg.message.packet.getbyte(8)
    assert_equal 0, Codec.checksum(reg.message.packet.byteslice(0, 20))
  end

  def test_a_wholepkt_with_ttl_1_is_dropped
    note(@d.upcall(:nocache, 'eth0', S, G))
    assert_equal [], note(@d.upcall(:wholepkt, Tree::REGISTER_VIF, S, G, udp(1))).grep(Tree::Unicast)
  end

  # ---- At the RP (4.4.2).

  # The RP's own entry, from the kernel's decapsulated packet: the
  # tunnel in, nowhere out; no packet for Tree.
  def test_at_the_rp_the_tunnel_s_entry_goes_nowhere
    acts = note(@r.upcall(:nocache, Tree::REGISTER_VIF, S, G))
    assert_equal ["(#{S},#{G}) from #{Tree::REGISTER_VIF} on []"], mfcs(acts)
    assert_equal [], @r.tree.upstream.select { _1[:source] == S }
  end

  # A Register to RP(G) is forwarded out of each receiver's interface,
  # its TTL one less.
  def test_a_register_is_forwarded_by_pim4rd
    acts = note(@r.receive('eth0', register(udp(8))))
    out = acts.grep(Core::Forwarded)
    assert_equal ['eth2'], out.map(&:interface)
    assert_equal 7, out.first.packet.getbyte(8)
  end

  # 4.4.2's checks hold for each Register: one to another address of
  # the RP is answered with a Register-Stop, one to an address not its
  # own is dropped, a Null-Register carries nothing.
  def test_a_register_that_fails_a_check_is_not_forwarded
    acts = note(@r.receive('eth0', register(udp(8), dst: '10.0.12.2')))
    assert_equal [], acts.grep(Core::Forwarded)
    assert_equal [RegisterStop], acts.grep(Tree::Unicast).map { _1.message.class }
    assert_equal [], note(@r.receive('eth0', register(udp(8), dst: '10.0.77.1'))).grep(Core::Forwarded)
    assert_equal [], note(@r.receive('eth0', register(udp(8), null: true))).grep(Core::Forwarded)
  end

  # Linux decapsulates a Register to any of the RP's addresses into the
  # register VIF itself (docs/kernel.md), as a NOCACHE or, once the
  # entry has another way in, a WRVIFWHOLE. That packet passed none of
  # 4.4.2's checks, so it is no packet for Tree. Were it one, an RP with
  # (S,G) state, here a static (S,G) join, would find S seen, and a
  # Null-Register would start its Keepalive Timer, the switch to S's
  # tree, for data it never accepted.
  def test_the_kernel_s_own_decapsulation_is_no_packet_for_tree
    [[:nocache], [:wrvifwhole, udp(8)]].each do |type, packet|
      r = core(interfaces: { 'eth0' => { 'address' => '10.0.12.2' }, 'eth2' => { 'address' => '10.0.98.1' } },
               addresses: [RP], static_rps: [{ 'group' => '224.0.0.0/4', 'rp' => RP }],
               static_joins: [{ 'interface' => 'eth2', 'group' => G, 'source' => S }])
      r.mrib.add('10.0.99.0/24', interface: 'eth0', next_hop: '10.0.12.1', pref: 110, metric: 10)
      r.mrib.add('10.0.12.0/24', interface: 'eth0', pref: 0, metric: 0)
      r.mrib.add('10.0.98.0/24', interface: 'eth2', pref: 0, metric: 0)
      r.start
      note(r.upcall(type, Tree::REGISTER_VIF, S, G, packet))
      acts = note(r.receive('eth0', register(udp(8), null: true)))
      assert_equal [], acts.grep(Core::Forwarded), type
      assert_nil r.tree.keepalive_timer(S, G), type
    end
  end

  # ---- show.mfc.

  def test_show_mfc_sets_ours_beside_the_kernel_s
    note(@l.upcall(:nocache, 'eth1', S, SSM))
    @kernel.entries = [Kernel::Entry.new(S, SSM, 'eth1', ['eth2'], 3, 300, 0),
                       Kernel::Entry.new('10.0.99.51', SSM, nil, [], 0, 0, 0)]
    rows = @l.mfc_view
    assert_equal [true, false], rows.map { _1[:same] }
    assert_equal({ iif: 'eth1', olist: ['eth2'] }, rows[0][:asked])
    assert_equal 3, rows[0][:kernel][:packets]
    assert_nil rows[1][:asked]
    assert_nil rows[1][:kernel][:iif]
  end
end
