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

# pim4rd's Core on a manual clock: two routers on one LAN, the packets
# between them carried as IP packets, the MRIB static.
#
#   S 10.0.99.50 -- eth0 A 10.0.99.1
#                   eth1 A 10.0.12.1 --LAN-- eth1 B 10.0.12.2
#                                            eth2 B 10.0.98.1, a receiver
#
# B joins (S,232.1.1.1), an SSM group, on eth2 from its file.
class DaemonCore_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  S = '10.0.99.50'
  G = '232.1.1.1'
  A = '10.0.12.1'
  B = '10.0.12.2'

  def setup
    @clock = Runtime::ManualClock.new(100)
    @a = core(interfaces: { 'eth0' => { 'address' => '10.0.99.1' }, 'eth1' => { 'address' => A } })
    @a.mrib.add('10.0.99.0/24', interface: 'eth0', pref: 0, metric: 0)
    @a.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    @b = core(interfaces: { 'eth1' => { 'address' => B }, 'eth2' => { 'address' => '10.0.98.1' } },
              static_joins: [{ interface: 'eth2', group: G, source: S }])
    @b.mrib.add('10.0.99.0/24', interface: 'eth1', next_hop: A, pref: 110, metric: 10)
    @b.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
  end

  def core(**file)
    file = file.transform_keys(&:to_s).merge('static_joins' => Array(file[:static_joins]).map { _1.transform_keys(&:to_s) })
    Core.new(config: Config.new(file), clock: @clock, mrib: Mrib.new, producers: Producers.new({}),
             random: Random.new(1))
  end

  # An IPv4 packet of protocol 103 from src to dst.
  def ip(payload, src:, dst:)
    head = [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
           IPAddr.new(src).hton << IPAddr.new(dst).hton
    head + payload
  end

  # Carries what from sent on the LAN, eth1, to to; answers what to
  # sent back.
  def carry(actions, to)
    actions.grep(Core::Multicast).select { _1.interface == 'eth1' }.flat_map do |m|
      to.receive('eth1', ip(m.message.encode(src: m.src, dst: Core::ALL_PIM_ROUTERS), src: m.src, dst: Core::ALL_PIM_ROUTERS))
    end
  end

  # Both routers started, their first Hellos sent within
  # Triggered_Hello_Delay, 5 s (4.3.1), and each heard: neighbors both
  # ways. Answers what B sent on hearing A.
  def adjacent
    @a.start
    @b.start
    @clock.advance(5)
    from_a = @a.tick
    from_b = @b.tick
    carry(from_b, @a)
    carry(from_a, @b)
  end

  def kinds(core) = core.events.since(0).map(&:kind)

  def test_the_first_hellos_go_on_every_interface
    assert_empty @a.start, 'after a random delay'
    assert_operator @a.next_due, :<=, 105
    @clock.advance(5)
    actions = @a.tick
    assert_equal [%w[eth0 10.0.99.1], ['eth1', A]], actions.map { [_1.interface, _1.src] }
    assert(actions.all? { _1.message.is_a?(Hello) })
  end

  def test_two_routers_become_neighbors_and_elect_the_dr
    adjacent
    assert_equal [B], @a.neighbors_view.map { _1[:address] }
    assert_equal [A], @b.neighbors_view.map { _1[:address] }
    row = @a.neighbors_view.first
    assert_equal ['eth1', 105, 1, 0.0, true], row.values_at(:interface, :holdtime, :dr_priority, :uptime, :dr)
    assert_equal 105.0, row[:expires_in]
    @clock.advance(2)
    assert_equal [2.0, 103.0], @a.neighbors_view.first.values_at(:uptime, :expires_in)
    assert_equal({ name: 'eth1', address: A, dr: B, i_am_dr: false, neighbors: 1 },
                 @a.interfaces_view.last.slice(:name, :address, :dr, :i_am_dr, :neighbors))
    assert_include kinds(@a), :neighbor
    assert_include kinds(@a), :dr
    ev = @a.events.since(0).find { _1.kind == :neighbor }
    assert_equal ['eth1: neighbor 10.0.12.2 up', B, 'eth1'], [ev.message, ev.peer, ev.data[:interface]]
  end

  # B's static join for (S,G) goes to A, its RPF neighbor; A forwards
  # (S,G) on eth1 then.
  def test_a_static_join_reaches_the_upstream_router
    jp = adjacent
    joins = jp.grep(Core::Multicast).select { _1.message.is_a?(JoinPrune) }
    assert_equal 1, joins.size, jp.map(&:to_s).inspect
    assert_equal({ upstream: A, groups: [{ group: "#{G}/32", joins: [S] }] }, joins.first.message.to_hash.slice(:upstream, :groups))
    carry(joins, @a)
    row = @a.mroutes_view(G).find { _1[:kind] == :sg }
    assert_equal [{ interface: 'eth1', state: :join, expiry: 210.0 }], row[:downstream]
    assert_equal ['eth1'], row[:olist]
    b_row = @b.mroutes_view(G).find { _1[:kind] == :sg }
    assert_equal({ state: :joined, rpf: "#{A} on eth1", join_timer: 60.0 }, b_row[:upstream])
    sent = @b.events.since(0).find { _1.kind == :join_prune }
    assert_equal [A, "send PIMv2, Join / Prune, length 34 on eth1 from #{B}"], [sent.peer, sent.message]
    assert_include kinds(@a), :mroute
  end

  # A packet from one of its own addresses, looped back, is dropped
  # before it is read: Validation would drop the Join/Prune as not from
  # a neighbor, but then each one looped would be a finding.
  def test_its_own_packet_is_not_read
    adjacent
    jp = JoinPrune.new(upstream: A, holdtime: 210, groups: [{ group: G, joins: [S] }])
    assert_empty @a.receive('eth1', ip(jp.encode, src: A, dst: Core::ALL_PIM_ROUTERS))
    hello = Hello.new(options: [{ type: :holdtime, value: 105 }])
    assert_empty @a.receive('eth1', ip(hello.encode, src: A, dst: Core::ALL_PIM_ROUTERS))
    assert_empty @a.mroutes_view(G)
    assert_equal [B], @a.neighbors_view.map { _1[:address] }
    assert_empty @a.events.since(0).select { _1.kind == :finding }
  end

  def test_a_packet_on_an_interface_not_ours_is_dropped
    assert_empty @a.receive('eth9', ip(Hello.new.encode, src: B, dst: Core::ALL_PIM_ROUTERS))
  end

  def test_what_is_not_a_pim_message_is_a_finding
    @a.start
    assert_empty @a.receive('eth1', ip("\x20".b, src: B, dst: Core::ALL_PIM_ROUTERS))
    ev = @a.events.since(0).last
    assert_equal [:finding, :warn, B], [ev.kind, ev.level, ev.peer]
    assert_match(/eth1: from 10.0.12.2, not a PIM message/, ev.message)
  end

  # A Hello of PIM version 3 (4.9) is a finding, and is dropped.
  def test_a_hellos_findings_are_events
    @a.start
    bad = Hello.new(options: [{ type: :holdtime, value: 105 }]).encode
    bad.setbyte(0, 0x30)
    @a.receive('eth1', ip(bad, src: B, dst: Core::ALL_PIM_ROUTERS))
    ev = @a.events.since(0).find { _1.kind == :finding }
    assert ev, @a.events.since(0).map(&:message).inspect
    assert_equal ['eth1', B, true, :warn, B], ev.data.values_at(:interface, :src, :discarded) + [ev.level, ev.peer]
    assert_match(/bad_version/, ev.message)
    assert_empty @a.neighbors_view
  end

  # PIM-DM's Graft, type 6: a finding, and no machine reads it.
  def test_a_message_of_another_type_is_a_finding
    @a.start
    graft = [0x26, 0, 0, 0].pack('C4').b
    graft[2, 2] = [Codec.checksum(graft)].pack('n')
    assert_empty @a.receive('eth1', ip(graft, src: B, dst: Core::ALL_PIM_ROUTERS))
    ev = @a.events.since(0).find { _1.kind == :finding }
    assert_match(/unknown_type/, ev.message)
    assert_equal true, ev.data[:discarded]
  end

  # 4.3.1: a Join/Prune goes on an interface only after a Hello there.
  # B heard A's Hello before sending its own: its Join comes after one.
  def test_a_hello_goes_before_the_first_join
    @a.start
    @b.start
    @clock.advance(5)
    sent = carry(@a.tick, @b)
    assert_equal [Hello, JoinPrune], sent.map { _1.message.class }
    assert_equal %w[eth1 eth1], sent.map(&:interface)
  end

  # A Join/Prune of 4 octets, its header only: Message.new answers an
  # Unknown with bad_length, which RFC 7761 4.9 only records. No
  # machine reads it.
  def test_a_known_type_cut_short_is_a_finding_and_read_no_further
    adjacent
    short = [0x23, 0, 0, 0].pack('C4').b
    short[2, 2] = [Codec.checksum(short)].pack('n')
    assert_empty @a.receive('eth1', ip(short, src: B, dst: Core::ALL_PIM_ROUTERS))
    ev = @a.events.since(0).find { _1.kind == :finding }
    assert_match(/bad_length/, ev.message)
    assert_equal true, ev.data[:discarded]
    assert_equal [B], @a.neighbors_view.map { _1[:address] }
  end

  # B's Join Timer: its periodic Join(S,G) every t_periodic, 60 s, from
  # Core#tick.
  def test_the_periodic_join_comes_from_tick
    adjacent
    @clock.advance(60)
    sent = @b.tick.grep(Core::Multicast).select { _1.message.is_a?(JoinPrune) }
    assert_equal [[A, ["#{S}(S)"]]], sent.map { [_1.message.upstream.to_s, _1.message.groups.first.joins.map(&:to_s)] }
  end

  # What Tree answers to send by unicast goes to the sockets as it is;
  # its event names the destination.
  def test_a_unicast_is_sent_and_its_peer_is_the_destination
    stop = Tree::Unicast.new(RegisterStop.new(group: '239.1.1.1', source: S), '10.0.98.7', A)
    assert_equal [stop], @a.send(:handle, [stop])
    ev = @a.events.since(0).last
    assert_equal [:register, '10.0.98.7'], [ev.kind, ev.peer]
  end

  def test_stop_sends_holdtime_zero
    adjacent
    bye = @a.stop
    assert_equal %w[eth0 eth1], bye.map(&:interface)
    assert(bye.all? { _1.message.holdtime.zero? })
    carry(bye, @b)
    assert_empty @b.neighbors_view
    ev = @b.events.since(0).select { _1.kind == :neighbor }.last
    assert_equal [:warn, 'eth1: neighbor 10.0.12.1 down, goodbye'], [ev.level, ev.message]
  end

  def test_the_next_hello_is_due_and_sent
    adjacent
    due = @a.next_due
    @clock.set(due)
    assert(@a.tick.grep(Core::Multicast).any? { _1.message.is_a?(Hello) })
    assert_operator @a.next_due, :>, due
  end

  def test_rpf_shows_the_route_and_what_is_unavailable
    @b.mrib.add('10.0.95.0/24', interface: 'eth1', next_hop: A)
    adjacent
    assert_equal({ address: S, route: "10.0.99.0/24 via #{A} on eth1 pref 110 metric 10", interface: 'eth1',
                   neighbor: A, pref: 110, metric: 10 }, @b.rpf_view(S).first)
    assert_equal 'no preference or metric from this route\'s producer', @b.rpf_view('10.0.95.1').first[:unavailable]
    assert_equal 'no route', @b.rpf_view('192.0.2.1').first[:unavailable]
    assert_equal [S], @b.rpf_view.map { _1[:address] }, 'the sources in use'
  end

  def test_rp_shows_the_static_mappings
    c = core(interfaces: { 'eth1' => { 'address' => A } }, addresses: ['10.255.0.1'],
             static_rps: [{ 'group' => '239.0.0.0/8', 'rp' => '10.255.0.1' }, { 'group' => '224.0.0.0/4', 'rp' => '10.255.0.2' }])
    assert_equal [{ group: '239.0.0.0/8', rp: '10.255.0.1', priority: 0, origin: :static, i_am_rp: true },
                  { group: '224.0.0.0/4', rp: '10.255.0.2', priority: 0, origin: :static, i_am_rp: false }], c.rp_view
  end

  def test_routes_changed_tells_the_mrib_and_the_producers
    told = []
    mrib = Mrib.new
    mrib.define_singleton_method(:changed) { told << :mrib }
    producers = Producers.new({})
    producers.define_singleton_method(:changed) { told << :producers }
    c = Core.new(config: Config.new('interfaces' => { 'eth1' => { 'address' => A } }), clock: @clock, mrib: mrib,
                 producers: producers)
    c.routes_changed
    assert_equal %i[mrib producers], told
  end

  # A change of the SPT policy is a policy event with the value, the one
  # before and the file's; the same value again is none.
  def test_a_spt_policy_change_is_an_event
    seq = @b.events.seq
    assert_equal({ spt_switch: 'never', was: 'first_packet', file: 'first_packet' }, @b.set_spt_switch('never'))
    ev = @b.events.since(seq)
    assert_equal [:policy], ev.map(&:kind)
    assert_equal 'spt_switch: first_packet -> never', ev.first.message
    assert_equal({ spt_switch: 'never', was: 'first_packet', file: 'first_packet' }, ev.first.data)
    @b.set_spt_switch(:never)
    assert_equal 1, @b.events.since(seq).size, 'the same value again is no event'
    assert_raise(ArgumentError) { @b.set_spt_switch('sometimes') }
    assert_equal :never, @b.tree.spt_switch
  end

  def test_the_configuration_is_the_file
    assert_equal({ 'eth1' => B, 'eth2' => '10.0.98.1' }, @b.configuration[:interfaces].transform_values { _1[:address] })
    assert_equal [{ interface: 'eth2', group: G, source: S }], @b.configuration[:static_joins]
  end
end
