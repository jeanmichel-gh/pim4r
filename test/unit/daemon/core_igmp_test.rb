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

# IGMP in pim4rd's Core (docs/igmp.md, "In pim4rd"): B's eth2 is a
# receiver LAN with IGMP; A is B's RPF neighbor toward S, on eth1.
class DaemonCoreIgmp_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  S = '10.0.99.50'
  G = '232.1.1.1'
  A = '10.0.12.1'
  B = '10.0.12.2'
  R = '10.0.98.1'
  H = '10.0.98.9'

  def setup
    @clock = Runtime::ManualClock.new(100)
    @a = core(interfaces: { 'eth0' => { 'address' => '10.0.99.1' }, 'eth1' => { 'address' => A } })
    @a.mrib.add('10.0.99.0/24', interface: 'eth0', pref: 0, metric: 0)
    @a.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    @b = b_core
  end

  def b_core(igmp: true, subnets: {}, **file)
    c = core(subnets: subnets, interfaces: { 'eth1' => { 'address' => B }, 'eth2' => { 'address' => R, 'igmp' => igmp } },
             **file)
    c.mrib.add('10.0.99.0/24', interface: 'eth1', next_hop: A, pref: 110, metric: 10)
    c.mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    c
  end

  def core(subnets: {}, **file)
    file = file.transform_keys(&:to_s).merge('static_joins' => Array(file[:static_joins]).map { _1.transform_keys(&:to_s) })
    Core.new(config: Config.new(file), clock: @clock, mrib: Mrib.new, producers: Producers.new({}),
             random: Random.new(1), subnets: subnets)
  end

  # An IPv4 packet of protocol 2, with the Router Alert unless not.
  def igmp(message, src: H, dst: '224.0.0.22', router_alert: true)
    payload = message.is_a?(String) ? message : message.encode
    opts = router_alert ? "\x94\x04\x00\x00".b : ''.b
    head = [0x40 | ((20 + opts.bytesize) / 4), 0, 20 + opts.bytesize + payload.bytesize, 0, 0, 1, 2, 0]
           .pack('CCnnnCCn').b << IPAddr.new(src).hton << IPAddr.new(dst).hton << opts
    head + payload
  end

  def v3(*records) = IGMP::V3Report.new(records: records)

  def ip(payload, src:, dst:)
    [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
      IPAddr.new(src).hton << IPAddr.new(dst).hton << payload
  end

  def carry(actions, to)
    actions.grep(Core::Multicast).select { _1.interface == 'eth1' }.flat_map do |m|
      to.receive('eth1', ip(m.message.encode(src: m.src, dst: Core::ALL_PIM_ROUTERS), src: m.src, dst: Core::ALL_PIM_ROUTERS))
    end
  end

  def adjacent
    @a.start
    @b.start
    @clock.advance(5)
    from_a = @a.tick
    from_b = @b.tick
    carry(from_b, @a)
    carry(from_a, @b)
  end

  def join_prunes(actions) = actions.grep(Core::Multicast).select { _1.message.is_a?(JoinPrune) }.map(&:message)

  def events(core, kind) = core.events.since(0).select { _1.kind == kind }

  # IGMP starts on eth2 alone: the querier's first General Query at once
  # (8.6), from eth2's address, and an event.
  def test_igmp_queries_on_its_interface
    sent = @b.start.grep(Igmp::Send)
    assert_equal [['eth2', R, '224.0.0.1', 3, :general]],
                 sent.map { [_1.interface, _1.src, _1.dst, _1.message.version, _1.message.kind] }
    assert_equal ['eth2: querier none -> 10.0.98.1'], events(@b, :igmp).map(&:message)
    assert_empty @a.start.grep(Igmp::Send)
    assert_operator @b.next_due, :<=, 131.25
  end

  # A host's ALLOW for (S,G) on eth2 is IGMP's INCLUDE {S}: Tree's
  # local_receiver_include(S,G,eth2), and B's (S,G) Join to A, as a
  # static join's (4.1.5).
  def test_a_report_reaches_the_upstream_router
    adjacent
    out = @b.receive_igmp('eth2', igmp(v3({ type: :allow, group: G, sources: [S] })))
    assert_true @b.tree.local_receiver_include(S, G, 'eth2')
    assert_equal [{ group: "#{G}/32", joins: [S] }], join_prunes(out).map { _1.to_hash[:groups] }.flatten
    carry(out, @a)
    assert_equal ['eth1'], @a.mroutes_view(G).find { _1[:kind] == :sg }[:olist]
    joined = events(@b, :igmp).find { _1.data[:event] == 'joined' }
    assert_equal({ interface: 'eth2', event: 'joined', group: G, from: nil, to: "INCLUDE {#{S}}" }, joined.data)
  end

  # A BLOCK: the querier asks (Q(G,S), 6.6.3.2), and once LMQT runs out
  # with no answer the membership goes, and B prunes (S,G).
  def test_a_block_is_asked_then_pruned
    adjacent
    carry(@b.receive_igmp('eth2', igmp(v3({ type: :allow, group: G, sources: [S] }))), @a)
    out = @b.receive_igmp('eth2', igmp(v3({ type: :block, group: G, sources: [S] })))
    q = out.grep(Igmp::Send).map(&:message)
    assert_equal [[G, [S]]], q.map { [_1.group, _1.sources] }
    assert_true @b.tree.local_receiver_include(S, G, 'eth2')
    @clock.advance(2)
    out = @b.tick
    assert_false @b.tree.local_receiver_include(S, G, 'eth2')
    prunes = join_prunes(out).flat_map { _1.to_hash[:groups] }
    assert_equal [{ group: "#{G}/32", prunes: [S] }], prunes
    assert_equal 'left', events(@b, :igmp).last.data[:event]
  end

  # An any-source join, EXCLUDE {} on eth2: (*,G) included there, every
  # source but the excluded ones.
  def test_exclude_mode_is_star_g_with_its_exclusions
    @b.start
    @b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1', sources: ['10.0.99.7'] })))
    assert_true @b.tree.local_receiver_include_star('239.1.1.1', 'eth2')
    assert_true @b.tree.local_receiver_exclude('10.0.99.7', '239.1.1.1', 'eth2')
    assert_false @b.tree.local_receiver_exclude(S, '239.1.1.1', 'eth2')
  end

  # Its own packets, the kernel's Reports for 224.0.0.22 looped back
  # among them, are not read; nor is IGMP on an interface without it.
  def test_its_own_packets_and_other_interfaces
    @b.start
    assert_empty @b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '224.0.0.22' }), src: R))
    assert_empty @b.receive_igmp('eth1', igmp(v3({ type: :allow, group: G, sources: [S] })))
    assert_equal({}, @b.igmp_stats_view.first[:received])
    assert_empty @b.igmp_groups_view
  end

  # Validation's findings are events, of kind finding with protocol
  # igmp, and counted; a bad checksum drops the message.
  def test_findings
    @b.start
    octets = v3({ type: :allow, group: G, sources: [S] }).encode
    octets.setbyte(2, octets.getbyte(2) ^ 0xff)
    assert_empty @b.receive_igmp('eth2', igmp(octets))
    f = events(@b, :finding).last
    assert_equal [H, 'igmp', 'bad_checksum', 'eth2'], [f.peer, *f.data.values_at(:protocol, :finding, :interface)]
    s = @b.igmp_stats_view.first
    assert_equal [{ 'v3 report' => 1 }, 1, { 'bad_checksum' => 1 }], s.values_at(:received, :dropped, :findings)
    assert_empty @b.igmp_groups_view
    assert_empty @b.receive_igmp('eth2', igmp("\x22\x00".b))
    assert_equal 'not_igmp', events(@b, :finding).last.data[:finding]
  end

  # Reports for 224.0.0.0/24, which a router's kernel sends for
  # 224.0.0.13 and 224.0.0.22, are left out and counted (RFC 5771 4).
  def test_link_local_groups_are_left_out
    @b.start
    @b.receive_igmp('eth2', igmp(v3({ type: :is_ex, group: '224.0.0.13' }, { type: :is_ex, group: '239.1.1.1' })))
    @b.receive_igmp('eth2', igmp(IGMP::Report.new(version: 2, group: '224.0.0.22'), dst: '224.0.0.22'))
    assert_equal ['239.1.1.1'], @b.igmp_groups_view.map { _1[:group] }
    assert_false @b.tree.local_receiver_include_star('224.0.0.13', 'eth2')
    assert_equal 2, @b.igmp_stats_view.first[:link_local]
  end

  # An older Query on a v3 interface: each is counted as old_querier,
  # and the operator is warned once a minute (RFC 9776 7.3.1), by the
  # Querier's older_query event alone, not by a finding each time.
  def test_version_warnings_are_rate_limited
    @b.start
    v2 = -> { igmp(IGMP::Query.new(version: 2, max_resp: 10.0), src: '10.0.98.5', dst: '224.0.0.1') }
    3.times do
      @b.receive_igmp('eth2', v2.call)
      @clock.advance(10)
    end
    assert_equal 3, @b.igmp_stats_view.first[:findings]['old_querier']
    assert_empty events(@b, :finding)
    warned = events(@b, :igmp).select { _1.data[:event] == 'older_query' }
    assert_equal [:warn], warned.map(&:level)
    @clock.advance(40)
    @b.receive_igmp('eth2', v2.call)
    assert_equal 2, events(@b, :igmp).count { _1.data[:event] == 'older_query' }
    assert_equal 4, @b.igmp_stats_view.first[:findings]['old_querier']
  end

  # A Report without the Router Alert: accepted under rfc, dropped under
  # strict (RFC 9776 9.2, the owner's answer 3).
  def test_the_router_alert_under_each_policy
    @b.start
    @b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' }), router_alert: false))
    assert_equal ['239.1.1.1'], @b.igmp_groups_view.map { _1[:group] }
    b = b_core(igmp: { 'policy' => 'strict' })
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' }), router_alert: false))
    assert_empty b.igmp_groups_view
    assert_equal 1, b.igmp_stats_view.first[:dropped]
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' })))
    assert_equal ['239.1.1.1'], b.igmp_groups_view.map { _1[:group] }
  end

  # A Report from off the interface's subnets: a finding, accepted under
  # rfc, dropped under strict; from 0.0.0.0 accepted (RFC 9776 9.2).
  def test_a_report_from_off_the_subnet
    b = b_core(subnets: { 'eth2' => ['10.0.98.0/24'] })
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' }), src: '10.9.9.9'))
    assert_equal ['239.1.1.1'], b.igmp_groups_view.map { _1[:group] }
    assert_equal 'off_subnet_source', events(b, :finding).last.data[:finding]
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.2' })))
    assert_equal 1, b.igmp_stats_view.first[:findings]['off_subnet_source']
    b = b_core(igmp: { 'policy' => 'strict' }, subnets: { 'eth2' => ['10.0.98.0/24'] })
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' }), src: '10.9.9.9'))
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.2' }), src: '0.0.0.0'))
    assert_equal ['239.1.1.2'], b.igmp_groups_view.map { _1[:group] }
  end

  # A static join stays when IGMP's membership for its group goes.
  def test_a_static_join_stays
    b = b_core(static_joins: [{ interface: 'eth2', group: G, source: S }])
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :allow, group: G, sources: ['10.0.99.51'] })))
    assert_true b.tree.local_receiver_include('10.0.99.51', G, 'eth2')
    b.clear_igmp('eth2')
    assert_false b.tree.local_receiver_include('10.0.99.51', G, 'eth2')
    assert_true b.tree.local_receiver_include(S, G, 'eth2')
  end

  # A static join and IGMP on the same group and interface: what either
  # asks for is forwarded. IGMP's EXCLUDE {S} does not take S from a
  # static (*,G) join, nor from a static (S,G) one.
  def test_static_and_igmp_interests_combine
    b = b_core(static_joins: [{ interface: 'eth2', group: '239.1.1.1' }])
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1', sources: [S] })))
    assert_true b.tree.local_receiver_include_star('239.1.1.1', 'eth2')
    assert_false b.tree.local_receiver_exclude(S, '239.1.1.1', 'eth2')
    b = b_core(static_joins: [{ interface: 'eth2', group: '239.1.1.1', source: S }])
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1', sources: [S, '10.0.99.51'] })))
    assert_true b.tree.local_receiver_include_star('239.1.1.1', 'eth2')
    assert_false b.tree.local_receiver_exclude(S, '239.1.1.1', 'eth2')
    assert_true b.tree.local_receiver_include(S, '239.1.1.1', 'eth2')
    assert_true b.tree.local_receiver_exclude('10.0.99.51', '239.1.1.1', 'eth2')
  end

  # max_groups: a Report for a group past the limit is left out, an event.
  def test_max_groups
    b = b_core(igmp: { 'max_groups' => 1 })
    b.start
    b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' }, { type: :to_ex, group: '239.1.1.2' })))
    assert_equal ['239.1.1.1'], b.igmp_groups_view.map { _1[:group] }
    b.receive_igmp('eth2', igmp(IGMP::Report.new(version: 2, group: '239.1.1.3'), dst: '239.1.1.3'))
    assert_equal ['239.1.1.1'], b.igmp_groups_view.map { _1[:group] }
    assert_equal [['239.1.1.2'], ['239.1.1.3']],
                 events(b, :igmp).select { _1.data[:event] == 'max_groups' }.map { _1.data[:groups] }
    assert_equal 2, b.igmp_stats_view.first[:findings]['max_groups']
  end

  # clear.igmp: the state gone, Tree told, and a General Query at once.
  def test_clear
    @b.start
    @b.receive_igmp('eth2', igmp(v3({ type: :to_ex, group: '239.1.1.1' }, { type: :to_ex, group: '239.1.1.2' })))
    out = @b.clear_igmp('eth2', group: '239.1.1.1')
    assert_equal [:general], out.grep(Igmp::Send).map { _1.message.kind }
    assert_equal ['239.1.1.2'], @b.igmp_groups_view.map { _1[:group] }
    assert_false @b.tree.local_receiver_include_star('239.1.1.1', 'eth2')
    assert_raise(ArgumentError) { @b.clear_igmp('eth1') }
  end

  # The views: the querier and the timers in use, the groups with their
  # sources, the counters.
  def test_the_views
    @b.start
    @b.receive_igmp('eth2', igmp(v3({ type: :allow, group: G, sources: [S] })))
    @b.receive_igmp('eth2', igmp(IGMP::Query.new(version: 3, max_resp: 10.0, qrv: 3, qqi: 60), src: '10.0.98.0',
                                                                                                dst: '224.0.0.1'))
    @clock.advance(10)
    i = @b.igmp_interfaces_view.first
    assert_equal ['eth2', R, 3, '10.0.98.0', false, 175.0, nil, 3, 60, 10.0, 200.0, 1],
                 i.values_at(:interface, :address, :version, :querier, :i_am_querier, :other_querier_expires_in,
                             :general_query_in, :robustness, :query_interval, :query_response_interval,
                             :group_membership_interval, :groups)
    g = @b.igmp_groups_view.first
    assert_equal ['eth2', G, 'include', nil, 3, H, true, "INCLUDE {#{S}}"],
                 g.values_at(:interface, :group, :mode, :group_timer, :compatibility, :last_reporter, :ssm, :membership)
    assert_equal [{ address: S, expires_in: 260.0, forwarded: true }], g[:sources]
    assert_equal({ 'v3 report' => 1, 'v3 general query' => 1 }, @b.igmp_stats_view.first[:received])
    assert_equal({ 'v3 general query' => 1 }, @b.igmp_stats_view.first[:sent])
    assert_include events(@b, :igmp).map { _1.data[:event] }, 'timers'
  end
end
