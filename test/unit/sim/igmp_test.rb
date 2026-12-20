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
require 'pim/sim/injector'
require 'pim/runtime/clock'
require_relative 'sim_io'

# pim4r-sim's IGMP alone, its socket faked: the hosts, what they send and
# what they answer, the packets sent as given, the catalog's entries, and
# what each action refuses.
class SimIgmp_Test < Test::Unit::TestCase
  include PIM

  R = '10.1.0.1'
  H = '10.1.0.20'
  G = '239.1.1.1'
  S = '10.9.9.9'
  ROUTER_ALERT = "\x94\x04\x00\x00".b

  # An IgmpIo for the tests: the packets it was given, kept.
  class FakeIgmpIo
    attr_reader :interface, :sent, :closed

    # fail: an error each send raises, as an interface gone down;
    # fail_once: an error the next send alone raises.
    attr_accessor :fail, :fail_once

    def initialize(interface:, push:)
      @interface = interface
      @push = push
      @sent = []
      @closed = false
    end

    def start = self

    def act(outs)
      raise @fail if @fail && !outs.empty?
      raise @fail_once.tap { @fail_once = nil } if @fail_once && !outs.empty?

      @sent.concat(outs.map(&:packet))
    end

    def close = @closed = true
  end

  def setup
    @clock = Runtime::ManualClock.new(100)
    @igmp_ios = []
    @pim_ios = []
    @sim = Sim::Injector.new(clock: @clock, make_io: ->(**) { SimIo.new.tap { @pim_ios << _1 } }, random: Random.new(1),
                             make_igmp_io: ->(**o) { FakeIgmpIo.new(**o).tap { @igmp_ios << _1 } })
  end

  def io = @igmp_ios.last

  # The Runner: an action's answer, the socket actions of a receive or a
  # tick handed to Sockets, as the Runner does.
  def runner(actions) = @sim.sockets.act(actions)

  def hosts(count = 1, address = H) = @sim.act('igmp_hosts', 'interface' => 'e0', 'address' => address, 'count' => count)

  def join(body) = @sim.act('igmp_join', body)

  # [src, dst, ttl, router alert?, message] of each packet sent.
  def sent(from = 0)
    io.sent.drop(from).map do |p|
      ihl = (p.getbyte(0) & 0x0f) * 4
      [IPAddr.ntop(p.byteslice(12, 4)), IPAddr.ntop(p.byteslice(16, 4)), p.getbyte(8),
       p.byteslice(20, 4) == ROUTER_ALERT && ihl == 24, IGMP::Message.new(p.byteslice(ihl..))]
    end
  end

  # Each timer due by now + seconds, in its turn, as the Runner runs
  # them.
  def run_for(seconds)
    stop = @clock.now + seconds
    while (due = @sim.next_due) && due <= stop
      @clock.advance(due - @clock.now)
      runner(@sim.tick)
    end
    @clock.advance(stop - @clock.now)
  end

  def records(m) = m.records.map { [_1.type, _1.group, _1.sources] }

  # A packet as IgmpIo reads it.
  def ip(message, src:, dst:, router_alert: true) = IGMP::Fault.ip(message.encode, src: src, dst: dst, router_alert: router_alert)

  def test_hosts
    assert_equal({ interface: 'e0', hosts: %w[10.1.0.20 10.1.0.21 10.1.0.22] }, hosts(3))
    assert_equal ['e0'], @igmp_ios.map(&:interface)
    view = @sim.igmp_hosts[:hosts]
    assert_equal [{ address: H, interface: 'e0', compatibility: 3, groups: [] }], view.first(1)
    assert_equal 3, @sim.status[:igmp][:hosts]
    hosts(1, '10.1.0.30')
    assert_equal 1, @igmp_ios.size, 'one socket for the interface'
  end

  # Any source: each host's State-Change Report, TO_EX {}, from itself
  # to 224.0.0.22 with TTL 1 and the Router Alert (RFC 9776 4, 5.1),
  # then again Robustness times in all.
  def test_join_any_source
    hosts(2)
    assert_equal({ group: G, record: 'EXCLUDE {}', hosts: 2, sent: 2 }, join('group' => G))
    first = sent
    assert_equal [[H, '224.0.0.22', 1, true], ['10.1.0.21', '224.0.0.22', 1, true]], first.map { _1.first(4) }
    assert_equal [[[:to_ex, G, []]]] * 2, first.map { records(_1[4]) }
    # Each host's retransmission at its own time within the Unsolicited
    # Report Interval, 1 s (5.1, 8.11).
    @clock.advance(@sim.next_due - @clock.now)
    runner(@sim.tick)
    assert_equal 3, io.sent.size
    @clock.advance(1.0)
    runner(@sim.tick)
    assert_equal 4, io.sent.size, 'the retransmissions, Robustness times in all'
    @clock.advance(5.0)
    runner(@sim.tick)
    assert_equal 4, io.sent.size
    assert_nil @sim.next_due
    assert_equal [{ group: G, mode: 'exclude', sources: [] }], @sim.igmp_hosts[:hosts].first[:groups]
  end

  # Sources: INCLUDE them, ALLOW; then leave, BLOCK; and one host only.
  def test_join_sources_and_leave
    hosts(2)
    join('group' => G, 'sources' => [S], 'hosts' => [H])
    assert_equal [[H, [[:allow, G, [S]]]]], sent.map { [_1[0], records(_1[4])] }
    @clock.advance(5)
    runner(@sim.tick)
    n = io.sent.size
    assert_equal({ group: G, record: 'left', hosts: 1, sent: 1 }, join('group' => G, 'leave' => true, 'hosts' => [H]))
    assert_equal [[:block, G, [S]]], records(sent(n).first[4])
    join('group' => G, 'sources' => [S], 'exclude' => true, 'hosts' => ['10.1.0.21'])
    assert_equal [[:to_ex, G, [S]]], records(sent.last[4])
  end

  # A General Query from the router: each host answers within its Max
  # Resp Time with its current state (RFC 9776 5.2).
  def test_a_general_query_is_answered
    hosts
    join('group' => G)
    @clock.advance(5)
    runner(@sim.tick)
    n = io.sent.size
    assert_empty @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 3, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    due = @sim.next_due
    assert_operator due - @clock.now, :<=, 10.0
    @clock.advance(due - @clock.now)
    runner(@sim.tick)
    assert_equal [[:is_ex, G, []]], records(sent(n).first[4])
    assert_equal 1, @sim.igmp_hosts[:received]['v3 query']
  end

  # A v2 General Query moves the hosts to v2 (7.2.1): then a join is a
  # v2 Report to the group.
  def test_a_v2_query_moves_hosts_to_v2
    hosts
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    assert_equal 2, @sim.igmp_hosts[:hosts].first[:compatibility]
    e = @sim.events_since({})[:events].last
    assert_equal ["igmp", "host #{H}: host compatibility v3 -> v2"], e.values_at(:kind, :message)
    assert_equal({ host: H, event: 'compatibility', from: 3, to: 2 }, e[:data])
    join('group' => G)
    src, dst, _, _, m = sent.last
    assert_equal [H, G, IGMP::Report, 2], [src, dst, m.class, m.version]
  end

  # What a host drops it does not take: a General Query to 224.0.0.2
  # (9.1); a packet of a host of its own is not heard.
  def test_receive_drops_what_a_host_drops
    hosts
    q = IGMP::Query.new(version: 2, max_resp: 10.0)
    assert_empty @sim.receive_igmp('e0', ip(q, src: R, dst: '224.0.0.2'))
    assert_equal 3, @sim.igmp_hosts[:hosts].first[:compatibility]
    assert_equal 1, @sim.igmp_hosts[:received][:dropped]
    assert_empty @sim.receive_igmp('e0', ip(q, src: H, dst: '224.0.0.1'))
    assert_equal 3, @sim.igmp_hosts[:hosts].first[:compatibility]
    assert_empty @sim.receive_igmp('e1', ip(q, src: R, dst: '224.0.0.1')), 'no host on e1'
  end

  # One packet as given: to where its type goes by default; TTL and the
  # Router Alert as asked; octets as they are.
  def test_send
    a = @sim.act('igmp_send', 'interface' => 'e0', 'from' => H,
                              'message' => { 'type' => 'report', 'version' => 2, 'group' => G })
    assert_equal [1, H, G, 1, true, 'v2 report'], a.values_at(:sent, :from, :to, :ttl, :router_alert, :type)
    assert_equal [H, G, 1, true], sent.last.first(4)
    @sim.act('igmp_send', 'interface' => 'e0', 'from' => H, 'ttl' => 2, 'router_alert' => false,
                          'message' => { 'type' => 'leave', 'group' => G })
    assert_equal [H, '224.0.0.2', 2, false], sent.last.first(4)
    hex = IGMP::V3Report.new(records: [{ type: :to_ex, group: G }], checksum: 0x1234).encode.unpack1('H*')
    a = @sim.act('igmp_send', 'interface' => 'e0', 'from' => '0.0.0.0', 'octets' => hex)
    assert_equal ['0.0.0.0', '224.0.0.22'], [a[:from], a[:to]]
    assert_equal hex, io.sent.last.byteslice(24..).unpack1('H*'), 'as given, its checksum wrong'
    @sim.act('igmp_send', 'interface' => 'e0', 'from' => H, 'to' => '224.0.0.1',
                          'message' => { 'type' => 'report', 'version' => 3, 'records' => [{ 'type' => 'to_ex', 'group' => G, 'aux' => '00000000' }] })
    assert_equal [[:to_ex, G, []]], records(sent.last[4])
    assert_equal "\x00".b * 4, sent.last[4].records.first.aux
  end

  # A catalog entry as the catalog builds it; the answer is what the RFCs
  # expect of the receiver.
  def test_fault
    a = @sim.act('igmp_fault', 'case' => 'zero_source', 'interface' => 'e0', 'from' => H)
    assert_equal [:zero_source, :accept, :router, '0.0.0.0', '224.0.0.22'], a.values_at(:finding, :action, :receiver, :from, :to)
    assert_equal IGMP::Fault.packet(:zero_source, peer: H, receiver: H), io.sent.last
    a = @sim.act('igmp_fault', 'case' => 'no_router_alert', 'interface' => 'e0', 'from' => H)
    assert_equal :discard, a[:escalate]
    assert_equal false, sent.last[3]
    assert_equal :host, @sim.act('igmp_fault', 'case' => 'query_without_router_alert', 'interface' => 'e0', 'from' => H)[:receiver]
    assert_equal 1, @sim.igmp_hosts[:sent]['fault zero_source']
  end

  # Stopping the hosts: each leaves its groups at once, the socket
  # closes; the Runner's stop does the same.
  def test_stop
    hosts(2)
    join('group' => G)
    n = io.sent.size
    assert_equal({ stopped: { igmp: 2 } }, @sim.act('stop', 'igmp' => true))
    assert_equal [[[:to_in, G, []]]] * 2, sent(n).map { records(_1[4]) }
    assert_true io.closed
    assert_empty @sim.igmp_hosts[:hosts]
    assert_nil @sim.status[:igmp]
    assert_nil @sim.next_due
    hosts
    join('group' => G)
    @sim.stop
    assert_true io.closed
  end

  # A Leave that cannot be sent, an interface gone down, stops neither
  # the other hosts' Leaves nor the sockets' close: each host is gone,
  # and an event says which Leave was not sent.
  def test_stop_when_a_send_fails
    hosts(2)
    @sim.act('igmp_hosts', 'interface' => 'e1', 'address' => '10.2.0.20')
    join('group' => G)
    e0, e1 = @igmp_ios
    n = e1.sent.size
    e0.fail = Errno::ENETDOWN.new('sendto')
    assert_nothing_raised { assert_equal({ stopped: { igmp: 3 } }, @sim.act('stop', 'igmp' => true)) }
    assert_equal 1, e1.sent.size - n, 'the host on e1 left'
    assert_equal [true, true], [e0.closed, e1.closed]
    assert_empty @sim.igmp_hosts[:hosts]
    assert_nil @sim.next_due
    notes = @sim.events_since({})[:events].select { _1.dig(:data, :event) == 'leave_not_sent' }.map { _1[:message] }
    assert_equal ["host #{H}: its leave of #{G} not sent: Network is down - sendto",
                  "host 10.1.0.21: its leave of #{G} not sent: Network is down - sendto"], notes
    hosts
    join('group' => G)
    @igmp_ios.last.fail = IOError.new('closed stream')
    assert_nothing_raised { @sim.stop }
    assert_true @igmp_ios.last.closed
  end

  # A v1 or v2 Report one host sends, the others on its interface hear,
  # as on the LAN (RFC 2236 3): the first to answer a Query suppresses
  # the others' Reports, and the one suppressed reported last no more,
  # so its leave sends no Leave. A v3 host is never suppressed (RFC 9776
  # 7.2.2): test_join_any_source sends every retransmission.
  def test_legacy_reports_heard_by_the_other_hosts
    hosts(2)
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    join('group' => G)
    assert_equal [[H, G], ['10.1.0.21', G]], sent.map { _1.first(2) }, 'each joins with a Report at once'
    run_for(10.0)
    assert_equal ['10.1.0.21'], sent(2).map(&:first), "one retransmission: #{H}'s was suppressed"
    n = io.sent.size
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    run_for(10.0)
    assert_equal 1, io.sent.size - n, 'one answer to the Query, the other suppressed'
    last = sent(n).first[0]
    other = ([H, '10.1.0.21'] - [last]).first
    n = io.sent.size
    join('group' => G, 'leave' => true, 'hosts' => [other])
    assert_equal 0, io.sent.size - n, 'not the last to report: no Leave'
    join('group' => G, 'leave' => true, 'hosts' => [last])
    assert_equal [[last, '224.0.0.2', IGMP::Leave]], sent(n).map { [_1[0], _1[1], _1[4].class] }
  end

  # A Report the socket did not send was heard by no one: the other
  # hosts keep their answers to the Query, and the querier hears one.
  def test_a_report_not_sent_suppresses_nothing
    hosts(2)
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    join('group' => G)
    run_for(10.0)
    n = io.sent.size
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    first = @sim.next_due
    @clock.advance(first - @clock.now)
    io.fail_once = Errno::ENETDOWN.new('sendto')
    assert_raise(Errno::ENETDOWN) { runner(@sim.tick) }
    assert_equal n, io.sent.size
    run_for(10.0)
    assert_equal 1, io.sent.size - n, "the other host's answer, kept"
  end

  # Two answers due in one tick, the first not sent: the second is still
  # sent, and the error still reaches the Runner, which logs it.
  def test_a_send_failed_in_a_tick_sends_the_rest
    hosts(2)
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    join('group' => G)
    run_for(10.0)
    n = io.sent.size
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 2, max_resp: 10.0), src: R, dst: '224.0.0.1'))
    @clock.advance(10.0)
    io.fail_once = Errno::ENETDOWN.new('sendto')
    assert_raise(Errno::ENETDOWN) { runner(@sim.tick) }
    assert_equal 1, io.sent.size - n, "the second host's answer"
    run_for(10.0)
    assert_equal 1, io.sent.size - n
  end

  # IGMP goes to its interface's socket, PIM to the neighbor's.
  # ---- POST /api/igmp/behave (IGMP::Behaviour)

  def behave(body) = @sim.act('igmp_behave', body)

  def behaviours = @sim.igmp_hosts[:behaviours]

  # A host script changes the hosts given, until it stops: old_host's
  # hosts speak v2, then v3 again.
  def test_behave_host_script
    hosts(2)
    answer = behave('name' => 'old_host', 'hosts' => [H])
    assert_equal({ behaviour: :old_host, description: 'a host speaks v2', rfc: 'RFC 9776 7.3.2, 8.13', hosts: 1 },
                 answer.except(:expect))
    assert_equal [2, 3], @sim.igmp_hosts[:hosts].map { _1[:compatibility] }
    assert_equal [{ name: :old_host, hosts: [H] }], behaviours
    assert_raise(Sim::Busy) { behave('name' => 'old_host') }
    join('group' => G, 'hosts' => [H])
    assert_equal [IGMP::Report, 2, G], [sent.last[4].class, sent.last[4].version, sent.last[1]]
    assert_equal({ stopped: :old_host }, behave('name' => 'old_host', 'stop' => true))
    assert_equal [3, 3], @sim.igmp_hosts[:hosts].map { _1[:compatibility] }
    assert_empty behaviours
    e = @sim.events_since({})[:events].select { _1[:data].is_a?(Hash) && _1[:data][:event] == 'behave' }
    assert_equal [%w[old_host start], %w[old_host stop]], e.map { _1[:data].values_at(:name, :state).map(&:to_s) }
  end

  # silent_leave: the group gone from the host, and not a packet sent.
  def test_behave_silent_leave
    hosts
    join('group' => G)
    run_for(5)
    n = io.sent.size
    behave('name' => 'silent_leave', 'group' => G)
    run_for(300)
    assert_equal n, io.sent.size
    assert_empty @sim.igmp_hosts[:hosts].first[:groups]
    assert_empty behaviours, 'done once its hosts forgot the group'
  end

  # A router script is a router at its address: it queries, the hosts
  # here hear it and answer, and it hears them and what the wire brings.
  def test_behave_router_script
    hosts
    join('group' => G)
    run_for(5)
    n = io.sent.size
    behave('name' => 'lower_querier', 'interface' => 'e0', 'address' => '10.1.0.2')
    src, dst, ttl, ra, q = sent(n).first
    assert_equal ['10.1.0.2', '224.0.0.1', 1, true, IGMP::Query, :general], [src, dst, ttl, ra, q.class, q.kind]
    run_for(10)
    answer = sent(n).find { _1[0] == H }
    assert_equal [[:is_ex, G, []]], records(answer[4]), "the host here answers the router script's Query"
    assert_equal [{ name: :lower_querier, interface: 'e0', address: '10.1.0.2', querier: true, groups: [G] }], behaviours
    @sim.receive_igmp('e0', ip(IGMP::Query.new(version: 3, max_resp: 10.0), src: '10.1.0.1', dst: '224.0.0.1'))
    assert_false behaviours.first[:querier], 'a lower router heard on the wire'
    assert_equal({ stopped: :lower_querier }, behave('name' => 'lower_querier', 'stop' => true))
    assert_empty behaviours
  end

  # query_storm: a Group-and-Source-Specific Query every period, S set.
  def test_behave_query_storm
    behave('name' => 'query_storm', 'interface' => 'e0', 'address' => '10.1.0.2', 'group' => G,
           'sources' => [S, '10.9.9.8'], 'suppress' => true, 'period' => 0.5)
    run_for(1.0)
    qs = sent.map { _1[4] }
    assert_equal [[G, [S, '10.9.9.8'], true]] * 3, qs.map { [_1.group, _1.sources, _1.s?] }
    assert_equal [G] * 3, sent.map { _1[1] }
  end

  # crowd: count hosts made on interface from address, each joined.
  def test_behave_crowd
    answer = behave('name' => 'crowd', 'interface' => 'e0', 'address' => '10.1.2.1', 'count' => 5, 'group' => G)
    assert_equal 5, answer[:hosts]
    assert_equal %w[10.1.2.1 10.1.2.2 10.1.2.3 10.1.2.4 10.1.2.5], @sim.igmp_hosts[:hosts].map { _1[:address] }
    assert_equal [[[:to_ex, G, []]]] * 5, sent.map { records(_1[4]) }
    assert_empty behaviours, 'the hosts made, the script is done'
    assert_raise(Sim::Busy) { behave('name' => 'crowd', 'interface' => 'e0', 'address' => '10.1.2.5', 'count' => 2, 'group' => G) }
  end

  # churn: changes host by host, period apart, then done.
  def test_behave_churn
    hosts(3)
    behave('name' => 'churn', 'count' => 2, 'changes' => 5, 'period' => 0.1)
    assert_equal [{ name: :churn, hosts: [H, '10.1.0.21', '10.1.0.22'], changes: 1 }], behaviours
    run_for(1.0)
    assert_empty behaviours
    groups = sent.flat_map { _1[4].records.map(&:group) }.uniq.sort
    assert_empty groups - %w[239.100.0.1 239.100.0.2]
  end

  # Stopping IGMP ends the behaviours too: a router script's router
  # stops.
  def test_stop_ends_behaviours
    behave('name' => 'lower_querier', 'interface' => 'e0', 'address' => '10.1.0.2')
    @sim.act('stop', 'igmp' => true)
    assert_empty behaviours
    assert_nil @sim.next_due
  end

  # One address, one member: a router script's address is not a host's
  # nor another router script's, and no host, nor crowd, takes it after.
  def test_behave_one_address_one_member
    behave('name' => 'lower_querier', 'interface' => 'e0', 'address' => '10.1.0.2')
    assert_raise(Sim::Busy) { behave('name' => 'slow_querier', 'interface' => 'e1', 'address' => '10.1.0.2') }
    assert_raise(Sim::Busy) { @sim.act('igmp_hosts', 'interface' => 'e1', 'address' => '10.1.0.1', 'count' => 2) }
    assert_raise(Sim::Busy) { behave('name' => 'crowd', 'interface' => 'e1', 'address' => '10.1.0.2', 'count' => 1, 'group' => G) }
    assert_empty @sim.igmp_hosts[:hosts]
    assert_equal [:lower_querier], behaviours.map { _1[:name] }
  end

  # ssm_v2 takes no host already listening to its group: the script
  # could not report it, nor give it back at its stop.
  def test_behave_ssm_v2_on_a_member
    hosts(2)
    join('group' => '232.1.1.1', 'sources' => [S], 'hosts' => [H])
    assert_raise(Sim::Refused) { behave('name' => 'ssm_v2', 'group' => '232.1.1.1') }
    assert_empty behaviours
    assert_equal [3, 3], @sim.igmp_hosts[:hosts].map { _1[:compatibility] }
  end

  # crowd's first Reports fail to go: its hosts stay, joined, and their
  # retransmissions follow; the script is done all the same, so another
  # crowd can start.
  def test_behave_crowd_when_a_send_fails
    hosts
    io.fail_once = Errno::ENETDOWN.new('veth0')
    assert_raise(Errno::ENETDOWN) do
      behave('name' => 'crowd', 'interface' => 'e0', 'address' => '10.1.2.1', 'count' => 3, 'group' => G)
    end
    assert_empty behaviours
    assert_equal 4, @sim.igmp_hosts[:hosts].size
    run_for(2.0)
    assert_equal %w[10.1.2.1 10.1.2.2 10.1.2.3], sent.map(&:first).uniq.sort
    behave('name' => 'crowd', 'interface' => 'e0', 'address' => '10.1.3.1', 'count' => 1, 'group' => G)
  end

  # One script at a time sets a host's version: old_host, old_v1_host
  # and ssm_v2 take no host another of them holds; on other hosts they
  # run side by side, and each stop gives back its own.
  def test_behave_one_version_script_a_host
    hosts(3)
    behave('name' => 'old_host', 'hosts' => [H])
    e = assert_raise(Sim::Busy) { behave('name' => 'old_v1_host', 'hosts' => [H, '10.1.0.21']) }
    assert_equal "#{H}: its version is old_host's", e.message
    assert_raise(Sim::Busy) { behave('name' => 'ssm_v2', 'group' => '232.1.1.1') }
    behave('name' => 'old_v1_host', 'hosts' => ['10.1.0.21'])
    behave('name' => 'ssm_v2', 'group' => '232.1.1.1', 'hosts' => ['10.1.0.22'])
    assert_equal [2, 1, 2], @sim.igmp_hosts[:hosts].map { _1[:compatibility] }
    behave('name' => 'old_v1_host', 'stop' => true)
    assert_equal [2, 3, 2], @sim.igmp_hosts[:hosts].map { _1[:compatibility] }, "old_host's host keeps v2"
  end

  def test_behave_refusals
    refused = ->(body) { assert_raise(Sim::Refused, body.to_s) { behave(body) }.message }
    assert_match(/unknown behaviour :nonesuch, one of silent_leave/, refused.call('name' => 'nonesuch'))
    assert_equal 'no IGMP host: POST /api/igmp/hosts first', refused.call('name' => 'old_host')
    assert_equal 'lower_querier needs interface and address', refused.call('name' => 'lower_querier')
    assert_equal 'old_host is not running', refused.call('name' => 'old_host', 'stop' => true)
    hosts
    assert_equal "address: #{H} is a host here", refused.call('name' => 'lower_querier', 'interface' => 'e0', 'address' => H)
    assert_equal 'silent_leave needs group', refused.call('name' => 'silent_leave')
    assert_match(/ssm_v2: 239.1.1.1 is not in the SSM range/, refused.call('name' => 'ssm_v2', 'group' => G))
    assert_match(/igmp_behave takes name, stop, hosts/, refused.call('name' => 'old_host', 'nonesuch' => 1))
    assert_match(/period: -1 is not/, refused.call('name' => 'churn', 'period' => -1))
  end

  def test_each_to_its_socket
    @sim.act('neighbor', 'interface' => 'e0', 'address' => '10.1.0.9')
    pim = @pim_ios.last.sent.size
    hosts
    join('group' => G)
    assert_equal 1, io.sent.size
    assert_equal pim, @pim_ios.last.sent.size
  end

  def test_catalog
    c = @sim.catalog[:igmp_faults]
    assert_equal IGMP::Fault.names, c.map { _1[:name] }
    assert_equal({ name: :zero_source, finding: :zero_source, description: 'a v3 Report from 0.0.0.0', action: :accept,
                   rfc: 'RFC 9776 4.2.14, 9.2, 9.3', receiver: :router }, c.find { _1[:name] == :zero_source })
    b = @sim.catalog[:igmp_behaviours]
    assert_equal IGMP::Behaviour.names, b.map { _1[:name] }
    assert_equal({ name: :query_storm, role: :router, description: IGMP::Behaviour.new(:query_storm, address: R, group: G, sources: [S]).description,
                   needs: %i[interface address group sources], takes: %i[suppress period] },
                 b.find { _1[:name] == :query_storm }.except(:expect, :rfc))
    assert_equal({ needs: %i[group], takes: %i[hosts] }, b.find { _1[:name] == :silent_leave }.slice(:needs, :takes))
    assert_equal({ needs: %i[interface address group], takes: %i[count] }, b.find { _1[:name] == :crowd }.slice(:needs, :takes))
  end

  def test_refusals
    refused = ->(action, body) { assert_raise(Sim::Refused, "#{action} #{body}") { @sim.act(action, body) }.message }
    assert_equal 'no IGMP host: POST /api/igmp/hosts first', refused.call('igmp_join', 'group' => G)
    assert_match(/count: 0 is not an integer/, refused.call('igmp_hosts', 'interface' => 'e0', 'address' => H, 'count' => 0))
    hosts
    assert_raise(Sim::Busy) { hosts }
    assert_equal 'group: 10.1.1.1 is not a multicast address', refused.call('igmp_join', 'group' => '10.1.1.1')
    assert_match(/224.0.0.1 is always received/, refused.call('igmp_join', 'group' => '224.0.0.1'))
    assert_equal 'leave takes no sources and no exclude', refused.call('igmp_join', 'group' => G, 'leave' => true, 'sources' => [S])
    assert_equal 'hosts: 10.1.0.99 is not a host', refused.call('igmp_join', 'group' => G, 'hosts' => ['10.1.0.99'])
    assert_equal 'sources[1]: "x" is not an IPv4 address', refused.call('igmp_join', 'group' => G, 'sources' => [S, 'x'])
    assert_equal 'sources: give a list of addresses', refused.call('igmp_join', 'group' => G, 'sources' => S)
    send = { 'interface' => 'e0', 'from' => H }
    assert_equal 'igmp_send takes one of message or octets; got none', refused.call('igmp_send', send)
    assert_match(/to: 10.1.0.1 is not a multicast address/,
                 refused.call('igmp_send', send.merge('to' => R, 'message' => { 'type' => 'leave', 'group' => G })))
    assert_equal 'from is required', refused.call('igmp_send', 'interface' => 'e0', 'octets' => '1100')
    assert_match(/case "nonesuch": one of bad_checksum/, refused.call('igmp_fault', 'case' => 'nonesuch', 'interface' => 'e0', 'from' => H))
    assert_match(/igmp_fault takes case, interface, from; not to/,
                 refused.call('igmp_fault', 'case' => 'zero_source', 'interface' => 'e0', 'from' => H, 'to' => R))
  end
end
