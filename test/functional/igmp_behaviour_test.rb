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
require 'igmp'

# Each IGMP::Behaviour against an IGMP::Router on one LAN in memory, every
# message encoded and parsed on the way: what routescope
# docs/design/igmp.md's table expects of the router, with RFC 9776's
# defaults: a Robustness of 2, a Query Interval of 125 s and a Query
# Response Interval of 10 s, so a Group Membership Interval of 270 s
# (8.4), an Older Host Present Interval of 260 s (8.13) and an Other
# Querier Present Interval of 255 s (8.5).
#
# The router under test is 10.0.0.2, so a router script at 10.0.0.1 is
# lower; its hosts are 10.0.0.20 up.
class IgmpBehaviour_FunctionalTest < Test::Unit::TestCase
  include IGMP

  G = '239.1.1.1'
  S1 = '10.9.9.1'
  S2 = '10.9.9.2'
  ME = '10.0.0.2'
  LOWER = '10.0.0.1'

  # The LAN: each Send reaches the others as on a wire. Queries reach
  # everyone; v3 Reports and Leaves the routers; v1 and v2 Reports
  # everyone, since they go to the group. log holds every message sent,
  # news what the router under test said beside its Sends.
  class Lan
    include IGMP

    attr_reader :router, :hosts, :now, :log, :news

    def initialize(router, hosts)
      @router = router
      @hosts = hosts
      @behaviours = []
      @now = 0.0
      @log = []
      @news = []
      deliver(router.address, router.start(@now))
    end

    def behave(b)
      @behaviours << b
      b.hosts.each { @hosts << _1 unless @hosts.include?(_1) }
      acts(b.start(@now))
      b
    end

    def stop(b)
      acts(b.stop(@now))
      @behaviours.delete(b)
    end

    def acts(list) = list.each { deliver(_1.address, _1.actions) }

    def routers = [@router, *@behaviours.select { _1.role == :router }]

    def deliver(src, actions)
      @news.concat(actions.reject { _1.is_a?(Send) }.map { [@now, _1] }) if src == @router.address
      actions.grep(Send).each do |s|
        m = Message.new(s.message.encode)
        @log << [@now, src, m]
        @hosts.each do |h|
          next if h.address == src || !(m.is_a?(Query) || m.is_a?(Report))

          deliver(h.address, h.receive(m, src: src, now: @now))
        end
        deliver(ME, @router.receive(m, src: src, now: @now)) unless src == ME
        @behaviours.each { acts(_1.receive(m, src: src, now: @now)) unless _1.role == :host }
      end
    end

    def run_until(time)
      loop do
        members = [@router, *@hosts, *@behaviours]
        t = members.filter_map(&:next_due).min
        break if t.nil? || t > time

        @now = t
        deliver(ME, @router.tick(t)) if @router.next_due && @router.next_due <= t
        @hosts.each { |h| deliver(h.address, h.tick(t)) if h.next_due && h.next_due <= t }
        @behaviours.each { |b| acts(b.tick(t)) if b.next_due && b.next_due <= t }
      end
      @now = time
    end

    # The last time src sent a message that matches.
    def last(src, &match) = @log.reverse.find { |_, s, m| s == src && match.call(m) }&.first

    def sent(src, after:, &match) = @log.select { |t, s, m| s == src && t > after && match.call(m) }
  end

  def host(n, version: 3) = Host.new(address: "10.0.0.#{20 + n}", random: Random.new(n + 1), version: version)

  def lan(*hosts, router: Router.new(address: ME)) = Lan.new(router, hosts)

  def report?(m) = m.is_a?(Report) || m.is_a?(V3Report)

  def general?(m) = m.is_a?(Query) && m.kind == :general

  # silent_leave: the group goes one Group Membership Interval, 270 s,
  # after the host's last Report, not before.
  def test_silent_leave
    a = host(0)
    net = lan(a)
    net.deliver(a.address, a.listen(G, :exclude, [], now: 0.0))
    net.run_until(5.0)
    net.behave(Behaviour.new(:silent_leave, hosts: [a], group: G))
    last = net.last(a.address) { report?(_1) }
    net.run_until(last + 269.0)
    assert_not_nil net.router.group(G)
    net.run_until(last + 271.0)
    assert_nil net.router.group(G)
    assert_equal 270, net.router.timers.group_membership_interval
  end

  # old_host: a v2 Report puts the group in v2 mode; 260 s after the
  # last one it is v3 again.
  def test_old_host
    a = host(0)
    net = lan(a)
    net.deliver(a.address, a.listen(G, :exclude, [], now: 0.0))
    net.run_until(5.0)
    net.behave(Behaviour.new(:old_host, hosts: [a]))
    net.run_until(60.0)
    assert_equal 2, net.router.group(G).compatibility, 'its answer to the startup Query, v2'
    a.speak(3, now: 60.0)
    last = net.last(a.address) { _1.is_a?(Report) && _1.version == 2 }
    net.run_until(last + 259.0)
    assert_equal 2, net.router.group(G).compatibility, '259 s after the last v2 Report'
    net.run_until(last + 261.0)
    assert_equal 3, net.router.group(G).compatibility, '261 s after'
  end

  # ssm_v2: a v2 Report for an SSM group makes no group (RFC 4604 3.5).
  def test_ssm_v2
    a = host(0)
    net = lan(a)
    net.behave(Behaviour.new(:ssm_v2, hosts: [a], group: '232.1.1.1'))
    net.run_until(100.0)
    assert_operator net.sent(a.address, after: -1) { _1.is_a?(Report) && _1.group == '232.1.1.1' }.size, :>=, 2
    assert_nil net.router.group('232.1.1.1')
  end

  # lower_querier: it is querier, and the router sends no General Query
  # until 255 s after its last; then it queries again at once.
  def test_lower_querier
    net = lan(host(0))
    net.run_until(10.0)
    b = net.behave(Behaviour.new(:lower_querier, address: LOWER))
    assert_false net.router.querier?
    net.run_until(400.0)
    assert_empty net.sent(ME, after: 10.0) { general?(_1) }
    net.stop(b)
    last = net.last(LOWER) { general?(_1) }
    net.run_until(last + 254.0)
    assert_false net.router.querier?
    net.run_until(last + 256.0)
    assert_true net.router.querier?
    assert_in_delta last + 255.0, net.sent(ME, after: last) { general?(_1) }.first[0], 1e-6
  end

  # old_querier: from a lower address its v2 Query makes it querier; a
  # warning, at most one a minute; the router stays v3, and queries v3
  # once the v2 querier is gone.
  def test_old_querier
    net = lan(host(0))
    net.run_until(10.0)
    b = net.behave(Behaviour.new(:old_querier, address: LOWER))
    net.run_until(500.0)
    assert_false net.router.querier?
    warnings = net.news.map(&:last).grep(Querier::VersionWarning)
    assert_operator warnings.size, :>=, 3
    assert_true warnings.each_cons(2).none? { |x, y| net.news.find { _1[1].equal?(y) }[0] - net.news.find { _1[1].equal?(x) }[0] < 60 }
    assert_equal 3, net.router.version
    net.stop(b)
    net.run_until(net.last(LOWER) { general?(_1) } + 256.0)
    q = net.sent(ME, after: 10.0) { general?(_1) }.first
    assert_equal 3, q[2].version
  end

  # query_storm: with S clear the listed sources fall to the Last Member
  # Query Time, 2 s, and the one no host reports goes; with S set no
  # timer changes, and it stays.
  def test_query_storm
    [[false, false], [true, true]].each do |suppress, kept|
      a = host(0)
      b = host(1)
      net = lan(a, b)
      net.deliver(a.address, a.listen(G, :include, [S1], now: 0.0))
      net.deliver(b.address, b.listen(G, :include, [S2], now: 0.0))
      net.run_until(20.0)
      b.forget(G)
      storm = net.behave(Behaviour.new(:query_storm, address: '10.0.0.9', group: G, sources: [S1, S2],
                                                     suppress: suppress))
      net.run_until(30.0)
      net.stop(storm)
      assert_true net.router.include?(G, S1), "S #{suppress}: the source a host reports"
      assert_equal kept, net.router.include?(G, S2), "S #{suppress}: the source no host reports"
    end
  end

  # slow_querier: its QRV and QQI adopted: a Group Membership Interval of
  # 3 x 60 + 2 x 10 = 200 s, an Other Querier Present Interval of
  # 3 x 60 + 5 = 185 s, a Last Member Query Time of 1 x 3 = 3 s; a later
  # Query with a QQIC of 0 brings the Query Interval back to 125 s.
  def test_slow_querier
    a = host(0)
    net = lan(a)
    net.run_until(10.0)
    net.behave(Behaviour.new(:slow_querier, address: LOWER))
    t = net.router.timers
    assert_equal [3, 60, 200, 185, 3.0],
                 [t.robustness, t.query_interval, t.group_membership_interval, t.other_querier_present_interval,
                  t.last_member_query_time]
    net.deliver(a.address, a.listen(G, :exclude, [], now: 10.0))
    net.run_until(12.0)
    a.forget(G)
    last = net.last(a.address) { report?(_1) }
    net.run_until(last + 199.0)
    assert_not_nil net.router.group(G)
    net.run_until(last + 201.0)
    assert_nil net.router.group(G), '200 s'
    net.deliver(LOWER, [Send.new(Query.new(version: 3, max_resp: 10.0, qrv: 3, qqic: 0), Message::ALL_SYSTEMS)])
    assert_equal 125, net.router.timers.query_interval
  end

  # old_v1_host: v1 mode, in which a Leave is ignored (Table 12); 260 s
  # after the last v1 Report, the group leaves v1 mode.
  def test_old_v1_host
    a = host(0)
    b = host(1, version: 2)
    net = lan(a, b)
    net.behave(Behaviour.new(:old_v1_host, hosts: [a]))
    net.deliver(a.address, a.listen(G, :exclude, [], now: 0.0))
    net.deliver(b.address, b.listen(G, :exclude, [], now: 0.0))
    net.run_until(20.0)
    assert_equal 1, net.router.group(G).compatibility
    net.deliver(b.address, [Send.new(Leave.new(group: G), Message::ALL_ROUTERS)])
    net.run_until(22.0)
    assert_empty net.sent(ME, after: 20.0) { _1.is_a?(Query) && _1.group == G }, 'the Leave ignored'
    a.speak(3, now: 22.0)
    net.run_until(600.0)
    last = net.last(a.address) { _1.is_a?(Report) && _1.version == 1 }
    assert_operator net.news.find { |t, n| n.is_a?(Group::CompatibilityChange) && n.from == 1 }[0], :>=, last + 260.0
    assert_not_equal 1, net.router.group(G).compatibility
  end

  # churn: fast or slow, the same changes leave the same state, which is
  # what the hosts want; and the router's membership news, replayed,
  # give its state, so every change reached PIM.
  def test_churn
    states = [0.05, 20.0].map do |period|
      hosts = Array.new(5) { host(_1) }
      net = lan(*hosts)
      b = net.behave(Behaviour.new(:churn, hosts: hosts, count: 6, changes: 60, period: period, random: Random.new(3)))
      net.run_until(60 * period + 600.0)
      assert_nil b.next_due
      wanted = hosts.flat_map { _1.state.keys }.uniq.sort
      have = net.router.groups.keys.sort
      assert_equal wanted, have, "period #{period}"
      replay = {}
      net.news.map(&:last).grep(Group::MembershipChange).each { |c| c.to ? replay[c.group] = c.to : replay.delete(c.group) }
      assert_equal have, replay.keys.sort, "period #{period}: the news replayed"
      have
    end
    assert_equal states[0], states[1]
  end

  # crowd: a thousand hosts each answer the startup Query within its Max
  # Resp Time; the table holds the group, and the time is recorded.
  def test_crowd
    net = lan
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    b = net.behave(Behaviour.new(:crowd, address: '10.0.1.1', count: 1000, group: G, random: Random.new(1)))
    net.run_until(60.0)
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    q = net.sent(ME, after: 1.0) { general?(_1) }.first[0]
    answers = b.hosts.map { |h| net.sent(h.address, after: q) { report?(_1) }.first&.first }
    assert_equal 1000, answers.compact.size
    span = answers.max - q
    assert_operator span, :<=, 10.0
    assert_not_nil net.router.group(G)
    puts "\ncrowd: 1000 hosts answered the Query at #{q} s within #{span.round(2)} s; #{took.round(2)} s to run"
  end
end
