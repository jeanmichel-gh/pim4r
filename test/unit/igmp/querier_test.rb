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
require 'igmp/querier'

# RFC 9776 6.6.2, 4.1.6, 4.1.7, 7.3.1 and 8 for the querier side.
class IgmpQuerier_Test < Test::Unit::TestCase
  include IGMP

  def querier(**opts)
    q = Querier.new(address: '10.0.0.2', **opts)
    q.start(0.0)
    q
  end

  def general(version: 3, **fields) = Query.new(version: version, **fields)
  def sends(actions) = actions.grep(Send)

  # 8.6, 8.7: two General Queries a quarter of the interval apart, then
  # one every Query Interval, to 224.0.0.1.
  def test_startup
    q = Querier.new(address: '10.0.0.2')
    a = q.start(0.0)
    assert_equal Querier::QuerierChange.new(nil, '10.0.0.2'), a.first
    s = sends(a).first
    assert_equal ['224.0.0.1', :general, 3, 2, 125, 10.0], [s.dst, s.message.kind, s.message.version, s.message.qrv,
                                                            s.message.qqi, s.message.max_resp]
    assert_equal 31.25, q.next_due
    assert_equal 1, sends(q.tick(31.25)).size
    assert_equal 156.25, q.next_due
    assert_equal 1, sends(q.tick(156.25)).size
    assert_equal 281.25, q.next_due
  end

  # 7.3.1: configured v2, 8-octet Queries with a plain Max Response Time.
  def test_v2_general_query
    m = sends(Querier.new(address: '10.0.0.2', version: 2).start(0.0)).first.message
    assert_equal '11640000', m.to_shex[0, 4] + m.to_shex[8, 4]
    assert_equal 8, m.encode.bytesize
  end

  # 6.6.2: a General Query from a lower address takes the role; this
  # router stops its General Queries and takes the role back 255 s after
  # the last one.
  def test_lower_general_query
    q = querier
    a = q.receive(general, src: '10.0.0.1', now: 40.0)
    assert_equal [Querier::QuerierChange.new('10.0.0.2', '10.0.0.1')], a
    assert_false q.querier?
    assert_nil q.general_at
    assert_equal 295.0, q.next_due
    q.receive(general, src: '10.0.0.1', now: 165.0)
    assert_equal 420.0, q.next_due
    a = q.tick(420.0)
    assert_equal Querier::QuerierChange.new('10.0.0.1', '10.0.0.2'), a.first
    assert_equal 1, sends(a).size
    assert_true q.querier?
    assert_equal 545.0, q.next_due
  end

  # Only a General Query moves the role (6.6.2), whatever its S flag
  # (4.1.5); one from a higher address does not.
  def test_what_does_not_move_the_role
    q = querier
    assert_empty q.receive(general(group: '239.1.1.1'), src: '10.0.0.1', now: 1.0)
    assert_empty q.receive(general(group: '239.1.1.1', sources: ['10.9.9.9']), src: '10.0.0.1', now: 1.0)
    assert_empty q.receive(general, src: '10.0.0.3', now: 1.0)
    assert_true q.querier?
    q.receive(general(s: true), src: '10.0.0.1', now: 2.0)
    assert_false q.querier?
  end

  # Of two lower routers the lower is querier, and the next takes over
  # when it goes quiet, while this router stays silent. When both have
  # gone, this one queries at once, at the Query Interval it adopted
  # (4.1.7): 60 s from 10.0.0.1, whose Other Querier Present Interval is
  # then 2 x 60 + 5 = 125 s.
  def test_two_lower_routers
    q = querier
    q.receive(general, src: '10.0.0.1', now: 1.0)
    q.receive(general, src: '10.0.0.0', now: 2.0)
    assert_equal '10.0.0.0', q.querier
    q.receive(general(qqi: 60), src: '10.0.0.1', now: 200.0)
    assert_equal '10.0.0.0', q.querier
    a = q.tick(257.0)
    assert_equal [Querier::QuerierChange.new('10.0.0.0', '10.0.0.1')], a
    assert_false q.querier?
    assert_nil q.general_at
    assert_equal 325.0, q.next_due
    a = q.tick(325.0)
    assert_equal Querier::QuerierChange.new('10.0.0.1', '10.0.0.2'), a.first
    assert_equal [[3, '224.0.0.1']], sends(a).map { [_1.message.version, _1.dst] }
    assert_equal 60, sends(a).first.message.qqi
    assert_true q.querier?
    assert_equal 385.0, q.next_due
  end

  # 4.1.6, 4.1.7, 8.4, 8.5, 8.9, 8.10 (igmp.md's slow_querier): a lower
  # router's QRV 3 and QQI 60 are adopted; GMI 200 s, the Other Querier
  # Present Interval 185 s, LMQT 3 s.
  def test_adopts_qrv_and_qqi
    q = querier
    a = q.receive(general(qrv: 3, qqi: 60), src: '10.0.0.1', now: 10.0)
    assert_include a, Querier::TimersChange.new(3, 60)
    t = q.timers
    assert_equal [200.0, 185.0, 3.0], [t.group_membership_interval, t.other_querier_present_interval,
                                      t.last_member_query_time]
    assert_equal 195.0, q.next_due
  end

  # A zero QRV brings back the configured robustness, a zero QQI the
  # default Query Interval, never the last ones adopted.
  def test_zero_qrv_and_qqi
    q = querier(timers: Timers.new(robustness: 4, query_interval: 100))
    q.receive(general(qrv: 3, qqi: 60), src: '10.0.0.1', now: 10.0)
    q.receive(general(qrv: 0, qqi: 0), src: '10.0.0.1', now: 20.0)
    assert_equal [4, 125], [q.timers.robustness, q.timers.query_interval]
  end

  # 4.1.7: the querier itself does not adopt a QQI; 4.1.6: every router
  # adopts the QRV.
  def test_the_querier_keeps_its_interval
    q = querier
    q.receive(general(group: '239.1.1.1', qrv: 3, qqi: 60), src: '10.0.0.3', now: 10.0)
    assert_equal [3, 125], [q.timers.robustness, q.timers.query_interval]
    assert_true q.querier?
  end

  # 7.3.1 (igmp.md's old_querier): configured v3, a lower v2 General
  # Query warns, rate-limited; it takes the role, this router sends no
  # General Query, and v3 Queries resume when its timer runs out.
  def test_old_querier
    q = querier
    a = q.receive(general(version: 2), src: '10.0.0.1', now: 10.0)
    assert_equal [Querier::VersionWarning.new('10.0.0.1', 2, 3), Querier::QuerierChange.new('10.0.0.2', '10.0.0.1')], a
    assert_empty q.receive(general(version: 2), src: '10.0.0.1', now: 50.0).grep(Querier::VersionWarning)
    assert_equal 1, q.receive(general(version: 2), src: '10.0.0.1', now: 71.0).grep(Querier::VersionWarning).size
    assert_equal 3, q.version
    assert_nil q.general_at
    a = q.tick(q.next_due)
    assert_equal 3, sends(a).first.message.version
  end

  # From a higher address the v2 Query warns and changes nothing else.
  def test_old_querier_higher
    q = querier
    a = q.receive(general(version: 2), src: '10.0.0.3', now: 10.0)
    assert_equal [Querier::VersionWarning.new('10.0.0.3', 2, 3)], a
    assert_true q.querier?
  end

  # 7.3.1: a v1 Query warns; a v2 Group Specific Query does not.
  def test_which_queries_warn
    assert_equal 1, querier.receive(general(version: 1), src: '10.0.0.3', now: 1.0).size
    assert_empty querier.receive(general(version: 2, group: '239.1.1.1'), src: '10.0.0.3', now: 1.0)
    assert_equal [Querier::VersionWarning.new('10.0.0.3', 3, 2)],
                 querier(version: 2).receive(general, src: '10.0.0.3', now: 1.0)
  end

  # Configured v2, a lower v3 General Query (newer_querier) warns and
  # takes the role, and its QRV 4 and QQI 90 are not adopted: a v2
  # router's timers are its own (RFC 2236 2.5 leaves the octets after
  # the Group Address outside v2; the owner, on the review of #38). The
  # Other Querier Present Interval is 3 x 60 + 10 / 2 = 185 s, from them.
  def test_v2_keeps_its_timers
    q = querier(version: 2, timers: Timers.new(robustness: 3, query_interval: 60))
    a = q.receive(general(qrv: 4, qqi: 90), src: '10.0.0.1', now: 10.0)
    assert_equal [Querier::VersionWarning.new('10.0.0.1', 3, 2), Querier::QuerierChange.new('10.0.0.2', '10.0.0.1')], a
    assert_equal [3, 60], [q.timers.robustness, q.timers.query_interval]
    assert_equal 195.0, q.next_due
    assert_empty q.receive(general(qrv: 0, qqi: 0), src: '10.0.0.1', now: 20.0).grep(Querier::TimersChange)
    assert_equal [3, 60], [q.timers.robustness, q.timers.query_interval]
  end

  def test_stop
    q = querier
    assert_equal [Querier::QuerierChange.new('10.0.0.2', nil)], q.stop(1.0)
    assert_nil q.next_due
    assert_raise(ArgumentError) { q.receive(general, src: '10.0.0.1', now: 2.0) }
  end

  def test_version_refused
    assert_raise(ArgumentError) { Querier.new(address: '10.0.0.2', version: 1) }
  end
end
