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
require 'igmp/router'

# One interface's IGMP router side: what it does with each message, and
# the three predicates PIM asks.
class IgmpRouter_Test < Test::Unit::TestCase
  include IGMP

  G = '239.1.1.1'

  def router(**opts)
    r = Router.new(address: '10.0.0.2', **opts)
    r.start(0.0)
    r
  end

  def v3(*records) = V3Report.new(records: records)
  def sends(actions) = actions.grep(Send)

  def test_v3_report_and_predicates
    r = router
    a = r.receive(v3({ type: :to_ex, group: G, sources: ['10.9.9.9'] },
                     { type: :allow, group: '232.1.1.1', sources: ['10.9.9.8'] }), src: '10.0.0.9', now: 1.0)
    assert_equal 2, a.grep(Group::MembershipChange).size
    assert_true r.include_all?(G)
    assert_true r.exclude?(G, '10.9.9.9')
    assert_false r.include_all?('232.1.1.1')
    assert_true r.include?('232.1.1.1', '10.9.9.8')
    assert_false r.include?('239.9.9.9', '10.9.9.8')
    assert_equal [G, '232.1.1.1'].sort, r.groups.keys.sort
  end

  # Unknown record types are skipped (4.2.13); the others processed.
  def test_unknown_record
    r = router
    r.receive(v3({ type: 9, group: G }, { type: :is_ex, group: '239.2.2.2' }), src: '10.0.0.9', now: 1.0)
    assert_equal ['239.2.2.2'], r.groups.keys
  end

  # The SSM range is RFC 4604's 232/8 unless given.
  def test_ssm_range
    r = router
    assert_empty r.receive(Report.new(version: 2, group: '232.1.1.1'), src: '10.0.0.9', now: 1.0)
    assert_empty r.groups
    r = router(ssm: ['239.0.0.0/8'])
    assert_true r.ssm?(G)
    assert_false r.ssm?('232.1.1.1')
  end

  def test_older_reports_and_leave
    r = router
    r.receive(Report.new(version: 1, group: G), src: '10.0.0.9', now: 1.0)
    assert_equal 1, r.group(G).compatibility
    r = router
    r.receive(Report.new(version: 2, group: G), src: '10.0.0.9', now: 1.0)
    assert_equal 2, r.group(G).compatibility
    assert_equal [[G, G]], sends(r.receive(Leave.new(group: G), src: '10.0.0.9', now: 2.0)).map { [_1.message.group, _1.dst] }
  end

  # RFC 2236 3: a Leave for a group with no state is ignored; so is one
  # heard while another router is querier.
  def test_leave_ignored
    r = router
    assert_empty r.receive(Leave.new(group: G), src: '10.0.0.9', now: 1.0)
    assert_empty r.groups
    r.receive(Query.new(version: 3), src: '10.0.0.1', now: 1.0)
    r.receive(Report.new(version: 2, group: G), src: '10.0.0.9', now: 2.0)
    assert_empty sends(r.receive(Leave.new(group: G), src: '10.0.0.9', now: 3.0))
    assert_equal 272.0, r.group(G).group_timer
  end

  # igmp.md's test: a router that is not the querier hears specific
  # Queries after a Query set QRV 3 and QQI 60. With S clear the timers
  # fall to an LMQT of 3 s; with S set they stay; GMI is 200 s.
  def test_specific_queries_heard_after_adoption
    r = router
    r.receive(Query.new(version: 3, qrv: 3, qqi: 60), src: '10.0.0.1', now: 0.0)
    r.receive(v3({ type: :is_ex, group: G, sources: [] }, { type: :is_in, group: '239.2.2.2', sources: ['10.9.9.9'] }),
              src: '10.0.0.9', now: 1.0)
    assert_equal 201.0, r.group(G).group_timer
    # The querier's specific Queries carry its QRV and QQI too (4.1.6).
    q = { version: 3, qrv: 3, qqi: 60 }
    r.receive(Query.new(**q, group: G, s: true), src: '10.0.0.1', now: 10.0)
    r.receive(Query.new(**q, group: '239.2.2.2', s: true, sources: ['10.9.9.9']), src: '10.0.0.1', now: 10.0)
    assert_equal 201.0, r.group(G).group_timer
    assert_equal 201.0, r.group('239.2.2.2').sources['10.9.9.9']
    r.receive(Query.new(**q, group: G), src: '10.0.0.1', now: 10.0)
    r.receive(Query.new(**q, group: '239.2.2.2', sources: ['10.9.9.9']), src: '10.0.0.1', now: 10.0)
    assert_equal 13.0, r.group(G).group_timer
    assert_equal 13.0, r.group('239.2.2.2').sources['10.9.9.9']
    # A later QQI of 0 brings back 125 s; a QRV of 0 the robustness of 2.
    r.receive(Query.new(version: 3, qrv: 0, qqi: 0), src: '10.0.0.1', now: 11.0)
    assert_equal 270.0, r.timers.group_membership_interval
  end

  # As querier, a group's Q(G) goes out, and with nobody answering the
  # group goes after LMQT; the predicates follow.
  def test_leave_and_prune
    r = router
    r.receive(v3({ type: :to_ex, group: G }), src: '10.0.0.9', now: 1.0)
    assert_equal 1, sends(r.receive(v3({ type: :to_in, group: G }), src: '10.0.0.9', now: 5.0)).size
    assert_equal 1, sends(r.tick(6.0)).size
    a = r.tick(7.0)
    assert_equal [Group::MembershipChange.new(G, Group::Membership.new(:exclude, [], []), nil)], a
    assert_false r.include_all?(G)
    assert_empty r.groups
  end

  def test_next_due
    r = router
    assert_equal 31.25, r.next_due
    r.receive(v3({ type: :to_ex, group: G }), src: '10.0.0.9', now: 1.0)
    r.receive(v3({ type: :to_in, group: G }), src: '10.0.0.9', now: 2.0)
    assert_equal 3.0, r.next_due
  end

  def test_stop
    r = router
    r.receive(v3({ type: :to_ex, group: G }), src: '10.0.0.9', now: 1.0)
    a = r.stop(2.0)
    assert_include a, Group::MembershipChange.new(G, Group::Membership.new(:exclude, [], []), nil)
    assert_empty r.groups
  end

  # A configured v2 router sends v2 Queries, and its groups' too.
  def test_v2_router
    r = Router.new(address: '10.0.0.2', version: 2)
    assert_equal 2, sends(r.start(0.0)).first.message.version
    r.receive(Report.new(version: 2, group: G), src: '10.0.0.9', now: 1.0)
    assert_equal [2], sends(r.receive(Leave.new(group: G), src: '10.0.0.9', now: 2.0)).map { _1.message.version }
  end

  # The last host to report each group, from any Report (RFC 9776 6.x
  # shows none; routescope's show.igmp_groups does).
  def test_last_reporter
    r = router
    r.receive(v3({ type: :to_ex, group: G }), src: '10.0.0.9', now: 1.0)
    assert_equal '10.0.0.9', r.last_reporter(G)
    r.receive(Report.new(version: 2, group: G), src: '10.0.0.8', now: 2.0)
    assert_equal '10.0.0.8', r.last_reporter(G)
    assert_nil r.last_reporter('239.9.9.9')
  end

  # clear: a group's state dropped, or every group's, and a General
  # Query at once from the querier, so the hosts report again.
  def test_clear
    r = router
    r.receive(v3({ type: :to_ex, group: G }, { type: :to_ex, group: '239.2.2.2' }), src: '10.0.0.9', now: 1.0)
    a = r.clear(now: 2.0, group: G)
    assert_equal [Group::MembershipChange.new(G, Group::Membership.new(:exclude, [], []), nil)],
                 a.grep(Group::MembershipChange)
    assert_equal [[3, :general, '224.0.0.1']], sends(a).map { [_1.message.version, _1.message.kind, _1.dst] }
    assert_equal ['239.2.2.2'], r.groups.keys
    assert_nil r.last_reporter(G)
    assert_equal 1, r.clear(now: 3.0).grep(Group::MembershipChange).size
    assert_empty r.groups
    r.receive(Query.new(version: 3), src: '10.0.0.1', now: 4.0)
    assert_empty sends(r.clear(now: 5.0))
  end
end
