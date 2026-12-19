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
require 'igmp/group'

# RFC 9776 section 6 for one group: each row of Tables 8, 9 and 10 is a
# test, with section 6.5, Table 7 and RFC 7761's predicates, 6.6.3's
# specific Queries, and section 7.3.2's compatibility modes. The
# defaults: GMI 270 s, LMQI 1 s, LMQC 2, LMQT 2 s, Older Host Present
# Interval 260 s.
class IgmpGroup_Test < Test::Unit::TestCase
  include IGMP

  G = '239.1.1.1'

  def group(**opts) = Group.new(G, timers: Timers.new, **opts)

  # INCLUDE (sources), every timer at 270 from time 0.
  def include_state(*sources)
    g = group
    g.record(:is_in, sources, now: 0.0)
    g
  end

  # EXCLUDE (x, y), from time 0: the Group Timer at 270, x at 270, y zero.
  def exclude_state(x, y)
    g = group
    g.record(:is_ex, y, now: 0.0)
    g.record(:allow, x, now: 0.0) unless x.empty?
    g
  end

  def sends(actions) = actions.grep(Send)
  def queries(actions) = sends(actions).map { [_1.message.sources, _1.message.s?] }

  # Table 8, INCLUDE (A), IS_IN (B): INCLUDE (A+B), (B)=GMI.
  def test_table8_include_is_in
    g = include_state('10.0.0.1')
    assert_empty sends(g.record(:is_in, ['10.0.0.2'], now: 10.0))
    assert_equal :include, g.mode
    assert_equal({ '10.0.0.1' => 270.0, '10.0.0.2' => 280.0 }, g.sources)
  end

  # Table 8, INCLUDE (A), IS_EX (B): EXCLUDE (A*B, B-A), (B-A)=0,
  # Delete (A-B), Group Timer=GMI.
  def test_table8_include_is_ex
    g = include_state('10.0.0.1', '10.0.0.2')
    assert_empty sends(g.record(:is_ex, ['10.0.0.2', '10.0.0.3'], now: 10.0))
    assert_equal :exclude, g.mode
    assert_equal({ '10.0.0.2' => 270.0, '10.0.0.3' => nil }, g.sources)
    assert_equal 280.0, g.group_timer
  end

  # Table 8, EXCLUDE (X,Y), IS_IN (A): EXCLUDE (X+A, Y-A), (A)=GMI.
  def test_table8_exclude_is_in
    g = exclude_state(['10.0.0.1'], ['10.0.0.2'])
    assert_empty sends(g.record(:is_in, ['10.0.0.2', '10.0.0.3'], now: 10.0))
    assert_equal({ '10.0.0.1' => 270.0, '10.0.0.2' => 280.0, '10.0.0.3' => 280.0 }, g.sources)
    assert_equal 270.0, g.group_timer
  end

  # Table 8, EXCLUDE (X,Y), IS_EX (A): EXCLUDE (A-Y, Y*A), (A-X-Y)=GMI,
  # Delete (X-A), Delete (Y-A), Group Timer=GMI.
  def test_table8_exclude_is_ex
    g = exclude_state(['10.0.0.1', '10.0.0.2'], ['10.0.0.3', '10.0.0.4'])
    assert_empty sends(g.record(:is_ex, ['10.0.0.1', '10.0.0.3', '10.0.0.5'], now: 10.0))
    assert_equal({ '10.0.0.1' => 270.0, '10.0.0.3' => nil, '10.0.0.5' => 280.0 }, g.sources)
    assert_equal 280.0, g.group_timer
  end

  # Table 9, INCLUDE (A), ALLOW (B): INCLUDE (A+B), (B)=GMI.
  def test_table9_include_allow
    g = include_state('10.0.0.1')
    assert_empty sends(g.record(:allow, ['10.0.0.1', '10.0.0.2'], now: 10.0))
    assert_equal({ '10.0.0.1' => 280.0, '10.0.0.2' => 280.0 }, g.sources)
  end

  # Table 9, INCLUDE (A), BLOCK (B): INCLUDE (A), Send Q(G,A*B). The
  # source's timer falls to LMQT (6.6.3.2), and it goes when no one
  # answers.
  def test_table9_include_block
    g = include_state('10.0.0.1', '10.0.0.2')
    a = g.record(:block, ['10.0.0.2', '10.0.0.3'], now: 10.0)
    assert_equal [[['10.0.0.2'], false]], queries(a)
    assert_equal G, sends(a).first.dst
    assert_equal({ '10.0.0.1' => 270.0, '10.0.0.2' => 12.0 }, g.sources)
    assert_equal [[['10.0.0.2'], false]], queries(g.tick(11.0))
    assert_empty queries(g.tick(12.0))
    assert_equal({ '10.0.0.1' => 270.0 }, g.sources)
  end

  # Table 9, INCLUDE (A), TO_EX (B): EXCLUDE (A*B, B-A), (B-A)=0,
  # Delete (A-B), Send Q(G,A*B), Group Timer=GMI.
  def test_table9_include_to_ex
    g = include_state('10.0.0.1', '10.0.0.2')
    a = g.record(:to_ex, ['10.0.0.2', '10.0.0.3'], now: 10.0)
    assert_equal [[['10.0.0.2'], false]], queries(a)
    assert_equal :exclude, g.mode
    assert_equal({ '10.0.0.2' => 12.0, '10.0.0.3' => nil }, g.sources)
    assert_equal 280.0, g.group_timer
  end

  # Table 9, INCLUDE (A), TO_IN (B): INCLUDE (A+B), (B)=GMI, Send Q(G,A-B).
  def test_table9_include_to_in
    g = include_state('10.0.0.1', '10.0.0.2')
    a = g.record(:to_in, ['10.0.0.2', '10.0.0.3'], now: 10.0)
    assert_equal [[['10.0.0.1'], false]], queries(a)
    assert_equal({ '10.0.0.1' => 12.0, '10.0.0.2' => 280.0, '10.0.0.3' => 280.0 }, g.sources)
  end

  # Table 9, EXCLUDE (X,Y), ALLOW (A): EXCLUDE (X+A, Y-A), (A)=GMI.
  def test_table9_exclude_allow
    g = exclude_state(['10.0.0.1'], ['10.0.0.2'])
    assert_empty sends(g.record(:allow, ['10.0.0.2', '10.0.0.3'], now: 10.0))
    assert_equal({ '10.0.0.1' => 270.0, '10.0.0.2' => 280.0, '10.0.0.3' => 280.0 }, g.sources)
  end

  # Table 9, EXCLUDE (X,Y), BLOCK (A): EXCLUDE (X+(A-Y), Y),
  # (A-X-Y)=Group Timer, Send Q(G,A-Y).
  def test_table9_exclude_block
    g = exclude_state(['10.0.0.1'], ['10.0.0.2'])
    a = g.record(:block, ['10.0.0.1', '10.0.0.2', '10.0.0.3'], now: 10.0)
    assert_equal [[['10.0.0.1', '10.0.0.3'], false]], queries(a)
    assert_equal({ '10.0.0.1' => 12.0, '10.0.0.2' => nil, '10.0.0.3' => 12.0 }, g.sources)
    assert_equal 270.0, g.group_timer
  end

  # (A-X-Y) take the Group Timer's value before any query lowers them:
  # a source the Group Timer has already brought to LMQT is not queried.
  def test_table9_exclude_block_new_source_takes_the_group_timer
    g = exclude_state([], ['10.0.0.2'])
    g.record(:to_in, [], now: 10.0) # Q(G): the Group Timer at 12
    a = g.record(:block, ['10.0.0.3'], now: 10.5)
    assert_equal 12.0, g.sources['10.0.0.3']
    assert_empty queries(a).select { _1.first.include?('10.0.0.3') }
  end

  # Table 9, EXCLUDE (X,Y), TO_EX (A): EXCLUDE (A-Y, Y*A),
  # (A-X-Y)=Group Timer, Delete (X-A), Delete (Y-A), Send Q(G,A-Y),
  # Group Timer=GMI.
  def test_table9_exclude_to_ex
    g = exclude_state(['10.0.0.1', '10.0.0.2'], ['10.0.0.3', '10.0.0.4'])
    a = g.record(:to_ex, ['10.0.0.1', '10.0.0.3', '10.0.0.5'], now: 10.0)
    assert_equal [[['10.0.0.1', '10.0.0.5'], false]], queries(a)
    assert_equal({ '10.0.0.1' => 12.0, '10.0.0.3' => nil, '10.0.0.5' => 12.0 }, g.sources)
    assert_equal 280.0, g.group_timer
  end

  # Table 9, EXCLUDE (X,Y), TO_IN (A): EXCLUDE (X+A, Y-A), (A)=GMI,
  # Send Q(G,X-A), Send Q(G): one transmission of both.
  def test_table9_exclude_to_in
    g = exclude_state(['10.0.0.1', '10.0.0.2'], ['10.0.0.3'])
    a = g.record(:to_in, ['10.0.0.1', '10.0.0.4'], now: 10.0)
    assert_equal [[[], false], [['10.0.0.2'], false]], queries(a)
    assert_equal({ '10.0.0.1' => 280.0, '10.0.0.2' => 12.0, '10.0.0.3' => nil, '10.0.0.4' => 280.0 }, g.sources)
    assert_equal 12.0, g.group_timer
    assert_equal [[[], false], [['10.0.0.2'], false]], queries(g.tick(11.0))
    # 6.5: at 12 the Group Timer runs out, and the group is INCLUDE of
    # the sources whose timers run.
    a = g.tick(12.0)
    assert_equal :include, g.mode
    assert_equal({ '10.0.0.1' => 280.0, '10.0.0.4' => 280.0 }, g.sources)
    assert_equal [Group::MembershipChange.new(G, Group::Membership.new(:exclude, ['10.0.0.1', '10.0.0.2', '10.0.0.4'], ['10.0.0.3']),
                                              Group::Membership.new(:include, ['10.0.0.1', '10.0.0.4'], []))], a
  end

  # 6.5 and Table 6: EXCLUDE (X,Y) becomes INCLUDE (X); with no source
  # running the group goes.
  def test_group_timer_expiry
    g = exclude_state(['10.0.0.1'], ['10.0.0.2'])
    g.record(:allow, ['10.0.0.1'], now: 100.0)
    g.tick(270.0)
    assert_equal :include, g.mode
    assert_equal({ '10.0.0.1' => 370.0 }, g.sources)
    g = exclude_state([], ['10.0.0.2'])
    a = g.tick(270.0)
    assert_true g.empty?
    assert_nil a.last.to
  end

  # 6.2.3 and Table 7: in EXCLUDE mode an expired source is kept with a
  # zero timer, and no longer forwarded; in INCLUDE mode it goes.
  def test_source_timer_expiry
    g = exclude_state(['10.0.0.1'], [])
    g.record(:is_ex, ['10.0.0.1'], now: 100.0)
    g.tick(270.0)
    assert_equal({ '10.0.0.1' => nil }, g.sources)
    assert_true g.exclude?('10.0.0.1')
    g = include_state('10.0.0.1')
    g.tick(270.0)
    assert_true g.empty?
    assert_nil g.membership
  end

  # Table 10: a Q(G) heard with S clear lowers the Group Timer to LMQT;
  # a Q(G,A) the timers of A; never raises one; with S set neither.
  def test_table10_query_heard
    g = exclude_state(['10.0.0.1', '10.0.0.2'], [])
    g.query_heard(Query.new(version: 3, group: G, s: true), now: 10.0)
    assert_equal 270.0, g.group_timer
    g.query_heard(Query.new(version: 3, group: G, s: true, sources: ['10.0.0.1']), now: 10.0)
    assert_equal 270.0, g.sources['10.0.0.1']
    g.query_heard(Query.new(version: 3, group: G, sources: ['10.0.0.1', '10.0.0.9']), now: 10.0)
    assert_equal({ '10.0.0.1' => 12.0, '10.0.0.2' => 270.0 }, g.sources)
    g.query_heard(Query.new(version: 3, group: G), now: 10.0)
    assert_equal 12.0, g.group_timer
    g.query_heard(Query.new(version: 3, group: G), now: 11.5)
    assert_equal 12.0, g.group_timer
  end

  # RFC 2236 3: a v2 Group Specific Query lowers the timer to LMQC times
  # its own Max Response Time.
  def test_v2_query_heard
    g = group
    g.v2_report(now: 0.0)
    g.query_heard(Query.new(version: 2, group: G, max_resp: 3.0), now: 10.0)
    assert_equal 16.0, g.group_timer
  end

  # 6.6.3.2: a source whose timer a report raised during its queries is
  # retransmitted with S set; the others with S clear, in a second
  # message when both are due at once.
  def test_source_queries_split_on_s
    g = include_state('10.0.0.1', '10.0.0.2')
    assert_equal [[['10.0.0.1'], false]], queries(g.record(:block, ['10.0.0.1'], now: 10.0))
    assert_empty queries(g.record(:allow, ['10.0.0.1'], now: 10.2))
    assert_equal [[['10.0.0.1'], true]], queries(g.tick(11.0))
    assert_equal({ '10.0.0.1' => 280.2, '10.0.0.2' => 270.0 }, g.sources)
    g = include_state('10.0.0.1', '10.0.0.2')
    g.record(:block, ['10.0.0.1', '10.0.0.2'], now: 10.0)
    g.record(:allow, ['10.0.0.1'], now: 10.2)
    assert_equal [[['10.0.0.1'], true], [['10.0.0.2'], false]], queries(g.tick(11.0))
    assert_empty queries(g.tick(12.0))
    assert_equal({ '10.0.0.1' => 280.2 }, g.sources)
  end

  # 6.6.3: a new "Send Q" goes at once, for its own sources only; a
  # source already pending keeps its retransmission LMQI after its last,
  # and retransmissions due together go in one message. A second BLOCK
  # 0.1 s after the first does not spend the first source's retry early.
  def test_retransmissions_keep_their_time
    g = include_state('10.0.0.1', '10.0.0.2', '10.0.0.3')
    assert_equal [[['10.0.0.1'], false]], queries(g.record(:block, ['10.0.0.1'], now: 10.0))
    assert_equal [[['10.0.0.2'], false]], queries(g.record(:block, ['10.0.0.2'], now: 10.1))
    assert_equal 11.0, g.next_due
    assert_equal [[['10.0.0.1'], false]], queries(g.tick(11.0))
    assert_equal [[['10.0.0.2'], false]], queries(g.tick(11.1))
    assert_equal [[['10.0.0.3'], false]], queries(g.record(:block, ['10.0.0.3'], now: 11.5))
    assert_empty queries(g.tick(12.0))
    assert_equal({ '10.0.0.2' => 12.1, '10.0.0.3' => 13.5 }, g.sources)
    assert_equal [[['10.0.0.3'], false]], queries(g.tick(12.5))
    assert_equal({ '10.0.0.3' => 13.5 }, g.sources.reject { |_, t| t <= 12.5 })
  end

  # 6.6.3.1: a second "Send Q(G)" while the Group Timer is still at
  # LMQT, a host's retransmitted TO_IN({}), is already being asked: the
  # pending Query keeps its time, so a host has its whole Max Response
  # Time to answer before the group expires.
  def test_a_second_to_in_keeps_the_group_query
    g = exclude_state([], [])
    assert_equal [[[], false]], queries(g.record(:to_in, [], now: 10.0))
    assert_empty queries(g.record(:to_in, [], now: 10.9))
    assert_equal 11.0, g.next_due
    assert_equal [[[], false]], queries(g.tick(11.0))
    assert_equal 12.0, g.group_timer
    assert_empty queries(g.tick(12.0))
    assert_true g.empty?
  end

  # The same after the last retry: the Group Timer still at LMQT, a
  # duplicate TO_IN({}) at 11.5 starts nothing that 12 would cut short.
  def test_a_to_in_after_the_last_retry
    g = exclude_state([], [])
    g.record(:to_in, [], now: 10.0)
    g.tick(11.0)
    assert_empty queries(g.record(:to_in, [], now: 11.5))
    assert_nil g.next_due.then { _1 && _1 < 12.0 ? _1 : nil }
    assert_equal 12.0, g.group_timer
    assert_empty queries(g.tick(12.0))
    assert_true g.empty?
  end

  # When a report raised the Group Timer meanwhile, a new TO_IN({})
  # lowers it again, and its Queries start again from now.
  def test_a_to_in_after_a_report_starts_again
    g = exclude_state([], [])
    g.record(:to_in, [], now: 10.0)
    g.record(:is_ex, [], now: 10.5)
    assert_equal [[[], false]], queries(g.record(:to_in, [], now: 10.9))
    assert_equal 12.9, g.group_timer
    assert_empty queries(g.tick(11.0))
    assert_equal [[[], false]], queries(g.tick(11.9))
  end

  # A Group Specific Query and a Group-and-Source one keep their own
  # times too.
  def test_group_and_source_queries_keep_their_time
    g = exclude_state(['10.0.0.1'], [])
    assert_equal [[['10.0.0.1'], false]], queries(g.record(:block, ['10.0.0.1'], now: 10.0))
    a = g.record(:to_in, ['10.0.0.1'], now: 10.4)
    assert_equal [[[], false]], queries(a)
    assert_equal [[['10.0.0.1'], true]], queries(g.tick(11.0))
    assert_equal [[[], false]], queries(g.tick(11.4))
  end

  # 6.6.3.1: a Q(G) after the Group Timer was raised again goes with S set.
  def test_group_query_with_s_after_a_report
    g = exclude_state([], [])
    g.record(:to_in, [], now: 10.0)
    g.record(:is_ex, [], now: 10.5)
    assert_equal [[[], true]], queries(g.tick(11.0))
    assert_equal 280.5, g.group_timer
  end

  # LMQC Queries in all, LMQI apart (6.6.3).
  def test_query_count
    g = group(timers: Timers.new(last_member_query_count: 3))
    g.record(:to_ex, [], now: 0.0)
    assert_equal 1, queries(g.record(:to_in, [], now: 10.0)).size
    assert_equal 11.0, g.next_due
    assert_equal 1, queries(g.tick(11.0)).size
    assert_equal 1, queries(g.tick(12.0)).size
    assert_true g.empty? || g.next_due > 12.0
  end

  def test_a_non_querier_sends_nothing_and_keeps_its_timers
    g = exclude_state(['10.0.0.1'], [])
    assert_empty sends(g.record(:to_in, [], now: 10.0, querier: false))
    assert_equal 270.0, g.group_timer
    assert_equal({ '10.0.0.1' => 270.0 }, g.sources)
    assert_empty sends(g.leave(now: 10.0, querier: false))
  end

  # Table 7 and RFC 7761 4.1.5 (igmp.md): a wanted, an excluded and an
  # unlisted source in each mode.
  def test_predicates
    g = include_state('10.0.0.1')
    assert_false g.include_all?
    assert_true g.include?('10.0.0.1')
    assert_false g.include?('10.0.0.9')
    assert_false g.exclude?('10.0.0.1')
    assert_false g.forward?('10.0.0.9')
    g = exclude_state(['10.0.0.1'], ['10.0.0.2'])
    assert_true g.include_all?
    assert_true g.include?('10.0.0.1')
    assert_false g.exclude?('10.0.0.1')
    assert_true g.exclude?('10.0.0.2')
    assert_false g.include?('10.0.0.2')
    assert_false g.include?('10.0.0.9')
    assert_false g.exclude?('10.0.0.9')
    assert_true g.forward?('10.0.0.9')
    assert_false g.forward?('10.0.0.2')
  end

  # igmp.md's mixed hosts: one wants S in INCLUDE mode, another joins in
  # EXCLUDE mode excluding S. The group is EXCLUDE, S's timer runs, and
  # both include predicates hold, the exclude one not.
  def test_mixed_hosts
    g = group
    g.record(:allow, ['10.0.0.1'], now: 0.0)
    g.record(:to_ex, ['10.0.0.1'], now: 1.0)
    assert_equal :exclude, g.mode
    assert_true g.include_all?
    assert_true g.include?('10.0.0.1')
    assert_false g.exclude?('10.0.0.1')
  end

  # Table 12: a v2 Report sets the v2 Host Present timer and the mode at
  # once; Table 13: it is IS_EX({}).
  def test_v2_report
    g = group
    a = g.v2_report(now: 0.0)
    assert_equal 2, g.compatibility
    assert_equal 260.0, g.v2_host_until
    assert_equal :exclude, g.mode
    assert_include a, Group::CompatibilityChange.new(G, 3, 2)
  end

  # In v2 mode BLOCK is ignored, and TO_EX's sources (7.3.2); a Leave is
  # TO_IN({}), so Q(G) (Table 13).
  def test_v2_mode
    g = group
    g.v2_report(now: 0.0)
    assert_empty sends(g.record(:block, ['10.0.0.1'], now: 1.0))
    g.record(:to_ex, ['10.0.0.1'], now: 2.0)
    assert_empty g.sources
    assert_equal [[[], false]], queries(g.leave(now: 3.0))
    assert_equal 5.0, g.group_timer
  end

  # Table 14: in v1 mode v1 and v2 Reports are IS_EX({}), and Leaves and
  # TO_IN are ignored.
  def test_v1_mode
    g = group
    g.v1_report(now: 0.0)
    assert_equal 1, g.compatibility
    assert_empty sends(g.leave(now: 1.0))
    assert_empty sends(g.record(:to_in, [], now: 1.0))
    assert_equal 270.0, g.group_timer
    g.v2_report(now: 2.0)
    assert_equal 1, g.compatibility
    assert_equal 262.0, g.v2_host_until
  end

  # 7.3.2: v1 runs out first, with v2 running: v2; then v3.
  def test_compatibility_back_to_v3
    g = group
    g.v1_report(now: 0.0)
    g.v2_report(now: 100.0)
    assert_equal [Group::CompatibilityChange.new(G, 1, 2)], g.tick(260.0).grep(Group::CompatibilityChange)
    assert_equal [Group::CompatibilityChange.new(G, 2, 3)], g.tick(360.0).grep(Group::CompatibilityChange)
  end

  # RFC 4604 3.1, 3.5, 3.7: in the SSM range IS_EX, TO_EX, older Reports
  # and Leaves are ignored; the other records are processed.
  def test_ssm
    g = Group.new('232.1.1.1', timers: Timers.new, ssm: true)
    assert_empty g.record(:to_ex, [], now: 0.0)
    assert_empty g.record(:is_ex, ['10.0.0.1'], now: 0.0)
    assert_empty g.v2_report(now: 0.0)
    assert_empty g.v1_report(now: 0.0)
    assert_true g.empty?
    g.record(:allow, ['10.0.0.1'], now: 1.0)
    assert_equal({ '10.0.0.1' => 271.0 }, g.sources)
    assert_empty g.leave(now: 2.0)
  end

  # 7.3.1's option: older hosts not served.
  def test_older_hosts_off
    g = group(older_hosts: false)
    assert_empty g.v2_report(now: 0.0)
    assert_empty g.v1_report(now: 0.0)
    assert_true g.empty?
  end

  # A router configured for v2 (7.3.1) reads records as in v2 mode,
  # sends v2 Group Specific Queries, and no Group-and-Source ones.
  def test_router_configured_v2
    g = group(version: 2)
    g.record(:allow, ['10.0.0.1'], now: 0.0)
    assert_empty sends(g.record(:to_in, [], now: 1.0))
    assert_equal 270.0, g.sources['10.0.0.1']
    g.record(:to_ex, ['10.0.0.1'], now: 2.0)
    s = sends(g.record(:to_in, [], now: 3.0))
    assert_equal ['110a'], s.map { _1.message.to_shex[0, 4] } # type 0x11, Max Resp 1 s in tenths
    assert_equal 8, s.first.message.encode.bytesize
  end

  # A Group Specific Query carries the querier's QRV and QQI.
  def test_query_fields
    g = group(timers: Timers.new(robustness: 3, query_interval: 60))
    g.record(:to_ex, [], now: 0.0)
    q = sends(g.record(:to_in, [], now: 1.0)).first.message
    assert_equal [3, 60, 1.0, G], [q.qrv, q.qqi, q.max_resp, q.group]
  end

  # The values in use are read at each call: a Querier's adopted ones.
  def test_timers_from_a_proc
    t = Timers.new
    g = Group.new(G, timers: -> { t })
    t = t.with(robustness: 3, query_interval: 60)
    g.record(:is_ex, [], now: 0.0)
    assert_equal 200.0, g.group_timer
  end

  def test_unknown_record_refused
    assert_raise(ArgumentError) { group.record(:mode_is_include, [], now: 0.0) }
  end

  # A group with nothing is empty, and makes no change.
  def test_nothing_to_nothing
    g = group
    assert_empty g.record(:to_in, [], now: 0.0)
    assert_empty g.record(:block, ['10.0.0.1'], now: 0.0)
    assert_true g.empty?
  end
end
