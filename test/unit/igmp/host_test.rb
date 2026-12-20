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
require 'igmp/host'

# RFC 9776 section 5 and 7.2, a host's side, with RFC 2236 3 in v2 mode.
class IgmpHost_Test < Test::Unit::TestCase
  include IGMP

  G = '239.1.1.1'
  A = '10.9.9.1'
  B = '10.9.9.2'
  C = '10.9.9.3'

  # Each draw from the list in turn; the delays are known.
  class Fixed
    def initialize(*values)
      @values = values
      @i = -1
    end

    def rand
      @values[(@i += 1) % @values.size]
    end
  end

  def host(*draws, **opts) = Host.new(address: '10.0.0.9', random: Fixed.new(*(draws.empty? ? [0.5] : draws)), **opts)

  def records(actions)
    actions.grep(Send).map { |s| s.message.records.map { [_1.type, _1.group, _1.sources] } }
  end

  # Runs every retransmission, so the next change stands alone.
  def settle(h, now)
    h.tick(h.next_due) while h.next_due && h.next_due <= now
  end

  # 5.1 and Table 3, from no state: a non-existent record is INCLUDE {}.
  def test_table3_from_none
    assert_equal [[[:to_ex, G, []]]], records(host.listen(G, :exclude, [], now: 0.0))
    assert_equal [[[:allow, '232.1.1.1', [A]]]], records(host.listen('232.1.1.1', :include, [A], now: 0.0))
  end

  # Table 3, INCLUDE (A) to INCLUDE (B): ALLOW (B-A), BLOCK (A-B).
  def test_table3_include_include
    h = host
    h.listen(G, :include, [A, B], now: 0.0)
    settle(h, 5.0)
    assert_equal [[[:allow, G, [C]], [:block, G, [A]]]], records(h.listen(G, :include, [B, C], now: 10.0))
  end

  # Table 3, EXCLUDE (A) to EXCLUDE (B): ALLOW (A-B), BLOCK (B-A).
  def test_table3_exclude_exclude
    h = host
    h.listen(G, :exclude, [A, B], now: 0.0)
    settle(h, 5.0)
    assert_equal [[[:allow, G, [A]], [:block, G, [C]]]], records(h.listen(G, :exclude, [B, C], now: 10.0))
  end

  # Table 3, INCLUDE (A) to EXCLUDE (B): TO_EX (B).
  def test_table3_include_exclude
    h = host
    h.listen(G, :include, [A], now: 0.0)
    settle(h, 5.0)
    assert_equal [[[:to_ex, G, [B]]]], records(h.listen(G, :exclude, [B], now: 10.0))
  end

  # Table 3, EXCLUDE (A) to INCLUDE (B): TO_IN (B); and leaving is
  # TO_IN ({}).
  def test_table3_exclude_include
    h = host
    h.listen(G, :exclude, [A], now: 0.0)
    settle(h, 5.0)
    assert_equal [[[:to_in, G, [B]]]], records(h.listen(G, :include, [B], now: 10.0))
    settle(h, 15.0)
    assert_equal [[[:block, G, [B]]]], records(h.listen(G, :include, [], now: 20.0))
    assert_nil h.record(G)
  end

  # 5.1: Robustness Variable reports in all, the rest at random within
  # the Unsolicited Report Interval.
  def test_retransmissions
    h = host(0.25, timers: Timers.new(robustness: 3))
    h.listen(G, :exclude, [], now: 0.0)
    assert_equal 0.25, h.next_due
    assert_equal [[[:to_ex, G, []]]], records(h.tick(0.25))
    assert_equal [[[:to_ex, G, []]]], records(h.tick(0.5))
    assert_nil h.next_due
  end

  # 5.1's merging: a source change during a filter-mode change's reports
  # waits until Robustness filter-mode reports have gone, which carry the
  # current list; then its own ALLOW or BLOCK, Robustness times.
  def test_merge_after_a_mode_change
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    assert_equal [[[:to_ex, G, [A]]]], records(h.listen(G, :exclude, [A], now: 0.1))
    assert_equal [[[:block, G, [A]]]], records(h.tick(h.next_due))
    assert_equal [[[:block, G, [A]]]], records(h.tick(h.next_due))
    assert_nil h.next_due
  end

  # 5.1: a source still being retransmitted goes in the next report, in
  # ALLOW or BLOCK by the current state (Table 4).
  def test_merge_source_changes
    h = host
    h.listen(G, :include, [A, B], now: 0.0)
    assert_equal [[[:allow, G, [B, C]], [:block, G, [A]]]], records(h.listen(G, :include, [B, C], now: 0.1))
  end

  # 3.2's example: s1 EXCLUDE {a,b,c,d}, s2 EXCLUDE {b,c,d,e} and s3
  # INCLUDE {d,e,f} give EXCLUDE {b,c}; s4 EXCLUDE {} gives EXCLUDE {}.
  # INCLUDE records are a union.
  def test_interface_state
    a, b, c, d, e, f = %w[10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6]
    h = host
    h.listen(G, :exclude, [a, b, c, d], now: 0.0, socket: 1)
    h.listen(G, :exclude, [b, c, d, e], now: 0.0, socket: 2)
    h.listen(G, :include, [d, e, f], now: 0.0, socket: 3)
    assert_equal Host::Record.new(:exclude, [b, c]), h.record(G)
    h.listen(G, :exclude, [], now: 0.0, socket: 4)
    assert_equal Host::Record.new(:exclude, []), h.record(G)
    h = host
    h.listen(G, :include, [a, b, c], now: 0.0, socket: 1)
    h.listen(G, :include, [b, c, d], now: 0.0, socket: 2)
    assert_equal Host::Record.new(:include, [a, b, c, d]), h.record(G)
    h.listen(G, :include, [], now: 0.0, socket: 1)
    assert_equal Host::Record.new(:include, [b, c, d]), h.record(G)
  end

  def test_all_systems_refused
    assert_raise(ArgumentError) { host.listen('224.0.0.1', :exclude, [], now: 0.0) }
  end

  # 5.2: a General Query is answered after a random delay within its
  # Max Response Time, with every group's current state in one Report.
  def test_general_query
    h = host
    h.listen(G, :exclude, [A], now: 0.0)
    h.listen('232.1.1.1', :include, [B], now: 0.0)
    settle(h, 5.0)
    assert_empty h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    assert_equal 15.0, h.next_due
    assert_equal [[[:is_ex, G, [A]], [:is_in, '232.1.1.1', [B]]]], records(h.tick(15.0))
  end

  # 5.2: with no state there is nothing to schedule.
  def test_no_state_no_answer
    h = host
    h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    assert_nil h.next_due
  end

  # 5.2, rule 1: a General Query's answer due sooner covers a later one.
  # The draws: the retransmission's, the General Query's, the Group
  # Specific Query's.
  def test_rule1
    h = host(0.1, 0.1, 0.9)
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    h.receive(Query.new(version: 3, group: G), src: '10.0.0.1', now: 10.0)
    assert_equal 11.0, h.next_due
    assert_equal 1, records(h.tick(11.0)).size
    assert_nil h.next_due
  end

  # 5.2, rules 3 and 4: a Group Specific Query after a Group-and-Source
  # one clears the sources, and the answer goes at the earlier time.
  def test_rules_3_and_4
    h = host(0.5, 0.5, 0.1)
    h.listen(G, :include, [A, B], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 3, group: G, sources: [A]), src: '10.0.0.1', now: 10.0)
    assert_equal 15.0, h.next_due
    h.receive(Query.new(version: 3, group: G), src: '10.0.0.1', now: 10.0)
    assert_equal 11.0, h.next_due
    assert_equal [[[:is_in, G, [A, B]]]], records(h.tick(11.0))
  end

  # 5.2, rule 5: two Group-and-Source Specific Queries, their sources
  # together.
  def test_rule5
    h = host
    h.listen(G, :include, [A, B, C], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 3, group: G, sources: [A]), src: '10.0.0.1', now: 10.0)
    h.receive(Query.new(version: 3, group: G, sources: [C, '10.9.9.9']), src: '10.0.0.1', now: 10.0)
    assert_equal [[[:is_in, G, [A, C]]]], records(h.tick(h.next_due))
  end

  # Table 5: INCLUDE (A) answers IS_IN (A*B); EXCLUDE (A) answers
  # IS_IN (B-A); nothing when that is empty.
  def test_table5
    h = host
    h.listen(G, :exclude, [A], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 3, group: G, sources: [A, B]), src: '10.0.0.1', now: 10.0)
    assert_equal [[[:is_in, G, [B]]]], records(h.tick(h.next_due))
    h.receive(Query.new(version: 3, group: G, sources: [A]), src: '10.0.0.1', now: 20.0)
    assert_empty records(h.tick(h.next_due))
  end

  # 5.2, answer 2: a Group Specific Query for a group the host has no
  # state for gets no answer.
  def test_group_query_for_another_group
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 3, group: '239.2.2.2'), src: '10.0.0.1', now: 10.0)
    assert_empty records(h.tick(h.next_due))
  end

  # 7.2.1 (igmp.md): a v2 General Query moves a v3 host to v2 at once,
  # for 8.12's interval, and it answers with a v2 Report to the group.
  def test_v2_general_query_moves_the_host
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    a = h.receive(Query.new(version: 2), src: '10.0.0.1', now: 10.0)
    assert_equal [Host::CompatibilityChange.new(3, 2)], a
    assert_equal 270.0, h.v2_querier_until
    s = h.tick(h.next_due).grep(Send)
    assert_equal [[Report, 2, G, G]], s.map { [_1.message.class, _1.message.version, _1.message.group, _1.dst] }
    assert_equal [Host::CompatibilityChange.new(2, 3)], h.tick(270.0)
    assert_equal 3, h.compatibility
  end

  # 8.12 as Linux 7.0 has it: the host's own QRI, whatever the Max
  # Response Time of the v2 Query heard. 2 s here: 9776's text would
  # give 280 s, the Query's own time 262 s.
  def test_v2_query_max_resp_plays_no_part
    h = host
    h.receive(Query.new(version: 2, max_resp: 2.0), src: '10.0.0.1', now: 10.0)
    assert_equal 270.0, h.v2_querier_until
    h.receive(Query.new(version: 1), src: '10.0.0.1', now: 20.0)
    assert_equal 280.0, h.v1_querier_until
  end

  # 7.2.1 (igmp.md): a v2 Group Specific Query is answered and leaves the
  # mode as it is.
  def test_v2_group_query_does_not
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    assert_empty h.receive(Query.new(version: 2, group: G), src: '10.0.0.1', now: 10.0)
    assert_equal 3, h.compatibility
    assert_equal [[[:is_ex, G, []]]], records(h.tick(h.next_due))
  end

  # 7.2.1: a v1 Query, Max Resp Code 0, is 10 s; the host goes to v1 and
  # sends v1 Reports; v1 wins over v2 (Table 11).
  def test_v1_query
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 1), src: '10.0.0.1', now: 10.0)
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 11.0)
    assert_equal 1, h.compatibility
    assert_equal 270.0, h.v1_querier_until
    assert_equal [1], h.tick(h.next_due).grep(Send).map { _1.message.version }
    assert_equal [Host::CompatibilityChange.new(1, 2)], h.tick(270.0)
  end

  # 7.2.1: a mode change cancels the pending answers and retransmissions.
  def test_mode_change_cancels
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    assert_not_nil h.next_due
    h.receive(Query.new(version: 2, group: G), src: '10.0.0.1', now: 0.1)
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 0.2)
    assert_equal 1, h.tick(h.next_due).grep(Send).size
    assert_nil h.next_due.then { _1 && _1 < 200 ? _1 : nil }
  end

  # 7.2.1's option: hosts that stay in v3.
  def test_older_queriers_off
    h = host(older_queriers: false)
    assert_empty h.receive(Query.new(version: 2), src: '10.0.0.1', now: 1.0)
    assert_equal 3, h.compatibility
  end

  # RFC 2236 3 in v2 mode: a join sends a Report at once and Robustness
  # - 1 more within RFC 2236's Unsolicited Report Interval, 10 s (8.10),
  # not v3's 1 s; a leave sends a Leave to 224.0.0.2, since this host
  # reported last.
  def test_v2_join_and_leave
    h = host
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 0.0)
    s = h.listen(G, :include, [A], now: 1.0).grep(Send)
    assert_equal [[2, G, G]], s.map { [_1.message.version, _1.message.group, _1.dst] }
    assert_equal 6.0, h.next_due
    assert_equal 1, h.tick(6.0).grep(Send).size
    assert_nil h.next_due.then { _1 && _1 < 200 ? _1 : nil }
    s = h.listen(G, :include, [], now: 10.0).grep(Send)
    assert_equal [[Leave, G, '224.0.0.2']], s.map { [_1.message.class, _1.message.group, _1.dst] }
  end

  # RFC 2236 3: another host's Report stops this host's, and then it did
  # not report last, so it leaves without a Leave.
  def test_v2_suppression
    h = host
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 0.0)
    h.listen(G, :exclude, [], now: 1.0)
    settle(h, 2.0)
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 10.0)
    h.receive(Report.new(version: 2, group: G), src: '10.0.0.8', now: 11.0)
    assert_empty h.tick(16.0).grep(Send)
    assert_empty h.listen(G, :include, [], now: 20.0).grep(Send)
  end

  # 7.2.2: an SSM-aware host in v3 mode is never suppressed.
  def test_no_suppression_in_v3
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    h.receive(Report.new(version: 2, group: G), src: '10.0.0.8', now: 11.0)
    assert_equal 1, h.tick(15.0).grep(Send).size
  end

  # RFC 2236 3: a running timer is reset only to an earlier time.
  def test_v2_timer_only_earlier
    h = host(0.5, 0.9, 0.1)
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 0.0)
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 1.0)
    h.receive(Query.new(version: 2, max_resp: 10.0), src: '10.0.0.1', now: 10.0)
    first = h.next_due
    h.receive(Query.new(version: 2, group: G, max_resp: 1.0), src: '10.0.0.1', now: 10.0)
    assert_operator h.next_due, :<=, first
  end

  # In v1 mode no Leave is sent (RFC 1112).
  def test_v1_leaves_silently
    h = host
    h.receive(Query.new(version: 1), src: '10.0.0.1', now: 0.0)
    h.listen(G, :exclude, [], now: 1.0)
    assert_equal 6.0, h.next_due
    settle(h, 20.0)
    assert_empty h.listen(G, :include, [], now: 25.0).grep(Send)
  end

  # Back in v3 mode the window is v3's 1 s again.
  def test_v3_window_again
    h = host
    h.receive(Query.new(version: 2), src: '10.0.0.1', now: 0.0)
    h.tick(260.0)
    h.listen(G, :exclude, [], now: 261.0)
    assert_equal 261.5, h.next_due
  end

  # Current-State Records are packed into Reports of at most 1476 octets.
  def test_packing
    h = host
    groups = (1..200).map { "239.1.#{_1 / 256}.#{_1 % 256}" }
    groups.each { h.listen(_1, :exclude, [], now: 0.0) }
    settle(h, 5.0)
    h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    s = h.tick(h.next_due).grep(Send)
    assert_equal 2, s.size
    assert_true(s.all? { _1.message.encode.bytesize <= Host::MAX_OCTETS })
    assert_equal groups.sort, s.flat_map { _1.message.records.map(&:group) }.sort
  end

  SOURCES = (1..10).map { "10.9.8.#{_1}" }.freeze

  def report_records(actions)
    actions.grep(Send).map { |s| s.message.records.map { [_1.type, _1.sources] } }
  end

  # 4.2.17: a record too big for one Report, of any type but IS_EX and
  # TO_EX, is split, each part in a Report of its own. 40 octets hold
  # 6 sources: 8 for the Report, 8 for the record.
  def test_an_oversized_record_is_split
    h = host(max_octets: 40)
    a = h.listen(G, :include, SOURCES, now: 0.0)
    assert_equal [[[:allow, SOURCES[0, 6]]], [[:allow, SOURCES[6, 4]]]], report_records(a)
    assert_true(a.grep(Send).all? { _1.message.encode.bytesize <= 40 })
    settle(h, 5.0)
    h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    assert_equal [[[:is_in, SOURCES[0, 6]]], [[:is_in, SOURCES[6, 4]]]], report_records(h.tick(h.next_due))
    a = h.listen(G, :include, [], now: 20.0)
    assert_equal [[[:block, SOURCES[0, 6]]], [[:block, SOURCES[6, 4]]]], report_records(a)
  end

  # 4.2.17: an IS_EX or TO_EX too big is one record with the sources that
  # fit, the same ones each time: the first in address order.
  def test_an_oversized_exclude_is_cut
    h = host(max_octets: 40)
    a = h.listen(G, :exclude, SOURCES.reverse, now: 0.0)
    assert_equal [[[:to_ex, SOURCES[0, 6]]]], report_records(a)
    assert_equal [[[:to_ex, SOURCES[0, 6]]]], report_records(h.tick(h.next_due))
    settle(h, 5.0)
    h.receive(Query.new(version: 3), src: '10.0.0.1', now: 10.0)
    assert_equal [[[:is_ex, SOURCES[0, 6]]]], report_records(h.tick(h.next_due))
  end

  # The budget is the interface's; it must hold a record with a source.
  def test_max_octets
    assert_equal 1476, host.max_octets
    assert_equal 9000 - 24, host(max_octets: 9000 - 24).max_octets
    assert_raise(ArgumentError) { host(max_octets: 19) }
  end

  # ---- an older host, and a silent leave (the behaviours old_host,
  # old_v1_host and silent_leave, docs/igmp.md)

  # An RFC 2236 host: v2 Reports to the group, its answer to any Query
  # one, a Leave when it reported last; never v3, whatever it hears.
  def test_a_v2_host
    h = host(version: 2)
    assert_equal [2, 2], [h.version, h.compatibility]
    out = h.listen(G, :exclude, [], now: 0.0)
    assert_equal [[Report, 2, G, G]], out.grep(Send).map { [_1.message.class, _1.message.version, _1.message.group, _1.dst] }
    settle(h, 20.0)
    h.receive(Query.new(version: 3, max_resp: 10.0), src: '10.0.0.1', now: 30.0)
    answer = h.tick(h.next_due)
    assert_equal [[Report, 2]], answer.grep(Send).map { [_1.message.class, _1.message.version] }, 'a v3 Query answered in v2'
    settle(h, 1000.0)
    assert_equal 2, h.compatibility, 'never v3'
    assert_equal [[Leave, G, Message::ALL_ROUTERS]],
                 h.listen(G, :include, [], now: 1000.0).grep(Send).map { [_1.message.class, _1.message.group, _1.dst] }
  end

  # An RFC 1112 host: v1 Reports, and no Leave.
  def test_a_v1_host
    h = host(version: 1)
    assert_equal [[Report, 1]], h.listen(G, :exclude, [], now: 0.0).grep(Send).map { [_1.message.class, _1.message.version] }
    settle(h, 20.0)
    assert_empty h.listen(G, :include, [], now: 20.0).grep(Send)
    assert_raise(ArgumentError) { host(version: 4) }
  end

  # speak: the newest version a host speaks from now, its mode the older
  # of that and its queriers' (Table 11); back to 3 at once with no
  # older querier, or when that querier's timer runs out.
  def test_speak
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    settle(h, 5.0)
    assert_equal [Host::CompatibilityChange.new(3, 2)], h.speak(2, now: 10.0)
    assert_equal [[Report, 2]],
                 h.listen('239.2.2.2', :exclude, [], now: 11.0).grep(Send).map { [_1.message.class, _1.message.version] }
    assert_equal [Host::CompatibilityChange.new(2, 3)], h.speak(3, now: 20.0)
    h.speak(1, now: 30.0)
    assert_equal 1, h.compatibility
    h.receive(Query.new(version: 2, max_resp: 10.0), src: '10.0.0.1', now: 40.0)
    assert_equal [Host::CompatibilityChange.new(1, 2)], h.speak(3, now: 50.0), 'a v2 querier still present'
    settle(h, 40.0 + h.timers.older_version_querier_present_interval + 1)
    assert_equal 3, h.compatibility
    assert_raise(ArgumentError) { h.speak(0, now: 600.0) }
  end

  # forget: the group gone as a host that leaves without a word: nothing
  # sent, nothing left to send, no answer for it to a Query.
  def test_forget
    h = host
    h.listen(G, :exclude, [], now: 0.0)
    h.listen('239.2.2.2', :include, [A], now: 0.0)
    assert_empty h.forget(G), 'nothing sent, its retransmission pending'
    assert_equal ['239.2.2.2'], h.state.keys
    settle(h, 5.0)
    h.receive(Query.new(version: 3, max_resp: 10.0), src: '10.0.0.1', now: 10.0)
    assert_equal [[[:is_in, '239.2.2.2', [A]]]], records(h.tick(h.next_due)), 'no answer for the group forgotten'
    assert_empty h.forget('239.9.9.9')

    v2 = host(version: 2)
    v2.listen(G, :exclude, [], now: 0.0)
    assert_empty v2.forget(G)
    assert_nil v2.next_due, 'its unsolicited Report not sent'
    assert_empty v2.listen(G, :include, [], now: 1.0).grep(Send), 'no Leave: it has no group'
  end

end
