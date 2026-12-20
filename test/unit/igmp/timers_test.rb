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
require 'igmp/timers'

# RFC 9776 section 8: the defaults, and each formula.
class IgmpTimers_Test < Test::Unit::TestCase
  T = IGMP::Timers

  def test_defaults
    t = T.new
    assert_equal [2, 125, 10.0, 1.0, 1.0], [t.robustness, t.query_interval, t.query_response_interval,
                                            t.last_member_query_interval, t.unsolicited_report_interval]
  end

  # 8.4: 2 x 125 + 2 x 10.
  def test_group_membership_interval
    assert_equal 270.0, T.new.group_membership_interval
    assert_equal 200.0, T.new(robustness: 3, query_interval: 60).group_membership_interval
  end

  # 8.5: 2 x 125 + 0.5 x 10.
  def test_other_querier_present_interval
    assert_equal 255.0, T.new.other_querier_present_interval
    assert_equal 185.0, T.new(robustness: 3, query_interval: 60).other_querier_present_interval
  end

  # 8.6, 8.7.
  def test_startup
    assert_equal [31.25, 2], [T.new.startup_query_interval_value, T.new.startup_query_count_value]
    assert_equal [5.0, 4], [T.new(startup_query_interval: 5, startup_query_count: 4).startup_query_interval_value,
                            T.new(startup_query_interval: 5, startup_query_count: 4).startup_query_count_value]
    assert_equal 3, T.new(robustness: 3).startup_query_count_value
  end

  # 8.9, 8.10: LMQT is LMQI x LMQC, the count the robustness unless set;
  # the Query Interval plays no part.
  def test_last_member_query_time
    assert_equal 2.0, T.new.last_member_query_time
    assert_equal 3.0, T.new(robustness: 3, query_interval: 60).last_member_query_time
    assert_equal 2.5, T.new(last_member_query_interval: 0.5, last_member_query_count: 5).last_member_query_time
  end

  # 8.12, as Linux 7.0 computes it: RV x QI + QRI, the host's own, not
  # the last Query's Max Response Time.
  def test_older_version_querier_present_interval
    assert_equal 260.0, T.new.older_version_querier_present_interval
    assert_equal 255.0, T.new(query_response_interval: 5.0).older_version_querier_present_interval
    assert_equal 190.0, T.new(robustness: 3, query_interval: 60).older_version_querier_present_interval
  end

  # 8.13: 2 x 125 + 10.
  def test_older_host_present_interval
    assert_equal 260.0, T.new.older_host_present_interval
  end

  # 8.1: never 0; 8.3: the Query Response Interval below the Query
  # Interval.
  def test_refused
    assert_raise(ArgumentError) { T.new(robustness: 0) }
    assert_raise(ArgumentError) { T.new(robustness: 2.5) }
    assert_raise(ArgumentError) { T.new(query_interval: 10, query_response_interval: 10) }
  end

  def test_with
    t = T.new.with(robustness: 3)
    assert_equal 3, t.robustness
    assert_equal T.new(robustness: 3), t
    assert_not_equal T.new, t
  end
end
