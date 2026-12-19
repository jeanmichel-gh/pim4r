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

module IGMP
  # The timers and counters of RFC 9776 section 8, as configured, and
  # the intervals derived from them. Times are seconds.
  #
  #   t = Timers.new                       # the defaults
  #   t.group_membership_interval          # => 270.0, 2 x 125 + 2 x 10
  #   t.with(robustness: 3, query_interval: 60).group_membership_interval
  #                                        # => 200.0
  #
  # A Querier keeps the values it adopts from the Queries it hears
  # (4.1.6, 4.1.7) in a Timers of its own, made by with; the configured
  # ones stay, for a QRV or QQI of zero. Building one checks only what
  # 8 says must hold: a robustness of at least 1, and a Query Response
  # Interval below the Query Interval (8.3).
  class Timers
    # 8.1, 8.2, 8.3, 8.8, 8.11.
    ROBUSTNESS = 2
    QUERY_INTERVAL = 125
    QUERY_RESPONSE_INTERVAL = 10.0
    LAST_MEMBER_QUERY_INTERVAL = 1.0
    UNSOLICITED_REPORT_INTERVAL = 1.0

    FIELDS = %i[robustness query_interval query_response_interval last_member_query_interval
                last_member_query_count startup_query_interval startup_query_count
                unsolicited_report_interval].freeze

    attr_reader(*FIELDS)

    # robustness                    8.1: never 0; 1 is allowed, a SHOULD NOT
    # query_interval                8.2
    # query_response_interval       8.3, the Max Response Time of General Queries
    # last_member_query_interval    8.8, that of specific Queries
    # last_member_query_count       8.9; the robustness when nil
    # startup_query_interval        8.6; a quarter of the Query Interval when nil
    # startup_query_count           8.7; the robustness when nil
    # unsolicited_report_interval   8.11, a host's
    def initialize(robustness: ROBUSTNESS, query_interval: QUERY_INTERVAL,
                   query_response_interval: QUERY_RESPONSE_INTERVAL,
                   last_member_query_interval: LAST_MEMBER_QUERY_INTERVAL, last_member_query_count: nil,
                   startup_query_interval: nil, startup_query_count: nil,
                   unsolicited_report_interval: UNSOLICITED_REPORT_INTERVAL)
      raise ArgumentError, "robustness #{robustness.inspect} is not a whole number of 1 or more (8.1)" \
        unless robustness.is_a?(Integer) && robustness >= 1
      raise ArgumentError, "query_response_interval #{query_response_interval} is not below " \
                           "query_interval #{query_interval} (8.3)" unless query_response_interval < query_interval

      @robustness = robustness
      @query_interval = query_interval
      @query_response_interval = Float(query_response_interval)
      @last_member_query_interval = Float(last_member_query_interval)
      @last_member_query_count = last_member_query_count
      @startup_query_interval = startup_query_interval
      @startup_query_count = startup_query_count
      @unsolicited_report_interval = Float(unsolicited_report_interval)
    end

    # A copy with some values changed.
    def with(**changes)
      Timers.new(**to_h.merge(changes))
    end

    def to_h
      FIELDS.to_h { [_1, instance_variable_get("@#{_1}")] }
    end

    def ==(other)
      other.is_a?(Timers) && to_h == other.to_h
    end

    # 8.4: (RV x QI) + (2 x QRI).
    def group_membership_interval
      (@robustness * @query_interval) + (2 * @query_response_interval)
    end

    # 8.5: (RV x QI) + (0.5 x QRI).
    def other_querier_present_interval
      (@robustness * @query_interval) + (0.5 * @query_response_interval)
    end

    # 8.6: a quarter of the Query Interval, unless configured.
    def startup_query_interval_value
      Float(@startup_query_interval || (@query_interval / 4.0))
    end

    # 8.7: the robustness, unless configured.
    def startup_query_count_value
      @startup_query_count || @robustness
    end

    # 8.9: the robustness, unless configured.
    def last_member_query_count_value
      @last_member_query_count || @robustness
    end

    # 8.10: LMQI x LMQC. The Query Interval plays no part in it.
    def last_member_query_time
      @last_member_query_interval * last_member_query_count_value
    end

    # 8.12, a host's: RV x QI plus 10 times the Max Response Time of the
    # last Query heard, in seconds, as the text reads. RV and QI are the
    # host's own, the defaults the RFC recommends, since a host does not
    # know the router's.
    def older_version_querier_present_interval(max_resp)
      (@robustness * @query_interval) + (10 * max_resp)
    end

    # 8.13: (RV x QI) + QRI.
    def older_host_present_interval
      (@robustness * @query_interval) + @query_response_interval
    end
  end
end
