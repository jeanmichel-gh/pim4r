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

require 'ipaddr'
require 'pim/codec'

module PIM
  class Tree
    # An assert metric (RFC 7761 4.6.3): the RPT bit, the metric
    # preference and the route metric, lower first; then the address of
    # the router that sent it, higher first.
    AssertMetric = Data.define(:rpt, :preference, :metric, :address) do
      # infinite_assert_metric() (4.6.3); an AssertCancel's (4.6.4).
      def self.infinite = new(true, Codec::U31, Codec::U32, '0.0.0.0')

      def infinite? = preference == Codec::U31 && metric == Codec::U32

      # This router's metric when its MRIB route has no preference or no
      # metric (routescope docs/design/pim-sm.md, "An unavailable
      # field"): it is never sent, it is better than no metric, and
      # every other metric is better than it.
      def unavailable? = preference.nil? || metric.nil?

      def better_than?(other)
        return false if unavailable?
        return true if other.unavailable?

        mine = [rpt ? 1 : 0, preference, metric]
        theirs = [other.rpt ? 1 : 0, other.preference, other.metric]
        return (mine <=> theirs).negative? unless mine == theirs

        IPAddr.new(address).to_i > IPAddr.new(other.address).to_i
      end

      def to_s = "{#{rpt ? 1 : 0},#{preference || '?'},#{metric || '?'},#{address}}"
    end

    # One interface's (S,G) or (*,G) Assert machine: Figure 8 (4.6.1) or
    # Figure 9 (4.6.2). The two differ only in NoInfo; kind is :sg or
    # :star_g. Tree classifies what it receives against the macros, as
    # the figures' column heads do, and the machine answers the actions:
    # :send_assert for A1 and A3, :send_cancel for A4, :set_spt_bit for
    # A6's last line, which Tree checks.
    #
    # The Assert Timer runs Assert_Time on a loser and Assert_Time -
    # Assert_Override_Interval on the winner, so the winner resends first.
    #
    # A machine whose own metric is unavailable yields instead
    # (routescope docs/design/pim-sm.md, "An unavailable field"): it
    # takes a valid Assert that is not an AssertCancel as the winner's,
    # where 4.6.1 would answer it, and a new Assert from that winner,
    # with the RPT bit or without, restarts Assert_Time. Tree withholds
    # what such a machine would send (#withhold).
    class AssertMachine
      NO_INFO = :no_info
      WINNER = :winner
      LOSER = :loser

      attr_reader :kind, :state, :winner, :winner_metric, :at
      # Was RPF_interface(S), or RPF_interface(RP(G)), this interface
      # when Tree last looked? For "stops being I".
      attr_accessor :upstream

      def initialize(kind, assert_time:, override_interval:)
        @kind = kind
        @state = NO_INFO
        @assert_time = assert_time
        @override_interval = override_interval
        @upstream = false
      end

      def no_info? = @state == NO_INFO

      def due = @at && [@at, :assert_timer_expires]

      # An Assert received: metric is its own, with the sender's address;
      # my is my_assert_metric for this machine; could is CouldAssert and
      # tracking AssertTrackingDesired, both on this interface; me is the
      # metric A1 stores, spt_assert_metric(S,I) or rpt_assert_metric(G,I).
      def receive(now, metric:, my:, could:, tracking:, me:)
        acceptable = !metric.infinite? && metric.better_than?(my)
        inferior = !my.infinite? && my.better_than?(metric)
        case @state
        when NO_INFO then receive_no_info(now, metric, acceptable, inferior, could, tracking, me)
        when WINNER
          if inferior then a3(now)
          elsif metric.better_than?(@winner_metric) then a2(now, metric)
          else []
          end
        when LOSER
          from_winner = metric.address == @winner
          if metric.better_than?(@winner_metric) then a2(now, metric)
          elsif from_winner && acceptable && (@kind == :star_g || !metric.rpt || me.unavailable?) then a2(now, metric)
          elsif from_winner && (inferior || metric.infinite?) then a5
          else []
          end
        end
      end

      # Data from S to G arrived on this interface, an olist interface,
      # and CouldAssert holds: A1, optimistically the winner.
      def data_arrives(now, me) = no_info? ? a1(now, me) : []

      def assert_timer_expires(now)
        case @state
        when WINNER then a3(now)
        when LOSER then a5
        else
          @at = nil
          []
        end
      end

      # CouldAssert -> FALSE, in Winner: A4, an AssertCancel.
      def could_assert_false(_now) = @state == WINNER ? a4 : []

      # In Loser, the events that end it with A5: AssertTrackingDesired
      # -> FALSE, my metric better than the winner's, the RPF interface
      # no longer this one, a Join to me here, the winner's GenID
      # changed or its Neighbor Liveness Timer expired.
      def lose_loser(_now) = @state == LOSER ? a5 : []

      # What this machine would send is withheld, its metric unavailable:
      # Winner is left as A5 leaves Loser, with no AssertCancel.
      def withhold = @state == WINNER ? forget : []

      private

      def receive_no_info(now, metric, acceptable, inferior, could, tracking, me)
        if @kind == :sg
          return yield_to(now, metric) if metric.rpt && could && me.unavailable?
          return a1(now, me) if (inferior && !metric.rpt) || (metric.rpt && could)
          return a2(now, metric) + [:set_spt_bit] if acceptable && !metric.rpt && tracking
        else
          return a1(now, me) if inferior && metric.rpt && could
          return a2(now, metric) if acceptable && metric.rpt && tracking
        end
        []
      end

      # The yield: an AssertCancel changes nothing; any other Assert is
      # the winner's, as A2 stores it.
      def yield_to(now, metric) = metric.infinite? ? [] : a2(now, metric)

      # A1: send Assert, AT = Assert_Time - Assert_Override_Interval,
      # store self as the winner, with my metric.
      def a1(now, me)
        @state = WINNER
        @winner = me.address
        @winner_metric = me
        @at = now + @assert_time - @override_interval
        [:send_assert]
      end

      # A2, and A6 but its SPT bit: store the new winner and its metric,
      # AT = Assert_Time.
      def a2(now, metric)
        @state = LOSER
        @winner = metric.address
        @winner_metric = metric
        @at = now + @assert_time
        []
      end

      # A3: send Assert, AT = Assert_Time - Assert_Override_Interval.
      def a3(now)
        @at = now + @assert_time - @override_interval
        [:send_assert]
      end

      # A4: send AssertCancel, forget.
      def a4 = forget + [:send_cancel]

      # A5: forget.
      def a5 = forget

      def forget
        @state = NO_INFO
        @winner = @winner_metric = @at = nil
        []
      end
    end
  end
end
