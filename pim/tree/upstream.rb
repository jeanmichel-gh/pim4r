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

module PIM
  class Tree
    # The upstream (*,G) and (S,G) machines of RFC 7761 4.5.4 and 4.5.5,
    # Figures 5 and 6: one instance for each (*,G) or (S,G). The two
    # figures differ only in their events, so one class holds both; the
    # (S,G) events that see another tree's Prune are see_prune_rpt and
    # see_prune_star.
    #
    # Each event of a figure is a method of the same name. Each is told
    # the time, and the random intervals the RFC draws (t_override,
    # t_joinsuppress) are drawn by the owner, PIM::Tree, and passed in.
    # It answers what to send, as symbols: :send_join, :send_prune and,
    # on an RPF' change, :send_join and :send_prune_old. PIM::Tree knows
    # where: RPF'. The Join Timer is a clock time; PIM::Tree fires it at
    # due. A timer event stops its own timer first.
    class Upstream
      NOT_JOINED = :not_joined
      JOINED = :joined

      # rpf is the RPF' this machine last sent to, kept by PIM::Tree to
      # see RPF' change; spt_bit is SPTbit(S,G), set by Tree's
      # Update_SPTbit (4.2.2) and A6 (4.6.1), and cleared here when an
      # (S,G) machine leaves Joined.
      attr_accessor :rpf, :spt_bit
      # RPF' with no assert state, the MRIB's neighbor, when last seen:
      # an RPF' change with this unchanged is due to an Assert.
      attr_accessor :rpf_mrib
      attr_reader :state, :join_at

      # period is t_periodic (4.11).
      def initialize(period:)
        @period = period
        @state = NOT_JOINED
        @spt_bit = false
      end

      def joined?
        @state == JOINED
      end

      # NotJoined holds nothing: the owner may forget the machine.
      def no_info?
        !joined?
      end

      def due
        @join_at && [@join_at, :join_timer_expires]
      end

      # JoinDesired -> True: NJ -> J, send Join, JT = t_periodic.
      def join_desired_true(now)
        return [] if joined?

        @state = JOINED
        @join_at = now + @period
        [:send_join]
      end

      # JoinDesired -> False: J -> NJ, send Prune, cancel JT; and for
      # (S,G), SPTbit(S,G) = FALSE.
      def join_desired_false(_now)
        return [] unless joined?

        @state = NOT_JOINED
        @join_at = nil
        @spt_bit = false
        [:send_prune]
      end

      # Timer Expires: send Join, JT = t_periodic.
      def join_timer_expires(now)
        @join_at = nil
        return [] unless joined?

        @join_at = now + @period
        [:send_join]
      end

      # See Join to RPF': "If the Join Timer is set to expire in less
      # than t_joinsuppress seconds, reset it so that it expires after
      # t_joinsuppress seconds."
      def see_join(now, t_joinsuppress)
        @join_at = now + t_joinsuppress if joined? && @join_at < now + t_joinsuppress
        []
      end

      # See Prune to RPF': decrease JT to t_override.
      def see_prune(now, t_override) = decrease(now, t_override)

      # (S,G) only: See Prune(S,G,rpt) to RPF'(S,G).
      def see_prune_rpt(now, t_override) = decrease(now, t_override)

      # (S,G) only: See Prune(*,G) to RPF'(S,G).
      def see_prune_star(now, t_override) = decrease(now, t_override)

      # RPF' changes due to an Assert: decrease JT to t_override.
      def rpf_changes_due_to_assert(now, t_override) = decrease(now, t_override)

      # RPF' GenID changes: decrease JT to t_override.
      def genid_changes(now, t_override) = decrease(now, t_override)

      # RPF' changes not due to an Assert: send Join to the new RPF' and
      # Prune to the old one, JT = t_periodic.
      def rpf_changes_not_due_to_assert(now)
        return [] unless joined?

        @join_at = now + @period
        %i[send_join send_prune_old]
      end

      private

      # "If the Join Timer is set to expire in more than t_override
      # seconds, reset it so that it expires after t_override seconds."
      def decrease(now, t_override)
        @join_at = now + t_override if joined? && @join_at > now + t_override
        []
      end
    end

    # The upstream (S,G,rpt) machine of RFC 7761 4.5.7, Figure 7, for
    # triggered messages, with its Override Timer. It answers
    # :send_prune_rpt or :send_join_rpt; PIM::Tree sends them to
    # RPF'(S,G,rpt), and the Join an expired Override Timer asks for
    # only when RPF'(S,G,rpt) is RPF'(*,G). A timer event stops its own
    # timer first.
    class UpstreamRpt
      RPT_NOT_JOINED = :rpt_not_joined
      PRUNED = :pruned
      NOT_PRUNED = :not_pruned

      # What PIM::Tree last saw of the macros this machine's events are
      # edges of: a Hash.
      attr_accessor :seen
      attr_reader :state, :override_at

      def initialize(state = RPT_NOT_JOINED)
        @state = state
      end

      def due
        @override_at && [@override_at, :override_timer_expires]
      end

      # PruneDesired(S,G,rpt) -> True: NJ -> P; NP -> P, send
      # Prune(S,G,rpt) and cancel OT. From NJ the Prune goes in the
      # Join(*,G) (4.5.6).
      def prune_desired_true(_now)
        case @state
        when RPT_NOT_JOINED
          @state = PRUNED
          []
        when NOT_PRUNED
          @state = PRUNED
          @override_at = nil
          [:send_prune_rpt]
        else []
        end
      end

      # PruneDesired(S,G,rpt) -> False, read as "AND RPTJoinDesired(G)":
      # P -> NP, send Join(S,G,rpt).
      def prune_desired_false(_now)
        return [] unless @state == PRUNED

        @state = NOT_PRUNED
        [:send_join_rpt]
      end

      # RPTJoinDesired(G) -> False: P -> NJ; NP -> NJ, cancel OT.
      def rpt_join_desired_false(_now)
        @override_at = nil
        @state = RPT_NOT_JOINED
        []
      end

      # inherited_olist(S,G,rpt) -> non-NULL: NJ -> NP.
      def inherited_olist_rpt_non_null(_now)
        @state = NOT_PRUNED if @state == RPT_NOT_JOINED
        []
      end

      # Override Timer expires, in NP: send Join(S,G,rpt), leave OT
      # unset.
      def override_timer_expires(_now)
        @override_at = nil
        @state == NOT_PRUNED ? [:send_join_rpt] : []
      end

      # In NP, See Prune(S,G,rpt) to RPF'(S,G,rpt): OT = min(OT,
      # t_override).
      def see_prune_rpt(now, t_override) = sooner(now, t_override)

      # In NP, See Prune(S,G) to RPF'(S,G,rpt): the same.
      def see_prune_sg(now, t_override) = sooner(now, t_override)

      # In NP, RPF'(S,G,rpt) -> RPF'(*,G): the same.
      def rpf_rpt_changes_to_rpf_star(now, t_override) = sooner(now, t_override)

      # In NP, See Join(S,G,rpt) to RPF'(S,G,rpt): cancel OT.
      def see_join_rpt(_now)
        @override_at = nil if @state == NOT_PRUNED
        []
      end

      private

      # "min(not-running, t_override) = t_override".
      def sooner(now, t_override)
        return [] unless @state == NOT_PRUNED

        at = now + t_override
        @override_at = at if @override_at.nil? || at < @override_at
        []
      end
    end
  end
end
