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
    # The downstream per-interface Join/Prune machines of RFC 7761 4.5.1
    # to 4.5.3: one instance for each (*,G), (S,G) or (S,G,rpt) on one
    # interface. Each event of a figure is a method of the same name.
    # Each is told the time, in seconds on a monotonic clock, and
    # answers what to do, as symbols: :prune_echo, the one action these
    # figures send. The timers are clock times: the owner, PIM::Tree,
    # fires them at due.
    #
    # A timer event always stops its own timer first, so PIM::Tree#tick
    # cannot fire the same timer twice.
    #
    # A timer's time is nil when it is not running, and
    # Float::INFINITY for a Holdtime of 0xffff, which holds the state
    # "until canceled by the appropriate canceling Join/Prune message"
    # (4.9.5.1).
    class Downstream
      NO_INFO = :no_info
      JOIN = :join
      PRUNE_PENDING = :prune_pending

      # A Holdtime of 0xffff never expires (4.9.5.1).
      FOREVER = 0xffff

      attr_reader :state, :expiry_at, :prune_pending_at

      def initialize
        @state = NO_INFO
      end

      # True when the state is not NoInfo and no timer runs: the owner
      # may forget the machine.
      def no_info?
        @state == NO_INFO
      end

      # The first timer due: [time, event], or nil. The Prune-Pending
      # Timer goes first when both are due at once, so its PruneEcho is
      # sent.
      def due
        [[@prune_pending_at, :prune_pending_timer_expires], [@expiry_at, :expiry_timer_expires]]
          .select { _1.first && _1.first != Float::INFINITY }.min_by { _1.first }
      end

      # Receive Join: NI -> J and start ET; J -> J and PP -> J restart ET
      # at the larger of what is left and holdtime. PP cancels PPT
      # "without triggering an expiry event" (4.5.1, 4.5.2).
      def receive_join(now, holdtime)
        case @state
        when NO_INFO then @expiry_at = Downstream.until(now, holdtime)
        when JOIN then @expiry_at = Downstream.later(@expiry_at, now, holdtime)
        when PRUNE_PENDING
          @prune_pending_at = nil
          @expiry_at = Downstream.later(@expiry_at, now, holdtime)
        end
        @state = JOIN
        []
      end

      # Receive Prune: NI stays NI; J -> PP and start PPT, override
      # seconds from now: J/P_Override_Interval(I) when the interface
      # has more than one neighbor, else 0; PP stays PP. echo is whether
      # a PruneEcho is wanted when PPT expires: it "need not be sent on
      # an interface that contains only a single PIM neighbor" (4.5.1).
      def receive_prune(now, override:, echo:)
        return [] unless @state == JOIN

        @state = PRUNE_PENDING
        @prune_pending_at = now + override
        @echo = echo
        []
      end

      # Prune-Pending Timer Expires: PP -> NI and send PruneEcho.
      def prune_pending_timer_expires(_now)
        @prune_pending_at = nil
        return [] unless @state == PRUNE_PENDING

        echo = @echo
        clear
        echo ? [:prune_echo] : []
      end

      # Expiry Timer Expires: J -> NI, PP -> NI.
      def expiry_timer_expires(_now)
        @expiry_at = nil
        return [] if @state == NO_INFO

        clear
        []
      end

      # Clock time holdtime seconds after now; FOREVER never.
      def self.until(now, holdtime)
        holdtime == FOREVER ? Float::INFINITY : now + holdtime
      end

      # "restarted and ... set to the maximum of its current value and
      # the HoldTime" (4.5.1).
      def self.later(at, now, holdtime)
        [at || now, Downstream.until(now, holdtime)].max
      end

      private

      def clear
        @state = NO_INFO
        @expiry_at = nil
        @prune_pending_at = nil
        @echo = nil
      end
    end

    # Figure 4, (S,G,rpt): five states, two of them held only while one
    # compound Join/Prune message is read (4.5.3).
    class DownstreamRpt
      NO_INFO = :no_info
      PRUNE = :prune
      PRUNE_PENDING = :prune_pending
      PRUNE_TMP = :prune_tmp
      PRUNE_PENDING_TMP = :prune_pending_tmp

      attr_reader :state, :expiry_at, :prune_pending_at

      def initialize
        @state = NO_INFO
      end

      def no_info?
        @state == NO_INFO
      end

      # As Downstream#due. PruneTmp and Prune-Pending-Tmp last no time,
      # so no timer expires in them.
      def due
        [[@prune_pending_at, :prune_pending_timer_expires], [@expiry_at, :expiry_timer_expires]]
          .select { _1.first && _1.first != Float::INFINITY }.min_by { _1.first }
      end

      # Receive Join(*,G): P -> P', PP -> PP' while the rest of the
      # message is read.
      def receive_join_star_g(_now)
        @state = { PRUNE => PRUNE_TMP, PRUNE_PENDING => PRUNE_PENDING_TMP }.fetch(@state, @state)
        []
      end

      # Receive Join(S,G,rpt): P -> NI, PP -> NI, cancelling ET and PPT.
      def receive_join_rpt(_now)
        clear if [PRUNE, PRUNE_PENDING].include?(@state)
        []
      end

      # Receive Prune(S,G,rpt): NI -> PP, starting ET at holdtime and
      # PPT at override (as Downstream#receive_prune); P -> P, P' -> P
      # and PP' -> PP, restarting ET at the larger of what is left and
      # holdtime; PP stays PP.
      def receive_prune_rpt(now, holdtime, override:)
        case @state
        when NO_INFO
          @state = PRUNE_PENDING
          @expiry_at = Downstream.until(now, holdtime)
          @prune_pending_at = now + override
        when PRUNE, PRUNE_TMP
          @state = PRUNE
          @expiry_at = Downstream.later(@expiry_at, now, holdtime)
        when PRUNE_PENDING_TMP
          @state = PRUNE_PENDING
          @expiry_at = Downstream.later(@expiry_at, now, holdtime)
        end
        []
      end

      # End of Message: P' -> NI and PP' -> NI, cancelling the timers.
      def end_of_message(_now)
        clear if [PRUNE_TMP, PRUNE_PENDING_TMP].include?(@state)
        []
      end

      # Prune-Pending Timer Expires: PP -> P.
      def prune_pending_timer_expires(_now)
        @prune_pending_at = nil
        @state = PRUNE if @state == PRUNE_PENDING
        []
      end

      # Expiry Timer Expires: P -> NI. In PP the figure has no
      # transition, since the Prune-Pending Timer is normally shorter
      # ("the HoldTime MUST be larger than the J/P_Override_Interval(I)",
      # 4.9.5.1). When a Holdtime breaks that, ET has run out and stops;
      # the state stays PP, and P after it, until a Join moves it.
      def expiry_timer_expires(_now)
        @expiry_at = nil
        clear if @state == PRUNE
        []
      end

      private

      def clear
        @state = NO_INFO
        @expiry_at = nil
        @prune_pending_at = nil
      end
    end
  end
end
