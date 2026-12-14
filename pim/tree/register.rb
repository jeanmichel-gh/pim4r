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
    # The per-(S,G) Register machine at a DR, RFC 7761 4.4.1, Figure 1,
    # with its Register-Stop Timer. Each event of the figure is a method
    # of the same name, told the time; the random value of note (*) is
    # drawn by PIM::Tree and passed in. It answers what to do, as
    # symbols: :add_tunnel, :remove_tunnel, :update_tunnel and
    # :send_null_register. The tunnel is in the (S,G) olist while the
    # machine is in Join. A timer event stops its own timer first.
    class RegisterMachine
      NO_INFO = :no_info
      JOIN = :join
      JOIN_PENDING = :join_pending
      PRUNE = :prune

      # rp is RP(G) when the tunnel was last added or updated, kept by
      # PIM::Tree to see RP(G) change.
      attr_accessor :rp
      attr_reader :state, :stop_at

      # probe is Register_Probe_Time, note (**).
      def initialize(probe:)
        @probe = probe
        @state = NO_INFO
      end

      def no_info?
        @state == NO_INFO
      end

      def due
        @stop_at && [@stop_at, :register_stop_timer_expires]
      end

      # Register-Stop Timer expires: JP -> J, add the tunnel; P -> JP,
      # RST = Register_Probe_Time, send a Null-Register.
      def register_stop_timer_expires(now)
        @stop_at = nil
        case @state
        when JOIN_PENDING
          @state = JOIN
          [:add_tunnel]
        when PRUNE
          @state = JOIN_PENDING
          @stop_at = now + @probe
          [:send_null_register]
        else []
        end
      end

      # CouldRegister -> True: NI -> J, add the tunnel.
      def could_register_true(_now)
        return [] unless @state == NO_INFO

        @state = JOIN
        [:add_tunnel]
      end

      # CouldRegister -> False: J, JP and P -> NI; J removes the tunnel.
      # The timer, kept only out of NoInfo, goes too.
      def could_register_false(_now)
        was = @state
        @state = NO_INFO
        @stop_at = nil
        was == JOIN ? [:remove_tunnel] : []
      end

      # Register-Stop received: J -> P, remove the tunnel; JP -> P; both
      # set RST to t_stop, note (*).
      def register_stop_received(now, t_stop)
        return [] unless [JOIN, JOIN_PENDING].include?(@state)

        was = @state
        @state = PRUNE
        @stop_at = now + t_stop
        was == JOIN ? [:remove_tunnel] : []
      end

      # RP changed: J -> J, update the tunnel; JP and P -> J, add the
      # tunnel and cancel RST.
      def rp_changed(_now)
        case @state
        when JOIN then [:update_tunnel]
        when JOIN_PENDING, PRUNE
          @state = JOIN
          @stop_at = nil
          [:add_tunnel]
        else []
        end
      end
    end

    # KeepaliveTimer(S,G) (4.1.3), as a machine of one timer, so
    # PIM::Tree#tick fires it with the others.
    class Keepalive
      attr_reader :at

      def initialize(at)
        @at = at
      end

      def state = @at ? :running : :stopped
      def no_info? = @at.nil?
      def due = @at && [@at, :keepalive_timer_expires]

      # Restarted: "set KeepaliveTimer(S,G) to" period.
      def set(now, period)
        @at = now + period
      end

      def keepalive_timer_expires(_now)
        @at = nil
        []
      end
    end
  end
end
