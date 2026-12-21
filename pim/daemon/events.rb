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
  module Daemon
    # One event, in bgp4r's shape (bgp4r bgp/events.rb), so routescope
    # reads pim4rd's stream as it reads bgp4rd's. Copied from ldp4r's
    # ldp/daemon/events.rb:
    #
    #   {"seq":121,"time":"2026-12-15T21:20:00.123Z","level":"info",
    #    "kind":"neighbor","peer":"10.0.12.2","message":"...","data":{...}}
    #
    # peer is the PIM neighbor's address, when there is one. data holds
    # the rest, the interface among it.
    Event = Struct.new(:seq, :time, :level, :kind, :peer, :message, :data) do
      def iso_time
        time.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ')
      end

      def to_h
        { seq: seq, time: iso_time, level: level.to_s, kind: kind.to_s, peer: peer, message: message, data: data || {} }
      end
    end

    # The events pim4rd keeps and streams: a backlog for since, and one
    # queue per subscriber. Thread safe: the daemon's thread publishes,
    # the API's threads read.
    #
    # The clock is a callable answering the wall time for the event's
    # time field: the daemon's clock's wall, never Time.now here.
    #
    # A reader that asks since a sequence no longer kept, or that reads
    # too slowly, gets an overflow event saying how many it lost, as
    # bgp4rd's do: a quiet stream and a lossy one must not look alike.
    class Events
      # pim4rd's kinds (routescope docs/design/pim-sm.md, events.subscribe):
      # - neighbor: a PIM neighbor up, down or restarted, an address
      #   claimed by two;
      # - dr: the DR of an interface changed;
      # - join_prune: a Join/Prune sent;
      # - mroute: an upstream or downstream machine changed state;
      # - register: a Register machine changed state, a Register or
      #   Register-Stop sent;
      # - assert: an Assert machine changed state, an Assert sent;
      # - mrib_unavailable: an Assert withheld, yielded or a duplicate
      #   counted, for a route with no preference or metric;
      # - finding: what PIM::Validation found in a message received;
      # - mfc: a kernel entry set or removed;
      # - spt: an (S,G) moved to the source tree, its SPT bit set;
      # - rpf_missing: an entry removed, since no route leads to S or
      #   RP(G).
      # - bsr: the BSR machine moved or follows another BSR, or a
      #   Bootstrap or C-RP-Adv was dropped (Core::QUIET's reasons are
      #   only counted);
      # - rp: a group range's RP added, changed, removed or expired, from
      #   the BSR.
      # - policy: a policy changed while pim4rd runs, by policy.spt_switch:
      #   the value, the one before and the file's.
      # - igmp: a group joined, left or changed on an interface, a querier
      #   change, an older Query heard, a group's compatibility mode or
      #   the timers in use changed, a group left out by max_groups
      #   (docs/igmp.md). IGMP's findings are kind finding, with protocol
      #   igmp in their data.
      # pim4r-sim will pass its own; overflow is always among them.
      KINDS = %i[neighbor dr join_prune mroute register assert mrib_unavailable finding mfc spt rpf_missing bsr rp
                 igmp policy overflow].freeze
      BACKLOG = 2000
      MAX_QUEUE = 10_000

      attr_reader :backlog_limit, :kinds

      def initialize(clock:, backlog: BACKLOG, max_queue: MAX_QUEUE, kinds: KINDS)
        @kinds = (kinds.map(&:to_sym) | [:overflow]).freeze
        @backlog_limit = backlog
        @max_queue = max_queue
        @clock = clock
        @seq = 0
        @kept = []
        @subs = []
        @lock = Mutex.new
      end

      def seq
        @lock.synchronize { @seq }
      end

      def publish(kind, message, level: :info, peer: nil, data: {})
        raise ArgumentError, "unknown event kind #{kind.inspect}; kinds: #{@kinds.join(', ')}" unless @kinds.include?(kind)

        @lock.synchronize do
          ev = Event.new(@seq += 1, @clock.call, level, kind, peer, message, data)
          @kept << ev
          @kept.shift(@kept.size - @backlog_limit) if @kept.size > @backlog_limit
          @subs.each { |s| s.push(ev) }
          ev
        end
      end

      # The kept events after +n+, with an overflow first when some after
      # +n+ are no longer kept.
      def since(n)
        @lock.synchronize { _since(n) }
      end

      # A Subscription; +since+ replays what is kept after it.
      def subscribe(kinds: nil, since: nil)
        kinds = kinds&.map(&:to_sym)
        unknown = Array(kinds) - @kinds
        raise ArgumentError, "unknown event kind #{unknown.join(', ')}; kinds: #{@kinds.join(', ')}" unless unknown.empty?

        @lock.synchronize do
          sub = Subscription.new(kinds, @max_queue, @clock)
          _since(since).each { |e| sub.push(e) } unless since.nil?
          sub.replayed!
          @subs << sub
          sub
        end
      end

      def unsubscribe(sub)
        @lock.synchronize { @subs.delete(sub) }
        nil
      end

      def subscribers
        @lock.synchronize { @subs.size }
      end

      private

      def _since(n)
        n = Integer(n)
        out = @kept.select { |e| e.seq > n }
        first = @kept.first&.seq || (@seq + 1)
        lost = [first - n - 1, 0].max
        lost = [lost, @seq - n].min
        return out if lost.zero?

        [Event.new(nil, @clock.call, :warn, :overflow, nil, "#{lost} event(s) missed: they are no longer kept",
                   { reason: 'backlog', lost: lost })] + out
      end

      # One reader's queue. take answers the events waiting, waiting up to
      # +timeout+ for the first.
      class Subscription
        attr_reader :kinds, :replayed

        def initialize(kinds, limit, clock)
          @kinds = kinds
          @limit = limit
          @clock = clock
          @queue = []
          @missed = 0
          @lock = Mutex.new
          @ready = ConditionVariable.new
        end

        def push(ev)
          return if @kinds && !@kinds.include?(ev.kind) && ev.kind != :overflow

          @lock.synchronize do
            if @queue.size >= @limit
              @missed += 1
            else
              @queue << ev
            end
            @ready.signal
          end
        end

        def replayed!
          @lock.synchronize { @replayed = @queue.size }
        end

        def take(timeout)
          @lock.synchronize do
            @ready.wait(@lock, timeout) if @queue.empty? && @missed.zero?
            out = @queue.dup
            @queue.clear
            if @missed.positive?
              out.unshift(Event.new(nil, @clock.call, :warn, :overflow, nil,
                                    "#{@missed} event(s) dropped: reading too slowly",
                                    { reason: 'slow_reader', lost: @missed }))
              @missed = 0
            end
            out
          end
        end
      end
    end
  end
end
