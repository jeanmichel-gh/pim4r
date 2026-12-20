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

require 'pim/daemon/core'

module PIM
  module Daemon
    # pim4rd's one thread: it owns the Core, so no lock guards the
    # protocol state (CLAUDE.md, "One thread owns the protocol state").
    # Socket threads, the route monitor and the API only
    # push work here. The loop waits on its queue until the Core's next
    # timer, never sleeps, then runs what came and what is due; a burst
    # of route changes is one refresh. Copied from ldp4r's Runner.
    #
    # Upcalls come before packets: the kernel's order. A native packet
    # and its copy in a Register reach two sockets read by two threads,
    # so the Register can reach the queue first, though the kernel saw
    # the native packet first; the RP would then forward both (4.4.2's
    # SPT bit still clear). So before each packet the Runner has the
    # kernel push what it holds (drain), and runs every upcall waiting
    # (docs/kernel.md, "The kernel's order").
    class Runner
      attr_reader :core, :clock

      # io: the sockets (Io), or anything that answers act. logger:
      # (level, message), for a job that raised. drain: called before
      # each packet, to push the upcalls the kernel holds (Kernel#drain).
      def initialize(core:, io:, logger: ->(_l, _m) {}, drain: -> {})
        @log = logger
        @core = core
        @io = io
        @drain = drain
        @clock = core.clock
        @queue = Thread::Queue.new
        @upcalls = Thread::Queue.new
        @thread = nil
      end

      # An upcall waits in a queue of its own, and wakes the loop.
      def push(item)
        return @queue.push(item) unless item[0] == :upcall

        @upcalls.push(item)
        @queue.push([:upcalls])
      end

      def start
        @thread = Thread.new { run }
        self
      end

      # Sends the Hellos with Holdtime 0, so neighbors forget this
      # router at once, then stops the loop.
      def stop
        on_loop { |c| act(c.stop) } if running?
        @queue.push([:stop])
        @thread&.join(2) || @thread&.kill
        @thread = nil
        self
      end

      def running? = @thread&.alive? || false

      # Runs the block on the loop with the Core; answers its value or
      # raises what it raised.
      def on_loop(&block)
        return block.call(@core) if @thread.nil? || Thread.current == @thread

        reply = Thread::Queue.new
        @queue.push([:call, block, reply])
        ok, value = reply.pop
        ok ? value : raise(value)
      end

      def act(actions) = @io.act(actions)

      private

      def run
        loop do
          due = @core.next_due
          wait = due ? (due - @clock.now).clamp(0, 1.0) : 1.0
          job = @queue.pop(timeout: wait)
          while job
            return if job[0] == :stop

            guard(job) { work(job) }
            job = @queue.empty? ? nil : @queue.pop
          end
          # One dump for a burst of route changes.
          if @routes_changed
            @routes_changed = false
            guard([:routes]) { act(@core.routes_changed) }
          end
          guard([:tick]) { act(@core.tick) } if @core.next_due && @core.next_due <= @clock.now
        end
      end

      # Every upcall waiting, in the kernel's order.
      def upcalls
        while (job = @upcalls.pop(timeout: 0))
          guard(job) { act(@core.upcall(*job[1..])) }
        end
      end

      # The one thread owns the protocol: a job that raises is logged, and
      # the loop goes on with the next.
      def guard(job)
        yield
      rescue StandardError => e
        what = case job[0]
               when :packet then "a packet on #{job[1]}"
               when :igmp then "an IGMP packet on #{job[1]}"
               when :upcall then "a #{job[1]} upcall on #{job[2]}"
               else job[0].to_s
               end
        @log.call(:error, "#{what}: #{e.class}: #{e.message}")
      end

      def work(job)
        case job[0]
        when :packet
          guard([:drain]) { @drain.call }
          upcalls
          act(@core.receive(job[1], job[2]))
        when :igmp then act(@core.receive_igmp(job[1], job[2]))
        when :upcalls then upcalls
        when :routes then @routes_changed = true
        when :call
          _, block, reply = job
          begin
            reply.push([true, block.call(@core)])
          rescue StandardError => e
            reply.push([false, e])
          end
        end
      end
    end
  end
end
