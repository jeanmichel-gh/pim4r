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

module PIM
  module Flow
    # A node's receiver: the groups a host joins, one socket each, and
    # the runs a scenario watches on them (routescope
    # docs/design/igmp-views.md, "One receiver per node" and "Delivery
    # to a joined receiver"). pim4r-flow receive runs it behind a Unix
    # socket (pim/flow/receive.rb).
    #
    # It keeps no clock and no socket of its own: each call is told the
    # time, and the sockets are opened and closed through +sockets+,
    # which answers open(interface:, group:, port:, mode:, sources:)
    # with a handle, or raises SystemCallError, and close(handle).
    #
    # Its limits bound its memory: MEMBERSHIPS sockets, no more sources
    # in one than the node's kernel allows a socket's filter
    # (net.ipv4.igmp_max_msf, read through +max_msf+), and WATCHES runs
    # watched at once, each two bitmaps of its count's bits.
    class Receiver
      MEMBERSHIPS = 64
      WATCHES = 16
      COUNT = 1..100_000
      DEADLINE = 0.1..3600.0
      PORT = 5000
      EMPTY_EXIT = 60.0
      # Ended watches whose reason a report can still give.
      ENDED = 64

      # A refusal: its message, and a code routescope maps to an answer
      # (limit: 422, invalid: 400, not_found: 404).
      class Refused < StandardError
        attr_reader :code

        def initialize(code, message)
          super(message)
          @code = code
        end
      end

      Membership = Struct.new(:id, :interface, :group, :port, :mode, :sources, :handle, :since, keyword_init: true) do
        def filter = [mode, sources]

        def to_h(now) = { id: id, interface: interface, group: group, port: port, mode: mode, sources: sources, age: (now - since).round(1) }
      end

      # A watched run: two bitmaps of count bits, the numbers seen and
      # those seen again, so a late copy of any number is a duplicate.
      class Watch
        attr_reader :membership, :run, :count, :deadline, :out_of_range

        def initialize(membership, run, count, deadline, now)
          @membership = membership
          @run = run
          @count = count
          @deadline = deadline
          @start = now
          @seen = "\0".b * ((count + 7) / 8)
          @again = "\0".b * ((count + 7) / 8)
          @out_of_range = 0
          @first = @last = nil
        end

        def take(seq, now)
          @first ||= now
          @last = now
          return @out_of_range += 1 unless seq.between?(1, @count)

          i = seq - 1
          bit = 0x80 >> (i % 8)
          map = (@seen.getbyte(i / 8) & bit).zero? ? @seen : @again
          map.setbyte(i / 8, map.getbyte(i / 8) | bit)
        end

        def report
          seen = numbers(@seen)
          { received: seen.size, lost: ranges(lost(seen)), duplicates: numbers(@again), out_of_range: @out_of_range,
            first_at: @first && (@first - @start).round(3), last_at: @last && (@last - @start).round(3) }
        end

        private

        def numbers(map)
          map.unpack1('B*').each_char.with_index.filter_map { |c, i| i + 1 if c == '1' && i < @count }
        end

        def lost(seen)
          have = seen.to_h { [_1, true] }
          (1..@count).reject { have[_1] }
        end

        # 1, 2, 3, 5 as "1-3, 5", as routescope's Multicast.ranges.
        def ranges(list)
          list.slice_when { |a, b| b != a + 1 }.map { _1.size > 1 ? "#{_1.first}-#{_1.last}" : _1.first.to_s }.join(', ')
        end
      end

      def initialize(sockets:, max_msf:, empty_exit: EMPTY_EXIT, now: 0.0)
        @sockets = sockets
        @max_msf = max_msf
        @empty_exit = empty_exit
        @memberships = {} # [interface, group] => Membership
        @watches = {} # [membership id, run] => Watch
        @ended = {} # [membership id, run] => why its watch ended
        @next_id = 0
        @unwatched = 0
        @empty_since = now
      end

      attr_reader :unwatched

      # One command, a method and its params: its answer, a Hash, or
      # Refused.
      def command(method, params, now)
        params ||= {}
        raise Refused.new(:invalid, 'params is a JSON object') unless params.is_a?(Hash)

        params = params.transform_keys(&:to_s)
        case method
        when 'join' then join(params, now)
        when 'leave' then leave(params, now)
        when 'list' then list(now)
        when 'watch' then watch(params, now)
        when 'unwatch' then unwatch(params)
        when 'report' then report(params)
        else raise Refused.new(:invalid, "unknown method #{method.inspect}: join, leave, list, watch, unwatch, report")
        end
      end

      # A datagram that came on +handle+'s socket.
      def datagram(handle, data, now)
        m = @memberships.values.find { _1.handle.equal?(handle) } or return
        run, seq = Flow.parse(data)
        return unless seq

        w = @watches[[m.id, run]]
        w ? w.take(seq, now) : @unwatched += 1
      end

      # Ends the watches whose deadline passed.
      def tick(now)
        @watches.select { |_, w| w.deadline <= now }.each_key { end_watch(_1, 'its deadline passed') }
      end

      # When to be called again, with nothing to read: the next watch
      # deadline, or the empty exit; nil for never.
      def next_wakeup
        [*@watches.values.map(&:deadline), (@empty_since + @empty_exit if @empty_since)].compact.min
      end

      # True once it has held no membership for the empty exit's time.
      def done?(now) = !@empty_since.nil? && now - @empty_since >= @empty_exit

      def handles = @memberships.values.map(&:handle)

      # The socket of membership +id+, or nil.
      def handle_of(id)
        n = Integer(id, exception: false) or return nil
        @memberships.values.find { _1.id == n }&.handle
      rescue TypeError
        nil
      end

      # Closes every socket, for the program's end.
      def close_all
        @memberships.each_value { @sockets.close(_1.handle) }
        @memberships.clear
        @watches.clear
      end

      private

      def join(p, now)
        interface = p['interface'] or raise Refused.new(:invalid, 'join needs an interface')
        interface = string(interface, 'interface')
        group = multicast(p['group'])
        port = Integer(p.fetch('port', PORT)) rescue raise(Refused.new(:invalid, "port #{p['port'].inspect} is no port")) # rubocop:disable Style/RescueModifier
        raise Refused.new(:invalid, "port #{port} is out of 1..65535") unless port.between?(1, 65_535)

        mode = p.fetch('mode', 'exclude').to_s
        raise Refused.new(:invalid, "mode #{mode.inspect} is neither include nor exclude") unless %w[include exclude].include?(mode)

        raise Refused.new(:invalid, 'sources is a list') unless p['sources'].nil? || p['sources'].is_a?(Array)

        sources = Array(p['sources']).map { unicast(_1) }.uniq.sort_by { IPAddr.new(_1).to_i }
        raise Refused.new(:invalid, 'include needs at least one source: an empty include is a leave') if mode == 'include' && sources.empty?

        key = [interface, group]
        old = @memberships[key]
        return { membership: old.id, changed: false } if old && old.filter == [mode, sources] && old.port == port

        check_limits(old, sources)
        # Make before break: the new socket first, then the old one
        # closed, so the group never leaves the interface (RFC 9776 3.2:
        # the interface's state is the merge of its sockets').
        handle = @sockets.open(interface: interface, group: group, port: port, mode: mode, sources: sources)
        m = Membership.new(id: @next_id += 1, interface: interface, group: group, port: port, mode: mode, sources: sources,
                           handle: handle, since: now)
        @memberships[key] = m
        @empty_since = nil
        if old
          gone(old, 'its filter changed')
          @sockets.close(old.handle)
        end
        { membership: m.id, changed: true, replaced: old&.id }
      rescue SystemCallError => e
        raise Refused.new(:invalid, "#{interface}: #{group}: #{e.message}")
      end

      def leave(p, now)
        interface = string(p['interface'], 'interface')
        group = multicast(p['group'])
        m = @memberships.delete([interface, group])
        return { left: nil } unless m

        gone(m, 'it was left')
        @sockets.close(m.handle)
        @empty_since = now if @memberships.empty?
        { left: m.id }
      end

      def list(now)
        { memberships: @memberships.values.map { _1.to_h(now) },
          watches: @watches.values.map { { membership: _1.membership, run: _1.run, count: _1.count } },
          unwatched: @unwatched, limits: { memberships: MEMBERSHIPS, watches: WATCHES, sources: @max_msf.call } }
      end

      def watch(p, now)
        m = membership(p)
        run = run(p)
        count = Integer(p['count']) rescue raise(Refused.new(:invalid, "count #{p['count'].inspect} is no number")) # rubocop:disable Style/RescueModifier
        raise Refused.new(:invalid, "count #{count} is out of #{COUNT}") unless COUNT.cover?(count)

        seconds = Float(p['deadline']) rescue raise(Refused.new(:invalid, "deadline #{p['deadline'].inspect} is no number")) # rubocop:disable Style/RescueModifier
        raise Refused.new(:invalid, "deadline #{seconds} is out of #{DEADLINE}") unless DEADLINE.cover?(seconds)

        key = [m.id, run]
        return { watching: true, already: true } if @watches.key?(key)
        raise Refused.new(:limit, "#{WATCHES} runs are watched at once, the limit; none is evicted") if @watches.size >= WATCHES

        @ended.delete(key)
        @watches[key] = Watch.new(m.id, run, count, now + seconds, now)
        { watching: true, already: false }
      end

      def unwatch(p)
        key = [Integer(p['membership']), run(p)]
        return { unwatched: false, why: 'not watched' } unless @watches.key?(key)

        end_watch(key, 'it was unwatched')
        { unwatched: true }
      rescue ArgumentError, TypeError
        raise Refused.new(:invalid, "membership #{p['membership'].inspect} is no number")
      end

      def report(p)
        key = [Integer(p['membership']), run(p)]
        w = @watches[key]
        if w
          end_watch(key, 'its watch was reported')
          return { counted: w.report.merge(run: w.run, count: w.count) }
        end

        { unavailable: @ended[key] || 'it was never watched' }
      rescue ArgumentError, TypeError
        raise Refused.new(:invalid, "membership #{p['membership'].inspect} is no number")
      end

      def check_limits(old, sources)
        if old.nil? && @memberships.size >= MEMBERSHIPS
          raise Refused.new(:limit, "#{MEMBERSHIPS} memberships on this node, the limit; #{@memberships.size + 1} asked")
        end

        msf = @max_msf.call
        return if sources.size <= msf

        raise Refused.new(:limit, "#{sources.size} sources, over the kernel's #{msf} for one socket (net.ipv4.igmp_max_msf)")
      end

      def membership(p)
        id = Integer(p['membership']) rescue raise(Refused.new(:invalid, "membership #{p['membership'].inspect} is no number")) # rubocop:disable Style/RescueModifier
        @memberships.values.find { _1.id == id } or raise Refused.new(:not_found, "no membership #{id}")
      end

      def run(p)
        r = p['run'].to_s
        raise Refused.new(:invalid, "run #{r.inspect} is not a hex word") unless r.match?(/\A\h{1,32}\z/)

        r
      end

      # Its watches end with it.
      def gone(m, why)
        @watches.keys.select { _1.first == m.id }.each { end_watch(_1, "the membership is gone: #{why}") }
      end

      def end_watch(key, why)
        @watches.delete(key)
        @ended.delete(key)
        @ended[key] = why
        @ended.delete(@ended.keys.first) while @ended.size > ENDED
      end

      def string(value, name)
        raise Refused.new(:invalid, "#{name} is a string") unless value.is_a?(String)

        value
      end

      def multicast(address)
        a = IPAddr.new(address.to_s) rescue nil # rubocop:disable Style/RescueModifier
        raise Refused.new(:invalid, "#{address.inspect} is no IPv4 multicast group") unless a&.ipv4? && IPAddr.new('224.0.0.0/4').include?(a)

        a.to_s
      end

      def unicast(address)
        a = IPAddr.new(address.to_s) rescue nil # rubocop:disable Style/RescueModifier
        unless a&.ipv4? && !IPAddr.new('224.0.0.0/3').include?(a) && !a.to_s.start_with?('0.')
          raise Refused.new(:invalid, "#{address.inspect} is no IPv4 unicast source")
        end

        a.to_s
      end
    end
  end
end
