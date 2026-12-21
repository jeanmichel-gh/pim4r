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

require 'json'
require 'socket'
require 'io/wait'
require 'pim/version'
require 'pim/daemon/config'
require 'pim/daemon/events'

module PIM
  module Daemon
    # pim4rd's control API: one JSON object per line over a Unix socket,
    # in each direction, as bgp4rd's, isisd's and vtep4rd's, so routescope
    # and the routers read it with the same one-line client:
    #
    #   -> {"id":1,"method":"show.rpf","params":{"address":"10.0.99.50"}}
    #   <- {"id":1,"result":{...}}
    #   <- {"id":1,"error":"unknown method \"show.foo\"; this pim4rd answers ..."}
    #
    # The socket is abstract by default, "\0pim4rd", one per network
    # namespace: a second pim4rd in the namespace cannot bind it (InUse).
    #
    # Copied from ldp4r's ldp/daemon/api.rb. **A bad request must not
    # take the daemon down**: a line that is not JSON, JSON that is not an
    # object, a line longer than MAX_LINE, a method that raises and a
    # client that goes away are each answered or ignored, one connection
    # at a time. Every method runs on the Runner's loop.
    #
    # events.subscribe turns the connection into a stream, in bgp4rd's form:
    #
    #   -> {"id":2,"method":"events.subscribe","params":{"kinds":["neighbor"],"since":120}}
    #   <- {"id":2,"result":{"seq":131,"replayed":11,"kinds":["neighbor"]}}
    #   <- {"event":{"seq":121,"time":"...","level":"warn","kind":"neighbor",...}}
    #   <- {"keepalive":"2026-11-20T21:20:15.004Z","seq":131}
    #   -> {"id":3,"method":"events.unsubscribe"}
    #   <- {"id":3,"result":{"unsubscribed":true}}
    class Api
      MAX_LINE = 1 << 20
      MAX_CLIENTS = 32
      IDLE = 900
      KEEPALIVE = 15
      VERSION = 1

      # routescope docs/design/pim-sm.md, "Its API": what step 4f
      # answers, with 4g's show.mfc, the kernel's forwarding, and 5b's
      # show.bsr; config.* and clear.mroutes are not built yet.
      # policy.spt_switch and show.policy are routescope's
      # docs/design/multicast-sources.md, topic 0: the SPT policy changed
      # while pim4rd runs, as isisd's policy.ti_lfa is, outside config.*.
      METHODS = {
        'api.info' => ->(a, _p) { a.info },
        'show.neighbors' => ->(a, p) { a.on_core { |c| c.neighbors_view.select { p['interface'].nil? || _1[:interface] == p['interface'] } } },
        'show.interfaces' => ->(a, _p) { a.on_core(&:interfaces_view) },
        'show.rp' => ->(a, _p) { a.on_core(&:rp_view) },
        'show.bsr' => ->(a, _p) { a.on_core(&:bsr_view) },
        'show.rpf' => ->(a, p) { a.on_core { |c| c.rpf_view(p['address']) } },
        'show.mroutes' => ->(a, p) { a.on_core { |c| c.mroutes_view(p['group']) } },
        'show.mfc' => ->(a, p) { a.on_core { |c| c.mfc_view.select { p['group'].nil? || _1[:group] == p['group'] } } },
        'show.configuration' => ->(a, _p) { a.on_core(&:configuration) },
        # IGMP (docs/igmp.md): its interfaces, groups and counters, and a
        # group's state dropped, or every group's on an interface.
        'show.igmp_interfaces' => ->(a, p) { a.on_core { |c| c.igmp_interfaces_view.select { p['interface'].nil? || _1[:interface] == p['interface'] } } },
        'show.igmp_groups' => ->(a, p) { a.on_core { |c| c.igmp_groups_view(interface: p['interface'], group: p['group']) } },
        'show.igmp_stats' => ->(a, p) { a.on_core { |c| c.igmp_stats_view.select { p['interface'].nil? || _1[:interface] == p['interface'] } } },
        'clear.igmp' => ->(a, p) { a.clear_igmp(p) },
        'show.policy' => ->(a, _p) { a.on_core(&:policy_view) },
        'policy.spt_switch' => lambda do |a, p|
          value = p.fetch('value') { raise ArgumentError, 'policy.spt_switch needs value: first_packet or never' }
          a.on_core { |c| c.set_spt_switch(value) }
        end
      }.freeze
      STREAM_METHODS = %w[events.subscribe events.unsubscribe].freeze

      class InUse < StandardError; end

      def self.names
        (METHODS.keys + STREAM_METHODS).sort
      end

      attr_reader :path
      # The Runner, which pim4rd sets once the socket is bound.
      attr_accessor :runner

      # path: the socket, "\0name" for an abstract one. Every method
      # reads; none changes pim4rd's state, so none asks who calls.
      def initialize(runner, path:, logger: nil, keepalive: KEEPALIVE)
        @runner = runner
        @path = path
        @logger = logger
        @keepalive = keepalive
        @clients = []
        @lock = Mutex.new
      end

      def shown_path
        @path.start_with?("\0") ? "@#{@path[1..]}" : @path
      end

      def start
        @server = begin
          UNIXServer.new(@path)
        rescue Errno::EADDRINUSE
          raise InUse, "another pim4rd answers on #{shown_path}"
        end
        # Only a socket this one bound is its to delete.
        @bound = true
        @thread = Thread.new { accept_loop }
        self
      end

      def stop
        @server.close if @server && !@server.closed?
        @thread&.join(2)
        @lock.synchronize { @clients.dup }.each { |c| c.close unless c.closed? }
        File.delete(@path) if @bound && !@path.start_with?("\0") && File.socket?(@path)
        @bound = false
        self
      end

      def handle(req)
        id = req['id']
        name = req['method'].to_s
        fn = METHODS[name] || (STREAM_METHODS.include?(name) && :stream)
        return { id: id, error: "unknown method #{name.inspect}; this pim4rd answers #{Api.names.join(', ')}" } unless fn
        params = req['params'].is_a?(Hash) ? req['params'] : {}
        return { id: id, error: 'events.subscribe is a stream: send it on the socket' } if name == 'events.subscribe'
        return { id: id, result: { unsubscribed: false } } if name == 'events.unsubscribe'

        { id: id, result: fn.call(self, params) }
      rescue ArgumentError, KeyError, Config::Error => e
        { id: id, error: e.message }
      rescue StandardError => e
        log(:error, "api #{name}: #{e.class}: #{e.message}")
        { id: id, error: "internal error: #{e.class}" }
      end

      # The methods' bodies, public so METHODS can reach them.

      # The version, the methods and the event kinds, for routescope's
      # contract (routescope docs/design/api-contract.md).
      def info
        { version: PIM::VERSION, api: VERSION, methods: Api.names, event_kinds: Events::KINDS.map(&:to_s),
          event_seq: @runner.core.events.seq }
      end

      def on_core(&block)
        @runner.on_loop(&block)
      end

      # clear.igmp: interface needed, group not. Its Queries go out at
      # once, as the Runner's own actions do.
      def clear_igmp(params)
        interface = params['interface'] or raise ArgumentError, 'clear.igmp: interface is needed'
        group = params['group']
        on_core do |c|
          raise ArgumentError, "clear.igmp: IGMP does not run on #{interface}" unless c.igmp.router(interface)

          before = c.igmp_groups_view(interface: interface).size
          @runner.act(c.clear_igmp(interface, group: group))
          { interface: interface, group: group, cleared: before - c.igmp_groups_view(interface: interface).size }
        end
      end

      private

      def log(level, message)
        @logger&.call(level, message)
      end

      def accept_loop
        loop do
          client = @server.accept
          busy = @lock.synchronize { @clients.size >= MAX_CLIENTS ? true : (@clients << client && false) }
          if busy
            write(client, error: "too many connections (#{MAX_CLIENTS})")
            client.close
            next
          end
          Thread.new(client) do |c|
            serve(c)
          ensure
            @lock.synchronize { @clients.delete(c) }
            c.close unless c.closed?
          end
        end
      rescue IOError, Errno::EBADF
        nil
      end

      def serve(sock)
        while sock.wait_readable(IDLE)
          req = read_request(sock)
          next if req == :skip
          break if req.nil?

          if req['method'] == 'events.subscribe'
            stream(sock, req) or break
          else
            write(sock, handle(req))
          end
        end
      rescue IOError, SystemCallError
        nil
      end

      def read_request(sock)
        line = sock.gets(MAX_LINE) or return nil
        unless line.end_with?("\n") || line.bytesize < MAX_LINE
          write(sock, error: "request longer than #{MAX_LINE} octets")
          return nil
        end
        req = JSON.parse(line)
        return req if req.is_a?(Hash)

        write(sock, error: 'a request is a JSON object')
        :skip
      rescue JSON::ParserError => e
        write(sock, error: "bad JSON: #{e.message[0, 120]}")
        :skip
      end

      def stream(sock, req)
        events = @runner.core.events
        params = req['params'].is_a?(Hash) ? req['params'] : {}
        sub = begin
          events.subscribe(kinds: params['kinds'] && Array(params['kinds']), since: params['since'])
        rescue ArgumentError, TypeError => e
          write(sock, id: req['id'], error: e.message)
          return true
        end
        write(sock, id: req['id'], result: { seq: events.seq, replayed: sub.replayed, kinds: sub.kinds&.map(&:to_s) })
        clock = @runner.clock
        quiet_since = clock.now
        loop do
          if sock.wait_readable(0)
            r = read_request(sock)
            return false if r.nil?
            next if r == :skip

            if r['method'] == 'events.unsubscribe'
              events.unsubscribe(sub)
              sub = nil
              write(sock, id: r['id'], result: { unsubscribed: true })
              return true
            end
            write(sock, id: r['id'], error: "#{r['method']} refused: this connection is streaming events; " \
                                            'send events.unsubscribe, or use another connection')
          end
          taken = sub.take(0.2)
          taken.each { |e| write(sock, event: e.to_h) }
          quiet_since = clock.now unless taken.empty?
          next unless clock.now - quiet_since >= @keepalive

          write(sock, keepalive: clock.wall.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ'), seq: events.seq)
          quiet_since = clock.now
        end
      ensure
        events.unsubscribe(sub) if sub
      end

      def write(sock, obj)
        sock.write("#{JSON.generate(obj)}\n")
      rescue IOError, SystemCallError
        nil
      end
    end
  end
end
