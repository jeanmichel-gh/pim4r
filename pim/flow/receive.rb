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

require 'socket'
require 'json'
require 'optparse'
require 'pim/flow/receiver'

module PIM
  module Flow
    # pim4r-flow receive: a Receiver behind a Unix socket, one command a
    # line, answered in pim4rd's shape (docs/flow.md, "receive"). It waits
    # in one IO.select on the socket, its clients and its memberships'
    # sockets, with no timeout but the Receiver's next deadline, so an
    # idle receiver does not wake.
    module Receive
      SOCKET = '/run/pim4r-flow.sock'
      MAX_MSF = '/proc/sys/net/ipv4/igmp_max_msf'

      # The memberships' sockets, on the node's interfaces.
      class Sockets
        def open(interface:, group:, port:, mode:, sources:)
          index = Flow.ifindex(interface) or raise Errno::ENODEV, interface
          s = Socket.new(:INET, :DGRAM)
          s.setsockopt(:SOCKET, :REUSEADDR, true)
          # Bound to the group, so it takes datagrams to that group alone.
          s.bind(Socket.sockaddr_in(port, group))
          if mode == 'include'
            local = address(interface)
            sources.each { s.setsockopt(:IP, :ADD_SOURCE_MEMBERSHIP, source_mreq(group, local, _1)) }
          else
            s.setsockopt(:IP, :ADD_MEMBERSHIP, [IPAddr.new(group).hton, IPAddr.new('0.0.0.0').hton, [index].pack('i')].join)
            local = address(interface) unless sources.empty?
            sources.each { s.setsockopt(:IP, :BLOCK_SOURCE, source_mreq(group, local, _1)) }
          end
          s
        rescue StandardError
          s&.close
          raise
        end

        def close(socket) = socket.close

        private

        # Linux's struct ip_mreq_source: the group, the interface's
        # address, the source (RFC 3678 4.1.3's calls take it).
        def source_mreq(group, local, source) = [group, local, source].map { IPAddr.new(_1).hton }.join

        def address(interface)
          a = Socket.getifaddrs.find { _1.name == interface && _1.addr&.ipv4? } or
            raise Errno::EADDRNOTAVAIL, "#{interface} has no IPv4 address"
          a.addr.ip_address
        end
      end

      module_function

      def run(argv, out, clock)
        o = { socket: SOCKET, empty_exit: Receiver::EMPTY_EXIT }
        OptionParser.new do |p|
          p.banner = 'usage: pim4r-flow receive [--socket PATH] [--empty-exit S]'
          p.on('--socket PATH', "its Unix socket, #{SOCKET} by default") { o[:socket] = _1 }
          p.on('--empty-exit S', Float, 'exit after S seconds with no membership, 60 by default') { o[:empty_exit] = _1 }
        end.parse!(argv)
        raise ArgumentError, "unexpected #{argv.join(' ')}" unless argv.empty?
        raise ArgumentError, "empty-exit #{o[:empty_exit]} is out of #{Flow::LIMITS[:seconds]}" unless Flow::LIMITS[:seconds].cover?(o[:empty_exit])

        serve(o, out, clock)
      end

      def serve(o, out, clock, sockets: Sockets.new)
        path = o[:socket]
        File.unlink(path) if File.socket?(path)
        server = UNIXServer.new(path)
        File.chmod(0o600, path)
        receiver = Receiver.new(sockets: sockets, max_msf: -> { max_msf }, empty_exit: o[:empty_exit], now: clock.now)
        wake_r, wake_w = IO.pipe
        old = %w[TERM INT].to_h { |sig| [sig, trap(sig) { wake_w.write_nonblock('.', exception: false) }] }
        out.puts JSON.generate(receive: { socket: path, pid: Process.pid })
        why = loop(server, wake_r, receiver, out, clock)
        out.puts JSON.generate(exit: why)
      ensure
        old&.each { |sig, h| trap(sig, h || 'DEFAULT') }
        receiver&.close_all
        server&.close
        File.unlink(path) if path && File.socket?(path)
        [wake_r, wake_w].each { _1&.close }
      end

      # Serves until a signal, or the Receiver's empty exit: its reason.
      def loop(server, wake, receiver, out, clock)
        clients = []
        Kernel.loop do
          now = clock.now
          receiver.tick(now)
          return 'empty' if receiver.done?(now)

          at = receiver.next_wakeup
          ready, = IO.select([server, wake, *clients, *receiver.handles], nil, nil, at && [at - now, 0].max)
          Array(ready).each do |io|
            if io.equal?(wake) then return 'signal'
            elsif io.equal?(server) then clients << server.accept
            elsif clients.include?(io) then serve_client(io, receiver, out, clock) || clients.delete(io).close
            else drain(io, receiver, clock)
            end
          end
        end
      end

      # One line from a client, answered: false once it has closed.
      def serve_client(io, receiver, out, clock)
        line = io.gets or return false
        io.puts JSON.generate(answer(line, receiver, out, clock))
        true
      rescue SystemCallError, IOError
        false
      end

      # {"id":1,"method":"join","params":{...}} -> {"id":1,"result":{...}},
      # or {"id":1,"error":"...","code":"limit"}.
      def answer(line, receiver, out, clock)
        req = JSON.parse(line)
        raise Receiver::Refused.new(:invalid, 'a request is a JSON object') unless req.is_a?(Hash)

        result = receiver.command(req['method'].to_s, req['params'], clock.now)
        out.puts JSON.generate(req['method'] => result.merge(params: req['params'])) if %w[join leave].include?(req['method'])
        { id: req['id'], result: result }
      rescue JSON::ParserError
        { id: nil, error: 'a request is one JSON object a line', code: 'invalid' }
      rescue Receiver::Refused => e
        { id: req['id'], error: e.message, code: e.code.to_s }
      end

      # Every datagram waiting on a membership's socket.
      def drain(io, receiver, clock)
        Kernel.loop do
          data = io.recv_nonblock(2048, exception: false)
          break if data == :wait_readable || data.nil?

          receiver.datagram(io, data, clock.now)
        end
      rescue IOError, SystemCallError
        nil
      end

      def max_msf = File.read(MAX_MSF).to_i
    end
  end
end
