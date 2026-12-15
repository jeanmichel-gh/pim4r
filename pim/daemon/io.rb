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
require 'ipaddr'
require 'pim/codec'
require 'pim/tree'
require 'pim/daemon/core'

module PIM
  module Daemon
    # pim4rd's sockets (routescope docs/design/pim-sm.md, "The daemon"):
    # a raw socket of protocol 103 per interface, bound to it with
    # SO_BINDTODEVICE and joined to ALL-PIM-ROUTERS there, which reads
    # what arrives on that interface alone; and one raw socket, bound to
    # none, for the unicast Registers and Register-Stops, which the
    # kernel routes. That one reads copies of every PIM packet too: a
    # thread reads and drops them, so its queue never fills.
    #
    # A thread per socket pushes [:packet, interface, octets] to the
    # Runner; act sends what Core answered. A send that fails is logged,
    # not raised: a LAN that went away must not stop the daemon.
    class Io
      TTL = 1

      # interfaces: name => address. push: called with each packet read.
      # sockets: name => a socket, for a test; opened otherwise.
      def initialize(interfaces:, push:, logger: ->(_l, _m) {}, sockets: nil, unicast: nil)
        @interfaces = interfaces
        @push = push
        @log = logger
        @socks = sockets
        @unicast = unicast
        @threads = []
        @all = Socket.sockaddr_in(0, Core::ALL_PIM_ROUTERS)
      end

      def start
        @socks ||= @interfaces.to_h { |name, address| [name, open(name, address)] }
        @unicast ||= Socket.new(:INET, :RAW, Codec::PROTOCOL)
        @socks.each { |name, s| @threads << reader(name, s) }
        @threads << reader(nil, @unicast)
        self
      end

      def act(actions)
        actions.each do |a|
          case a
          when Core::Multicast
            sock = @socks.fetch(a.interface)
            sock.send(a.message.encode(src: a.src, dst: Core::ALL_PIM_ROUTERS), 0, @all)
          when Tree::Unicast
            # The source as Tree asks, an RP's loopback for a
            # Register-Stop: IP_PKTINFO's ipi_spec_dst.
            src = Addrinfo.ip(a.src)
            @unicast.sendmsg(a.message.encode, 0, Socket.sockaddr_in(0, a.dst),
                             Socket::AncillaryData.ip_pktinfo(src, 0, src))
          end
        rescue SystemCallError, IOError, KeyError => e
          @log.call(:warn, "#{a}: not sent: #{e.message}")
        end
      end

      def close
        (@socks&.values.to_a + [@unicast].compact).each { _1.close unless _1.closed? }
        @threads.each { _1.join(1) || _1.kill }
        @threads = []
      end

      private

      def open(name, address)
        s = Socket.new(:INET, :RAW, Codec::PROTOCOL)
        s.setsockopt(:SOCKET, :BINDTODEVICE, name)
        s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(address).hton)
        s.setsockopt(:IP, :MULTICAST_TTL, [TTL].pack('i'))
        s.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
        s.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new(Core::ALL_PIM_ROUTERS).hton + IPAddr.new(address).hton)
        s
      rescue SystemCallError => e
        s&.close
        raise e.class, "interface #{name}: #{e.message}"
      end

      # interface nil: the unicast socket's copies, dropped.
      def reader(interface, sock)
        Thread.new do
          loop do
            data = sock.recv(65_535)
            @push.call([:packet, interface, data]) if interface
          end
        rescue IOError, SystemCallError => e
          @log.call(:error, "#{interface || 'unicast'}: reading stopped: #{e.message}") unless sock.closed?
        end
      end
    end
  end
end
