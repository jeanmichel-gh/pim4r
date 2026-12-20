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

module PIM
  module Sim
    # IGMP's packets for pim4r-sim on one interface, whole: an AF_PACKET
    # socket of the IP protocol, which sends a packet with the header it
    # was given, a source of 0.0.0.0 and no Router Alert included, and
    # reads every IGMP packet on the link, a Query to a group nobody here
    # joined included. A raw IP socket would not: the kernel fills in a
    # source of 0.0.0.0, and hands up only what this host joined.
    # Measured on Linux 7.0 in two namespaces (docs/sim.md, "IGMP").
    #
    # It sends to multicast addresses only, whose link address is the
    # group's (RFC 1112 6.4): a unicast one would need ARP.
    #
    #   io = IgmpIo.new(interface: 'eth1', push: ->(job) { ... })
    #   io.start                      # read: push([:igmp, 'eth1', packet])
    #   io.send_packet(packet)        # an IPv4 packet, its header as it is
    #   io.close
    class IgmpIo
      ETH_P_IP = 0x0800
      IGMP = 2
      # sll_pkttype of a frame this host sent (linux/if_packet.h).
      OUTGOING = 4
      SOL_PACKET = 263
      PACKET_ADD_MEMBERSHIP = 1
      PACKET_MR_ALLMULTI = 2

      attr_reader :interface

      def initialize(interface:, push:, logger: nil)
        @interface = interface
        @push = push
        @logger = logger
      end

      # The link address of an IPv4 multicast group: 01:00:5e and its low
      # 23 bits (RFC 1112 6.4).
      def self.mac(group)
        a = IPAddr.new(group.to_s)
        raise ArgumentError, "#{group} is not a multicast address" unless IPAddr.new('224.0.0.0/4').include?(a)

        low = a.hton.bytes[1..]
        low[0] &= 0x7f
        [0x01, 0x00, 0x5e, *low].pack('C6')
      end

      def start
        @index = Socket.getifaddrs.find { _1.name == @interface }&.ifindex or raise Errno::ENODEV, @interface
        @sock = Socket.new(Socket::AF_PACKET, Socket::SOCK_DGRAM, [ETH_P_IP].pack('n').unpack1('S'))
        @sock.bind(sockaddr(''.b, 0))
        # struct packet_mreq: every multicast frame, on a card that would
        # filter them.
        @sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, [@index, PACKET_MR_ALLMULTI, 0, ''].pack('i S S a8'))
        @thread = Thread.new { read_loop }
        self
      end

      # Runner actions: each an Igmp::Out of this interface.
      def act(actions)
        actions.each { send_packet(_1.packet) }
        nil
      end

      def send_packet(packet)
        dst = IPAddr.ntop(packet.byteslice(16, 4))
        @sock.send(packet, 0, sockaddr(self.class.mac(dst), 6))
      end

      def close
        @sock&.close unless @sock&.closed?
        @thread&.join(1)
      end

      private

      # struct sockaddr_ll.
      def sockaddr(mac, length)
        [Socket::AF_PACKET, ETH_P_IP, @index, 1, 0, length, mac].pack('S n i S C C a8')
      end

      def read_loop
        loop do
          data, addr = @sock.recvfrom(65_535)
          next if addr.to_sockaddr.getbyte(10) == OUTGOING
          next unless data.bytesize >= 20 && data.getbyte(0) >> 4 == 4 && data.getbyte(9) == IGMP

          @push.call([:igmp, @interface, data])
        end
      rescue IOError, SystemCallError => e
        @logger&.call(:error, "IGMP on #{@interface} stopped: #{e.message}") unless @sock.closed?
      end
    end
  end
end
