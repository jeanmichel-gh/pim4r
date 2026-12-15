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

module PIM
  module Daemon
    # Sends an IP packet, its header as it is, out of one interface:
    # the inner packet of a Register the RP forwards itself (4.4.2), on
    # each interface of inherited_olist(S,G,rpt). A raw socket of
    # IPPROTO_RAW, so the kernel adds no header, bound to the interface.
    # docs/kernel.md says what the kernel does with it.
    #
    #   d = Deliver.new
    #   packet = Deliver.forwarded(inner) or return  # TTL down by one
    #   d.send_on('eth1', packet)
    class Deliver
      # The packet as a router forwards it: its TTL one less and its
      # header checksum made again; nil when its TTL is 1 or less, as
      # the kernel's VIF threshold of 1 drops it.
      def self.forwarded(packet)
        return nil if packet.bytesize < 20 || packet.getbyte(8) <= 1

        ihl = (packet.getbyte(0) & 0x0f) * 4
        header = packet.byteslice(0, ihl).b
        header.setbyte(8, header.getbyte(8) - 1)
        header.setbyte(10, 0)
        header.setbyte(11, 0)
        sum = Codec.checksum(header)
        header.setbyte(10, sum >> 8)
        header.setbyte(11, sum & 0xff)
        header + packet.byteslice(ihl..).b
      end

      def initialize
        @socks = {}
      end

      def send_on(interface, packet)
        dst = Socket.sockaddr_in(0, IPAddr.new_ntoh(packet.byteslice(16, 4)).to_s)
        sock(interface).send(packet, 0, dst)
      end

      def close
        @socks.each_value { _1.close unless _1.closed? }
        @socks.clear
      end

      private

      def sock(interface)
        @socks[interface] ||= begin
          s = Socket.new(:INET, :RAW, Socket::IPPROTO_RAW)
          s.setsockopt(:SOCKET, :BINDTODEVICE, interface)
          index = Socket.getifaddrs.find { _1.name == interface }&.ifindex or raise Errno::ENODEV, interface
          # struct ip_mreqn: the interface by its index.
          s.setsockopt(:IP, :MULTICAST_IF, [0, 0, index].pack('L L i'))
          s.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
          s
        end
      end
    end
  end
end
