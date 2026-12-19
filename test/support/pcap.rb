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

# The PIM or IGMP packets of a capture: a pcap of Ethernet, then IPv4
# or IPv6, then PIM, or IPv4 then IGMP, as tcpdump -w writes on Linux.
# Only what the fixtures need: no VLAN, no IPv6 extension header, no
# fragment.
module Pcap
  # ttl is IPv4's TTL or IPv6's hop limit. router_alert is whether an
  # IPv4 header had the Router Alert option (RFC 2113), nil over IPv6.
  Packet = Struct.new(:source, :destination, :ttl, :payload, :router_alert)

  PIM = 103
  IGMP = 2

  module_function

  def packets(path, protocol: PIM)
    data = File.binread(path)
    off = 24
    out = []
    while off < data.bytesize
      incl = data.byteslice(off + 8, 4).unpack1('V')
      frame = data.byteslice(off + 16, incl)
      off += 16 + incl
      out << packet(frame.byteslice(14..), frame.byteslice(12, 2).unpack1('n'), protocol)
    end
    out.compact
  end

  def packet(ip, ethertype, protocol = PIM)
    case ethertype
    when 0x0800
      return nil unless ip.getbyte(9) == protocol

      ihl = (ip.getbyte(0) & 0x0f) * 4
      Packet.new(address(ip.byteslice(12, 4)), address(ip.byteslice(16, 4)), ip.getbyte(8),
                 ip.byteslice(ihl, ip.byteslice(2, 2).unpack1('n') - ihl), router_alert?(ip.byteslice(20, ihl - 20)))
    when 0x86dd
      return nil unless ip.getbyte(6) == protocol

      Packet.new(address(ip.byteslice(8, 16)), address(ip.byteslice(24, 16)), ip.getbyte(7),
                 ip.byteslice(40, ip.byteslice(4, 2).unpack1('n')))
    end
  end

  # The IPv4 options carry the Router Alert, type 148 with length 4
  # (RFC 2113 2.1). Each other option is a type and a length, but 0 (End
  # of List) and 1 (No Operation), one octet each (RFC 791).
  def router_alert?(options)
    i = 0
    while i < options.bytesize
      t = options.getbyte(i)
      return true if t == 148
      return false if t.zero?

      i += t == 1 ? 1 : [options.getbyte(i + 1).to_i, 2].max
    end
    false
  end

  def address(octets)
    require 'ipaddr'
    IPAddr.new_ntoh(octets).to_s
  end
end
