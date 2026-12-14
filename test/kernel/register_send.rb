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
require 'pim4r'

# Sends count Registers to the RP from src, every interval seconds,
# each carrying a UDP packet from inner to group with "seq N"; with
# null, Null-Registers instead. A test tool, for the kernel tier.
#
#   ruby test/kernel/register_send.rb RP SRC INNER GROUP COUNT INTERVAL FIRST [null]
rp, src, inner, group, count, interval, first, null = ARGV
s = Socket.new(:INET, :RAW, PIM::Codec::PROTOCOL)
s.bind(Socket.sockaddr_in(0, src))
Integer(count).times do |i|
  payload = "seq #{Integer(first) + i}"
  head = [0x45, 0, 28 + payload.bytesize, 0, 0, 8, 17, 0].pack('CCnnnCCn').b <<
         IPAddr.new(inner).hton << IPAddr.new(group).hton
  head[10, 2] = [PIM::Codec.checksum(head)].pack('n')
  register = if null
               PIM::Register.new(null: true, packet: PIM::Register.dummy_header(source: inner, group: group))
             else
               PIM::Register.new(packet: head + [5000, 5000, 8 + payload.bytesize, 0].pack('nnnn') + payload)
             end
  s.send(register.encode, 0, Socket.sockaddr_in(0, rp))
  sleep Float(interval)
end
