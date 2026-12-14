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

# Sends count UDP datagrams from source to group, port 5000, TTL 8,
# every interval seconds, each carrying "seq N". A test tool.
#
#   ruby test/kernel/send.rb SOURCE GROUP COUNT INTERVAL [FIRST]
source, group, count, interval, first = ARGV
s = Socket.new(:INET, :DGRAM)
s.bind(Socket.sockaddr_in(0, source))
s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(source).hton)
s.setsockopt(:IP, :MULTICAST_TTL, [8].pack('i'))
n = Integer(first || 1)
Integer(count).times do |i|
  s.send("seq #{n + i}", 0, Socket.sockaddr_in(5000, group))
  sleep Float(interval)
end
