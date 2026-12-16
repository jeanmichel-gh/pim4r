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
require 'json'
require 'io/wait'

# Joins group on the interface of address and prints, after seconds, the
# sequence numbers that arrived on port 5000, as JSON. A test tool.
#
#   ruby test/kernel/receive.rb ADDRESS GROUP SECONDS
address, group, seconds = ARGV
s = Socket.new(:INET, :DGRAM)
s.setsockopt(:SOCKET, :REUSEADDR, true)
s.bind(Socket.sockaddr_in(5000, '0.0.0.0'))
s.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new(group).hton + IPAddr.new(address).hton)
$stdout.sync = true
puts JSON.generate(ready: true)
seqs = []
stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + Float(seconds)
while (left = stop - Process.clock_gettime(Process::CLOCK_MONOTONIC)).positive?
  next unless s.wait_readable(left)

  data, = s.recvfrom(2048)
  seqs << data[/\Aseq (\d+)\z/, 1].to_i if data.start_with?('seq ')
end
puts JSON.generate(seqs: seqs)
