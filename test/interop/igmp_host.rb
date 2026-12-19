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

# A Linux host's side of IGMP, in a namespace, for the interop tests
# (docs/igmp.md, "Tests"): its kernel sends the Reports and Leaves, as
# any application's join makes it. One JSON command a line on stdin, one
# answer a line on stdout:
#
#   {"do":"join","group":"232.1.1.1","source":"10.1.0.2","address":"10.3.0.2"}
#   {"do":"leave","group":"232.1.1.1","source":"10.1.0.2"}
#   {"do":"seqs"}       the numbers received on port 5000 since the last
#
# A join with a source is the kernel's INCLUDE {source}
# (IP_ADD_SOURCE_MEMBERSHIP, RFC 3678 4.1.3); without, EXCLUDE {}.
require 'socket'
require 'ipaddr'
require 'json'

$stdout.sync = true
sockets = {}
seqs = Queue.new
a = ->(x) { IPAddr.new(x).hton }

while (line = $stdin.gets)
  c = JSON.parse(line)
  key = [c['group'], c['source']]
  answer = case c['do']
           when 'join'
             s = Socket.new(:INET, :DGRAM)
             s.setsockopt(:SOCKET, :REUSEADDR, true)
             s.bind(Socket.sockaddr_in(5000, c['group']))
             if c['source']
               s.setsockopt(:IP, :ADD_SOURCE_MEMBERSHIP, a[c['group']] + a[c['address']] + a[c['source']])
             else
               s.setsockopt(:IP, :ADD_MEMBERSHIP, a[c['group']] + a[c['address']])
             end
             sockets[key] = s
             Thread.new(s) do |sock|
               loop do
                 data, = sock.recvfrom(2048)
                 seqs << data[/\Aseq (\d+)\z/, 1].to_i if data.start_with?('seq ')
               end
             rescue IOError, SystemCallError
               nil
             end
             { joined: key }
           when 'leave'
             sockets.delete(key)&.close
             { left: key }
           when 'seqs'
             got = []
             got << seqs.pop until seqs.empty?
             { seqs: got }
           else { error: "unknown #{c['do']}" }
           end
  puts JSON.generate(answer)
end
