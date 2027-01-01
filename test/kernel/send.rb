#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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
