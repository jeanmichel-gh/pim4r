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
require 'pim/codec'

# Sends UDP packets from source to group out of interface, rate a
# second (20,000 by default) in a batch each millisecond, for seconds,
# each carrying "flood": another router's copies of a source's packets
# on a LAN downstream. The source is not this host's, so the header is
# our own (IPPROTO_RAW). Prints how many it sent. A test tool, for the
# kernel tier.
#
# As fast as it could, 350,000 a second on ospflab, it left the routers
# in the other namespaces too little CPU to move an entry in time.
#
#   ruby test/kernel/flood.rb INTERFACE SOURCE GROUP SECONDS [RATE]
interface, source, group, seconds, rate = ARGV
batch = [Integer(rate || 20_000) / 1000, 1].max
s = Socket.new(:INET, :RAW, Socket::IPPROTO_RAW)
s.setsockopt(:SOCKET, :BINDTODEVICE, interface)
index = Socket.getifaddrs.find { _1.name == interface }.ifindex
s.setsockopt(:IP, :MULTICAST_IF, [0, 0, index].pack('L L i'))
s.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
body = 'flood'
packet = [0x45, 0, 28 + body.bytesize, 0, 0, 8, 17, 0].pack('CCnnnCCn').b << IPAddr.new(source).hton <<
         IPAddr.new(group).hton
packet[10, 2] = [PIM::Codec.checksum(packet)].pack('n')
packet << [5000, 5000, 8 + body.bytesize, 0].pack('nnnn') << body
to = Socket.sockaddr_in(0, group)
now = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
stop = now.call + Float(seconds)
tick = now.call
sent = 0
while now.call < stop
  batch.times { s.send(packet, 0, to) }
  sent += batch
  tick += 0.001
  wait = tick - now.call
  sleep(wait) if wait.positive?
end
puts sent
