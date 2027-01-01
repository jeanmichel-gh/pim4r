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
require 'pim4r'

# Sends PIM messages from src to dst on a raw protocol 103 socket, TTL 1,
# one every 0.1 s: each argument after them is a message's octets in hex,
# sent as they are, checksum and all. A test tool, for the kernel tier.
#
#   ruby test/kernel/pim_send.rb SRC DST HEX...
src, dst, *messages = ARGV
s = Socket.new(:INET, :RAW, PIM::Codec::PROTOCOL)
s.bind(Socket.sockaddr_in(0, src))
s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(src).hton)
s.setsockopt(:IP, :MULTICAST_TTL, [1].pack('i'))
s.setsockopt(:IP, :TTL, [1].pack('i'))
messages.each do |hex|
  s.send([hex].pack('H*'), 0, Socket.sockaddr_in(0, dst))
  sleep 0.1
end
