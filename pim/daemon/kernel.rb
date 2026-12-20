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
require 'pim/mroute'
require 'pim/tree'
require 'pim/daemon/core'
require 'pim/daemon/deliver'

module PIM
  module Daemon
    # The kernel's multicast forwarding for pim4rd (docs/kernel.md): the
    # table's controller, through PIM::Mroute, with MRT_PIM, as
    # IGMPMSG_WRVIFWHOLE, and MRT_ASSERT on: a packet on a wrong VIF comes
    # up whole; a VIF per interface, by its index, in the file's
    # order, and the register VIF after them, which makes pimreg; the
    # upcalls, read by a thread of their own and pushed to the Runner as
    # [:upcall, type, interface, source, group, packet], the VIF named
    # (Tree::REGISTER_VIF for the register VIF); the entries Core asks
    # for; and Deliver, for the packets Core forwards itself.
    #
    # Core reads counts and entries; Runner calls act with what Core
    # answered.
    #
    # The same socket is IGMP's (docs/igmp.md, "In pim4rd"): the kernel
    # gives a packet with the Router Alert, which every IGMP message from
    # a Linux host has, only to the multicast routing socket. On each
    # interface whose file says igmp it joins 224.0.0.22 and 224.0.0.2,
    # without which the v3 Reports and Leaves do not come (measured,
    # igmp.md, "What exists"). IP_PKTINFO names the interface each came
    # on; it is pushed as [:igmp, interface, packet]. A Query goes out
    # from the same socket, its interface and source in IP_PKTINFO, with
    # TTL 1 and the Router Alert (RFC 9776 4).
    class Kernel
      PROC_CACHE = '/proc/net/ip_mr_cache'
      ROUTER_ALERT = "\x94\x04\x00\x00".b
      IGMP_GROUPS = %w[224.0.0.22 224.0.0.2].freeze

      # A kernel entry, as /proc/net/ip_mr_cache has it: iif nil for an
      # unresolved one, whose packets wait for their entry.
      Entry = Data.define(:source, :group, :iif, :olist, :packets, :bytes, :wrong_if)

      attr_reader :vifs

      # interfaces: names, in the file's order. igmp: the names whose file
      # says igmp, to their addresses. mroute, deliver: given by a test.
      # cache: the file to read the entries from.
      def initialize(interfaces:, push:, igmp: {}, logger: ->(_l, _m) {}, mroute: nil, deliver: nil, cache: PROC_CACHE)
        @names = interfaces
        @igmp = igmp
        @ifindex = {}
        @push = push
        @log = logger
        @mroute = mroute
        @deliver = deliver || Deliver.new
        @cache = cache
        @vifs = {}
        @thread = nil
        @reading = Mutex.new
      end

      def start
        @mroute ||= Mroute.new
        @mroute.start(pim: true, assert: true, wrvifwhole: true)
        @names.each_with_index do |name, i|
          index = Socket.getifaddrs.find { _1.name == name }&.ifindex or raise Errno::ENODEV, "interface #{name}"
          @mroute.add_vif(Mroute::Vif.new(index: i, ifindex: index))
          @vifs[i] = name
          @ifindex[name] = index
        end
        @mroute.add_vif(Mroute::Vif.new(index: @names.size, flags: Mroute::VIFF_REGISTER))
        @vifs[@names.size] = Tree::REGISTER_VIF
        @by_name = @vifs.invert
        start_igmp
        @thread = reader
        self
      rescue Errno::EADDRINUSE
        raise
      rescue SystemCallError => e
        raise e.class, "multicast routing: #{e.message}"
      end

      def act(actions)
        actions.each do |a|
          case a
          when Core::Mfc
            oifs = a.olist.to_h { [@by_name.fetch(_1), 1] }
            @mroute.add_mfc(Mroute::Mfc.new(source: a.source, group: a.group, parent: @by_name.fetch(a.iif), oifs: oifs))
          when Core::MfcGone then @mroute.del_mfc(a.source, a.group)
          when Core::Forwarded then @deliver.send_on(a.interface, a.packet)
          when Igmp::Send then send_igmp(a)
          end
        rescue SystemCallError, IOError, KeyError => e
          @log.call(:warn, "#{a}: not done: #{e.message}")
        end
      end

      # Pushes the upcalls the kernel has queued and the reader has not
      # read, and answers their number. The Runner calls it before a
      # packet: with the reader's own lock, so no upcall is between the
      # socket and the Runner's queue meanwhile (docs/kernel.md, "The
      # kernel's order").
      def drain
        sock = @mroute&.socket or return 0
        @reading.synchronize do
          n = 0
          while (got = sock.recvmsg_nonblock(65_535, 0, 512, exception: false)).is_a?(Array)
            n += 1 if pushed(*got)
          end
          n
        end
      rescue IOError, SystemCallError
        0
      end

      # SIOCGETSGCNT's counters of the (source, group) entry, or nil.
      def counts(source, group) = @mroute.counts(source, group)

      # The table's entries, from the proc file, their VIFs named.
      def entries
        File.readlines(@cache).drop(1).filter_map do |line|
          g, s, iif, pkts, bytes, wrong, *oifs = line.split
          next unless s

          # An unresolved entry's iif is -1, which names no VIF.
          Entry.new(source: hex(s), group: hex(g), iif: @vifs[iif.to_i],
                    olist: oifs.map { @vifs[_1.split(':').first.to_i] }.compact.sort,
                    packets: pkts.to_i, bytes: bytes.to_i, wrong_if: wrong.to_i)
        end
      rescue SystemCallError
        []
      end

      def close
        @mroute&.socket&.close unless @mroute&.socket&.closed?
        @deliver.close
        @thread&.join(1) || @thread&.kill
        @thread = nil
      end

      private

      # The IGMP side of the socket: what it joins and how it sends.
      def start_igmp
        return if @igmp.empty?

        sock = @mroute.socket
        sock.setsockopt(:IP, :PKTINFO, [1].pack('i'))
        sock.setsockopt(:IP, :MULTICAST_TTL, [1].pack('i'))
        sock.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
        sock.setsockopt(:IP, :OPTIONS, ROUTER_ALERT)
        @igmp.each do |name, address|
          index = @ifindex.fetch(name)
          IGMP_GROUPS.each do |g|
            # struct ip_mreqn: the group, the address, the ifindex.
            sock.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new(g).hton + IPAddr.new(address).hton + [index].pack('i'))
          end
        end
        @igmp_by_index = @igmp.keys.to_h { [@ifindex.fetch(_1), _1] }
      end

      def send_igmp(a)
        src = Addrinfo.ip(a.src)
        @mroute.socket.sendmsg(a.message.encode, 0, Socket.sockaddr_in(0, a.dst.to_s),
                               Socket::AncillaryData.ip_pktinfo(src, @ifindex.fetch(a.interface), src))
      end

      # A packet of protocol 2 on an IGMP interface: an IGMP message, its
      # interface from IP_PKTINFO; else an upcall, its VIF named. nil for
      # neither.
      def pushed(data, _addr = nil, _flags = nil, *controls)
        return igmp(data, controls) if data.bytesize >= 20 && data.getbyte(9) == Socket::IPPROTO_IGMP

        up = Mroute.upcall(data) or return
        name = @vifs[up.vif] or return
        @log.call(:debug, "upcall #{up.type} on #{name}: (#{up.source},#{up.group})")
        @push.call([:upcall, up.type, name, up.source, up.group, up.packet])
      end

      def igmp(data, controls)
        info = controls.find { _1.cmsg_is?(:IP, :PKTINFO) } or return
        name = @igmp_by_index&.[](info.ip_pktinfo[1]) or return
        @push.call([:igmp, name, data])
      end

      # The proc file prints each address as a host-order word.
      def hex(word) = IPAddr.new_ntoh([word.to_i(16)].pack('L')).to_s

      def reader
        sock = @mroute.socket
        Thread.new do
          loop do
            sock.wait_readable
            @reading.synchronize do
              got = sock.recvmsg_nonblock(65_535, 0, 512, exception: false)
              pushed(*got) if got.is_a?(Array)
            end
          end
        rescue IOError, SystemCallError => e
          @log.call(:error, "upcalls: reading stopped: #{e.message}") unless sock.closed?
        end
      end
    end
  end
end
