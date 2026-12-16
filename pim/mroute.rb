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

module PIM
  # The kernel's multicast forwarding for IPv4, linux/mroute.h: the
  # options of the multicast routing socket, its structures packed and
  # unpacked, and the upcalls it reads. The socket is a raw IGMP socket;
  # one may hold a table's controller (MRT_INIT), a second gets
  # EADDRINUSE. Every structure is in host byte order but for the
  # addresses, as the header has them.
  #
  #   m = Mroute.new                     # a raw IGMP socket of its own
  #   m.start(pim: true)                 # MRT_INIT, then MRT_PIM
  #   m.add_vif(Mroute::Vif.new(index: 0, ifindex: 3))
  #   m.add_vif(Mroute::Vif.new(index: 1, flags: Mroute::VIFF_REGISTER))
  #   up = Mroute.upcall(m.socket.recv(65_535))
  #   m.add_mfc(Mroute::Mfc.new(source: up.source, group: up.group, parent: 0, oifs: { 1 => 1 }))
  #   m.counts(up.source, up.group)      # SIOCGETSGCNT
  class Mroute
    MRT_INIT = 200
    MRT_DONE = 201
    MRT_ADD_VIF = 202
    MRT_DEL_VIF = 203
    MRT_ADD_MFC = 204
    MRT_DEL_MFC = 205
    MRT_VERSION = 206
    MRT_ASSERT = 207
    MRT_PIM = 208
    MRT_TABLE = 209

    SIOCGETVIFCNT = 0x89E0
    SIOCGETSGCNT = 0x89E1

    MAXVIFS = 32

    VIFF_TUNNEL = 0x1
    VIFF_REGISTER = 0x4
    VIFF_USE_IFINDEX = 0x8

    IGMPMSG_NOCACHE = 1
    IGMPMSG_WRONGVIF = 2
    IGMPMSG_WHOLEPKT = 3
    IGMPMSG_WRVIFWHOLE = 4
    UPCALLS = { IGMPMSG_NOCACHE => :nocache, IGMPMSG_WRONGVIF => :wrongvif, IGMPMSG_WHOLEPKT => :wholepkt,
                IGMPMSG_WRVIFWHOLE => :wrvifwhole }.freeze

    LONG = [0].pack('L!').bytesize

    def self.addr(octets) = IPAddr.new_ntoh(octets).to_s
    def self.octets(address) = IPAddr.new(address).hton

    # struct vifctl, 16 bytes: a VIF on the interface of ifindex (with
    # VIFF_USE_IFINDEX), or the register VIF (VIFF_REGISTER, which
    # makes the kernel create pimreg); threshold, the least TTL a packet
    # needs to leave on it.
    Vif = Data.define(:index, :flags, :threshold, :rate_limit, :ifindex, :local, :remote) do
      def initialize(index:, flags: nil, threshold: 1, rate_limit: 0, ifindex: 0, local: nil, remote: '0.0.0.0')
        flags ||= local ? 0 : VIFF_USE_IFINDEX
        super
      end

      def self.unpack(bytes)
        index, flags, threshold, rate, lcl, rmt = bytes.unpack('S C C L a4 a4')
        by_index = flags.anybits?(VIFF_USE_IFINDEX)
        new(index: index, flags: flags, threshold: threshold, rate_limit: rate,
            ifindex: by_index ? lcl.unpack1('l') : 0, local: by_index ? nil : Mroute.addr(lcl), remote: Mroute.addr(rmt))
      end

      def register? = flags.anybits?(VIFF_REGISTER)

      def pack
        lcl = flags.anybits?(VIFF_USE_IFINDEX) ? [ifindex].pack('l') : Mroute.octets(local || '0.0.0.0')
        [index, flags, threshold, rate_limit].pack('S C C L') + lcl + Mroute.octets(remote)
      end
    end

    # struct mfcctl, 60 bytes: the entry for (source, group), its
    # incoming VIF, parent, and oifs, VIF => TTL threshold, the VIFs it
    # goes out on.
    Mfc = Data.define(:source, :group, :parent, :oifs) do
      def self.unpack(bytes)
        s, g, parent, *ttls = bytes.unpack('a4 a4 S C32')
        new(source: Mroute.addr(s), group: Mroute.addr(g), parent: parent,
            oifs: ttls.each_with_index.reject { |t, _| t.zero? }.to_h { |t, i| [i, t] })
      end

      def pack
        ttls = Array.new(MAXVIFS, 0)
        oifs.each do |vif, ttl|
          raise ArgumentError, "VIF #{vif} out of 0..#{MAXVIFS - 1}" unless vif.between?(0, MAXVIFS - 1)

          ttls[vif] = ttl
        end
        [Mroute.octets(source), Mroute.octets(group), parent, *ttls, 0, 0, 0, 0].pack('a4 a4 S C32 x2 L L L l')
      end
    end

    # An upcall, struct igmpmsg over the IP header the kernel sends up:
    # type (:nocache, :wrongvif, :wholepkt, :wrvifwhole), the VIF the
    # packet came in on, its source and group, and for the two whole
    # kinds the packet itself.
    Upcall = Data.define(:type, :vif, :source, :group, :packet)

    # The counters of SIOCGETSGCNT.
    Counts = Data.define(:packets, :bytes, :wrong_if)

    # An upcall from what the socket read, or nil for an IGMP packet: a
    # real one has protocol 2 where an upcall has im_mbz, zero.
    def self.upcall(bytes)
      return nil if bytes.bytesize < 20 || bytes.getbyte(9) != 0

      type = bytes.getbyte(8)
      whole = [IGMPMSG_WHOLEPKT, IGMPMSG_WRVIFWHOLE].include?(type)
      Upcall.new(UPCALLS.fetch(type, type), bytes.getbyte(10) | (bytes.getbyte(11) << 8), addr(bytes.byteslice(12, 4)),
                 addr(bytes.byteslice(16, 4)), whole ? bytes.byteslice(20..) : nil)
    end

    attr_reader :socket, :table

    # socket, a raw IGMP socket, made when not given; table, an mroute
    # table other than the default, set before MRT_INIT.
    def initialize(socket = nil, table: nil)
      @socket = socket || Socket.new(:INET, :RAW, Socket::IPPROTO_IGMP)
      @table = table
    end

    # MRT_TABLE when a table is named, MRT_INIT, MRT_PIM and MRT_ASSERT.
    # wrvifwhole: MRT_PIM's value IGMPMSG_WRVIFWHOLE, which has the
    # kernel send a wrong-VIF packet whole, as WRVIFWHOLE.
    def start(pim: true, assert: false, wrvifwhole: false)
      set(MRT_TABLE, [@table].pack('L')) if @table
      set(MRT_INIT, [1].pack('i'))
      set(MRT_PIM, [wrvifwhole ? IGMPMSG_WRVIFWHOLE : (pim ? 1 : 0)].pack('i'))
      set(MRT_ASSERT, [assert ? 1 : 0].pack('i'))
      self
    end

    # MRT_DONE: the kernel drops this table's VIFs and entries.
    def stop = set(MRT_DONE, [0].pack('i'))

    def version = @socket.getsockopt(Socket::IPPROTO_IP, MRT_VERSION).int

    def assert=(on)
      set(MRT_ASSERT, [on ? 1 : 0].pack('i'))
    end

    def add_vif(vif) = set(MRT_ADD_VIF, vif.pack)
    def del_vif(index) = set(MRT_DEL_VIF, Vif.new(index: index).pack)
    def add_mfc(mfc) = set(MRT_ADD_MFC, mfc.pack)
    def del_mfc(source, group) = set(MRT_DEL_MFC, Mfc.new(source: source, group: group, parent: 0, oifs: {}).pack)

    # The counters of the (source, group) entry, or nil without one.
    def counts(source, group)
      req = [Mroute.octets(source), Mroute.octets(group), 0, 0, 0].pack('a4 a4 L!3')
      @socket.ioctl(SIOCGETSGCNT, req)
      Counts.new(*req.byteslice(8, 3 * LONG).unpack('L!3'))
    rescue Errno::EADDRNOTAVAIL
      nil
    end

    private

    def set(option, bytes)
      @socket.setsockopt(Socket::IPPROTO_IP, option, bytes)
      nil
    end
  end
end
