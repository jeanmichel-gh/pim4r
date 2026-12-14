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

require 'test/unit'
require 'rbconfig'
require 'tmpdir'
require 'pim/mroute'

# PIM::Mroute against linux/mroute.h: its numbers read from the header,
# its structures' sizes and offsets from a C compiler, each structure
# packed and unpacked, the upcalls, and the options start sets, in
# order. Without the header or a compiler, those tests omit.
class Mroute_Test < Test::Unit::TestCase
  include PIM

  HEADER = '/usr/include/linux/mroute.h'

  # A socket that records each option it is given.
  class FakeSocket
    attr_reader :set

    def initialize = @set = []
    def setsockopt(level, option, bytes) = @set << [level, option, bytes]
  end

  def header
    omit("no #{HEADER}") unless File.exist?(HEADER)
    File.read(HEADER)
  end

  # Each #define NAME number, (MRT_BASE) or (MRT_BASE+n) of the header.
  def defines
    text = header
    base = text[/#define\s+MRT_BASE\s+(\d+)/, 1].to_i
    text.scan(/^#define\s+(\w+)\s+(?:\((MRT_BASE)(?:\+(\d+))?\)|(0x\h+|\d+)\b)/).to_h do |name, b, plus, n|
      [name, b ? base + plus.to_i : Integer(n)]
    end
  end

  def test_the_numbers_are_the_headers
    d = defines
    %w[MRT_INIT MRT_DONE MRT_ADD_VIF MRT_DEL_VIF MRT_ADD_MFC MRT_DEL_MFC MRT_VERSION MRT_ASSERT MRT_PIM MRT_TABLE
       MAXVIFS VIFF_TUNNEL VIFF_REGISTER VIFF_USE_IFINDEX IGMPMSG_NOCACHE IGMPMSG_WRONGVIF IGMPMSG_WHOLEPKT
       IGMPMSG_WRVIFWHOLE].each do |name|
      assert_equal d.fetch(name), Mroute.const_get(name), name
    end
  end

  # sizeof and offsetof, as the compiler lays the structures out.
  def test_the_sizes_are_the_compilers
    header
    cc = ENV.fetch('CC', 'cc')
    omit('no C compiler') unless system("command -v #{cc} > /dev/null")
    Dir.mktmpdir do |dir|
      File.write("#{dir}/s.c", <<~C)
        #include <stdio.h>
        #include <stddef.h>
        #include <netinet/in.h>
        #include <linux/mroute.h>
        int main(void) {
          printf("%zu %zu %zu %zu %zu %zu %zu %zu\\n", sizeof(struct vifctl), sizeof(struct mfcctl),
                 sizeof(struct igmpmsg), sizeof(struct sioc_sg_req), offsetof(struct vifctl, vifc_lcl_addr),
                 offsetof(struct mfcctl, mfcc_ttls), offsetof(struct mfcctl, mfcc_pkt_cnt),
                 offsetof(struct sioc_sg_req, pktcnt));
          return 0;
        }
      C
      assert system("#{cc} -o #{dir}/s #{dir}/s.c"), 'the C program builds'
      vifctl, mfcctl, igmpmsg, sg, lcl, ttls, pkt, pktcnt = `#{dir}/s`.split.map(&:to_i)
      assert_equal vifctl, Mroute::Vif.new(index: 0).pack.bytesize
      assert_equal mfcctl, Mroute::Mfc.new(source: '1.1.1.1', group: '239.1.1.1', parent: 0, oifs: {}).pack.bytesize
      assert_equal [20, 8, 10, 44], [igmpmsg, lcl, ttls, pkt]
      assert_equal sg, 8 + (3 * Mroute::LONG)
      assert_equal 8, pktcnt
    end
  end

  def test_a_vif_by_ifindex
    vif = Mroute::Vif.new(index: 2, ifindex: 7)
    assert_equal Mroute::VIFF_USE_IFINDEX, vif.flags
    bytes = vif.pack
    assert_equal [2, 8, 1, 0, 7].pack('S C C L l') + "\0" * 4, bytes
    assert_equal vif, Mroute::Vif.unpack(bytes)
    assert_false vif.register?
  end

  def test_a_vif_by_address_and_the_register_vif
    vif = Mroute::Vif.new(index: 0, local: '10.0.0.1', threshold: 2)
    assert_equal 0, vif.flags
    assert_equal [0, 0, 2, 0].pack('S C C L') + IPAddr.new('10.0.0.1').hton + "\0" * 4, vif.pack
    assert_equal vif, Mroute::Vif.unpack(vif.pack)
    reg = Mroute::Vif.new(index: 3, flags: Mroute::VIFF_REGISTER)
    assert reg.register?
    assert_equal Mroute::VIFF_REGISTER, reg.pack.getbyte(2)
  end

  def test_an_mfc_entry
    mfc = Mroute::Mfc.new(source: '10.1.0.2', group: '239.1.1.1', parent: 1, oifs: { 0 => 1, 31 => 2 })
    bytes = mfc.pack
    assert_equal 60, bytes.bytesize
    assert_equal IPAddr.new('10.1.0.2').hton + IPAddr.new('239.1.1.1').hton, bytes.byteslice(0, 8)
    assert_equal [1], bytes.byteslice(8, 2).unpack('S')
    assert_equal [1, 2], [bytes.getbyte(10), bytes.getbyte(41)]
    assert_equal "\0" * 18, bytes.byteslice(42, 18)
    assert_equal mfc, Mroute::Mfc.unpack(bytes)
    assert_raise(ArgumentError) { Mroute::Mfc.new(source: '1.1.1.1', group: '239.1.1.1', parent: 0, oifs: { 32 => 1 }).pack }
  end

  # The upcall over an IP header: im_msgtype where the TTL is, im_mbz,
  # zero, where the protocol is, the VIF in two bytes, the addresses.
  def test_upcalls
    head = ->(type, vif) { ("\0" * 8) + [type, 0, vif & 0xff, vif >> 8].pack('C4') + [10, 1, 0, 2, 239, 1, 1, 1].pack('C8') }
    assert_equal Mroute::Upcall.new(:nocache, 1, '10.1.0.2', '239.1.1.1', nil), Mroute.upcall(head.call(1, 1) + "\0" * 8)
    assert_equal :wrongvif, Mroute.upcall(head.call(2, 258)).type
    assert_equal 258, Mroute.upcall(head.call(2, 258)).vif
    up = Mroute.upcall(head.call(3, 2) + 'the packet')
    assert_equal [:wholepkt, 'the packet'], [up.type, up.packet]
    assert_equal :wrvifwhole, Mroute.upcall(head.call(4, 0) + 'x').type
    igmp = ("\0" * 8) + [1, 2].pack('C2') + ("\0" * 10)
    assert_nil Mroute.upcall(igmp), 'a real IGMP packet: protocol 2'
    assert_nil Mroute.upcall(("\0" * 8) + [1, 17].pack('C2') + ("\0" * 10)), 'only zero there is an upcall'
    assert_nil Mroute.upcall("\0" * 19)
  end

  def test_start_sets_its_options_in_order
    s = FakeSocket.new
    Mroute.new(s, table: 5).start(pim: true, assert: true)
    assert_equal [[Mroute::MRT_TABLE, [5].pack('L')], [Mroute::MRT_INIT, [1].pack('i')], [Mroute::MRT_PIM, [1].pack('i')],
                  [Mroute::MRT_ASSERT, [1].pack('i')]], s.set.map { _1[1..] }
    assert_equal [Socket::IPPROTO_IP], s.set.map(&:first).uniq
    s = FakeSocket.new
    m = Mroute.new(s).start(pim: false)
    assert_equal [Mroute::MRT_INIT, Mroute::MRT_PIM, Mroute::MRT_ASSERT], s.set.map { _1[1] }
    assert_equal [0].pack('i'), s.set[1][2]
    s2 = FakeSocket.new
    Mroute.new(s2).start(wrvifwhole: true)
    assert_equal [Mroute::IGMPMSG_WRVIFWHOLE].pack('i'), s2.set[1][2]
    m.del_mfc('10.1.0.2', '239.1.1.1')
    m.del_vif(4)
    m.stop
    assert_equal [Mroute::MRT_DEL_MFC, Mroute::MRT_DEL_VIF, Mroute::MRT_DONE], s.set.last(3).map { _1[1] }
    assert_equal 4, s.set[-2][2].unpack1('S')
  end
end
