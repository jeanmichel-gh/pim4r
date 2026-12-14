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
require 'pim/bootstrap'

class Bootstrap_Test < Test::Unit::TestCase
  include PIM

  # FRR's, from test/fixtures/frr-pim.pcap: tag=b70 hashmlen=30 BSRprio=10
  # BSR=10.99.0.11, one range, 239.2.0.0/16 with RP 10.99.0.12.
  FRR = '2400e9fc0b701e0a01000a63000b' '01000010ef020000' '01010000' '01000a63000c' '0097c000'

  def test_frr_octets
    m = Message.new([FRR].pack('H*'))
    assert_equal({ type: :bootstrap, fragment_tag: 0xb70, hash_mask_len: 30, bsr_priority: 10, bsr: '10.99.0.11',
                   ranges: [{ group: '239.2.0.0/16', rps: [{ address: '10.99.0.12', holdtime: 151, priority: 192 }] }] },
                 m.to_hash)
    assert_equal FRR, m.to_shex
    assert_equal 'tag=b70 hashmlen=30 BSRprio=10 BSR=10.99.0.11 (group0: 239.2.0.0/16 RPcnt=1 FRPcnt=1 ' \
                 'RP0=10.99.0.12,holdtime=2m31s,prio=192)', m.detail
  end

  # RFC 5059 4.1: the N bit is the top bit of the header's reserved
  # octet.
  def test_no_forward_bit
    m = Bootstrap.new(no_forward: true, reserved: 1, bsr: '10.0.0.1')
    assert_equal 0x81, m.encode.getbyte(1)
    back = Message.new(m.encode)
    assert_true back.no_forward?
    assert_equal({ type: :bootstrap, no_forward: true, reserved: 1, fragment_tag: 0, hash_mask_len: 30,
                   bsr_priority: 64, bsr: '10.0.0.1', ranges: [] }, back.to_hash)
  end

  # RP Count is the whole message's, Frag RP Cnt this fragment's: both
  # can be given.
  def test_counts
    m = Bootstrap.new(bsr: '10.0.0.1', ranges: [{ group: '239.0.0.0/8', rp_count: 3, rps: [{ address: '10.0.0.2' }] },
                                                { group: '238.0.0.0/8', rps: [] }])
    back = Message.new(m.encode)
    assert_equal [3, 1, 1], [back.ranges[0].rp_count, back.ranges[0].frag_rp_count, back.ranges[0].rps.size]
    assert_equal [0, 0], [back.ranges[1].rp_count, back.ranges[1].frag_rp_count]
    assert_equal m.to_hash, back.to_hash
  end

  # A Frag RP Cnt that says more than the octets hold: the RPs there.
  def test_frag_rp_count_that_lies
    m = Bootstrap.new(bsr: '10.0.0.1', ranges: [{ group: '239.0.0.0/8', frag_rp_count: 2, rps: [{ address: '10.0.0.2' }] }])
    back = Message.new(m.encode)
    assert_equal [2, 1], [back.ranges[0].frag_rp_count, back.ranges[0].rps.size]
    assert_equal m.encode, back.encode
  end

  def test_parts_four_ways
    rp = Bootstrap::Rp.new(address: '10.0.0.2', holdtime: 150, priority: 0)
    [Bootstrap::Rp.new(rp.to_hash), Bootstrap::Rp.new(rp.encode), Bootstrap::Rp.new(rp)].each { assert_equal rp, _1 }
    r = Bootstrap::Range.new(group: '239.0.0.0/8', rps: [rp])
    [Bootstrap::Range.new(r.to_hash), Bootstrap::Range.new(r.encode), Bootstrap::Range.new(r)].each { assert_equal r, _1 }
    assert_raise(ArgumentError) { Bootstrap::Rp.new("\x01\x00".b) }
  end

  def test_ipv6_family_from_the_bsr
    assert_true Bootstrap.new(bsr: '2001:db8::1').ipv6?
  end

  def rps(n) = (1..n).map { { address: "10.0.#{_1 / 256}.#{_1 % 256}" } }

  # RP Count and Frag RP Cnt are 8 bits. Given, they are sent as given.
  def test_an_rp_count_that_does_not_fit_raises
    assert_raise(ArgumentError) { Bootstrap::Range.new(group: '239.0.0.0/8', rps: rps(256)).encode }
    assert_raise(ArgumentError) { Bootstrap::Range.new(group: '239.0.0.0/8', rp_count: 9, rps: rps(256)).encode }
    r = Bootstrap::Range.new(group: '239.0.0.0/8', rp_count: 9, frag_rp_count: 8, rps: rps(256))
    assert_equal [9, 8], r.encode.byteslice(8, 2).unpack('CC')
    assert_equal [255, 255], Bootstrap::Range.new(group: '239.0.0.0/8', rps: rps(255)).encode.byteslice(8, 2).unpack('CC')
  end


  # Read alone, an RP and a group range keep the octets after them and
  # write them back.
  def test_an_rp_and_a_range_read_alone_keep_what_follows
    rp = Bootstrap::Rp.new(address: '10.0.0.2')
    r = Bootstrap::Rp.new(rp.encode + "\xee".b)
    assert_equal rp.encode + "\xee".b, r.encode
    assert_equal r, Bootstrap::Rp.new(r.to_hash)
    range = Bootstrap::Range.new(group: '239.0.0.0/8', rps: [rp])
    g = Bootstrap::Range.new(range.encode + "\xee\xff".b)
    assert_equal "\xee\xff".b, g.extra
    assert_equal range.encode + "\xee\xff".b, g.encode
    assert_equal g, Bootstrap::Range.new(g.to_hash)
    assert_equal '', g.rps.first.extra
  end
end
