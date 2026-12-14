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
require 'pim/address'

class Address_Test < Test::Unit::TestCase
  include PIM

  def test_unicast_four_ways
    a = Address::Unicast.new(address: '10.0.0.1')
    assert_equal '01000a000001', a.to_shex
    assert_equal({ address: '10.0.0.1' }, a.to_hash)
    [Address::Unicast.new({ address: '10.0.0.1' }), Address::Unicast.new(a.encode), Address::Unicast.new(a)].each do |b|
      assert_equal a, b
    end
  end

  def test_unicast_ipv6
    a = Address::Unicast.new(address: 'fd99::2')
    assert_equal 2, a.family
    assert_equal 18, a.encode.bytesize
    assert_equal a, Address::Unicast.new(a.encode)
  end

  def test_unicast_refuses_a_prefix
    assert_raise(ArgumentError) { Address::Unicast.new(address: '10.0.0.0/24') }
  end

  # A family given that is not the address's goes on the wire as asked.
  def test_family_wrong_on_purpose
    a = Address::Unicast.new(address: '10.0.0.1', family: 2)
    assert_equal '02000a000001', a.to_shex
    assert_equal({ address: '10.0.0.1', family: 2 }, a.to_hash)
  end

  # An unknown family or encoding cannot be read: its octets are kept.
  def test_unknown_family_is_kept_as_octets
    a = Address::Unicast.new(['0700deadbeefcafe'].pack('H*'))
    assert_false a.readable?
    assert_equal({ family: 7, octets: ['deadbeefcafe'].pack('H*') }, a.to_hash)
    assert_equal '0700deadbeefcafe', a.to_shex
    b = Address::Unicast.new(['0101c0a80001'].pack('H*'))
    assert_equal({ family: 1, encoding: 1, octets: ['c0a80001'].pack('H*') }, b.to_hash)
  end

  # Address.read takes the header and the address, or every octet left
  # when it cannot tell the length.
  def test_read_and_size_at
    octets = ['01000a00000101000a000002'].pack('H*')
    a, used = Address.read(Address::Unicast, octets, 0)
    assert_equal ['10.0.0.1', 6], [a.address, used]
    assert_equal 6, Address.size_at(Address::Unicast, octets, 6)
    odd = ['0900aabbccdd'].pack('H*')
    assert_equal 6, Address.size_at(Address::Unicast, odd, 0)
    assert_equal 3, Address.size_at(Address::Unicast, ['01000a'].pack('H*'), 0)
  end

  def test_group
    g = Address::Group.new(group: '239.1.0.0/16')
    assert_equal '01000010ef010000', g.to_shex
    assert_equal({ group: '239.1.0.0/16' }, g.to_hash)
    assert_false g.single?
    assert_true Address::Group.new(group: '239.1.1.1').single?
    assert_equal 32, Address::Group.new(group: '239.1.1.1').mask_len
  end

  # 4.9.1: B and Z, and the six reserved bits between them.
  def test_group_flags
    g = Address::Group.new(group: '239.2.0.0/16', bidir: true, zone: true, reserved: 0x3f)
    assert_equal 0xff, g.encode.getbyte(2)
    assert_equal({ group: '239.2.0.0/16', bidir: true, zone: true, reserved: 0x3f }, Address::Group.new(g.encode).to_hash)
    assert_equal '239.2.0.0/16 bidir zone', g.to_s
  end

  # Host bits are kept: a group range can be wrong on purpose.
  def test_group_keeps_host_bits
    assert_equal '239.1.2.3/16', Address::Group.new(group: '239.1.2.3/16').prefix
  end

  def test_source_kinds
    star = Address::Source.new(source: '10.1.1.1', wildcard: true, rpt: true)
    assert_equal '010007200a010101', star.to_shex
    assert_equal :star_g, star.kind
    assert_equal '10.1.1.1(SWR)', star.to_s
    assert_equal :sg_rpt, Address::Source.new(source: '10.9.9.9', rpt: true).kind
    assert_equal :sg, Address::Source.new(source: '10.9.9.9').kind
    assert_equal :wc_without_rpt, Address::Source.new(source: '10.9.9.9', wildcard: true).kind
  end

  def test_source_bits_and_mask
    s = Address::Source.new(source: '10.0.0.0/24', sparse: false, reserved: 0x1f)
    assert_equal 0xf8, s.encode.getbyte(2)
    assert_equal 24, s.mask_len
    assert_equal({ source: '10.0.0.0/24', sparse: false, reserved: 0x1f }, Address::Source.new(s.encode).to_hash)
  end

  def test_constructors_do_not_consume_their_string
    octets = Address::Source.new(source: '10.9.9.9').encode
    copy = octets.dup
    Address::Source.new(octets)
    assert_equal copy, octets
  end
end
