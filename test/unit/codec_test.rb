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
require 'pim/codec'

class Codec_Test < Test::Unit::TestCase
  include PIM

  # The checksum of RFC 1071's example octets, 00 01 f2 03 f4 f5 f6 f7:
  # their one's complement sum is 0xddf2, so the checksum is 0x220d.
  def test_checksum
    assert_equal 0x220d, Codec.checksum(['0001f203f4f5f6f7'].pack('H*'))
  end

  def test_checksum_pads_an_odd_length_with_a_zero
    assert_equal Codec.checksum("\x12\x34\x56\x00".b), Codec.checksum("\x12\x34\x56".b)
  end

  # Octets with their right checksum in place sum to zero.
  def test_checksum_of_octets_with_their_checksum_is_zero
    octets = "\x20\x00\x00\x00\x00\x01\x00\x02\x00\x69".b
    octets[2, 2] = [Codec.checksum(octets)].pack('n')
    assert_equal 0, Codec.checksum(octets)
  end

  def test_pseudo_header
    h = Codec.pseudo_header('fe80::1', 'ff02::d', 8)
    assert_equal 40, h.bytesize
    assert_equal ['fe800000000000000000000000000001', 'ff02000000000000000000000000000d', '00000008', '00000067'],
                 [h[0, 16], h[16, 16], h[32, 4], h[36, 4]].map { _1.unpack1('H*') }
  end

  def test_int_refuses_only_what_does_not_fit
    assert_equal 0xffff, Codec.int('x', 0xffff, Codec::U16)
    e = assert_raise(ArgumentError) { Codec.int('holdtime', 0x10000, Codec::U16) }
    assert_equal 'holdtime 65536 does not fit (0 to 65535)', e.message
    assert_raise(ArgumentError) { Codec.int('x', -1, Codec::U8) }
    assert_raise(ArgumentError) { Codec.bool('x', 1) }
  end

  def test_addresses
    assert_equal '0a000001', Codec.hex(Codec.address_octets('10.0.0.1'))
    assert_equal 'fd99::2', Codec.address_text(Codec.address_octets('fd99::2'))
    assert_raise(ArgumentError) { Codec.address_octets('not an address') }
  end

  # A length or count worked out from the content must fit its field.
  def test_counted_refuses_what_its_field_cannot_carry
    assert_equal 255, Codec.counted('count', 255, Codec::U8)
    e = assert_raise(ArgumentError) { Codec.counted('count', 256, Codec::U8) }
    assert_match(/count worked out from the content, 256, does not fit its field \(at most 255\)/, e.message)
  end

end
