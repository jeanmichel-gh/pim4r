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
require 'igmp/codec'

class IgmpCodec_Test < Test::Unit::TestCase
  C = IGMP::Codec

  # RFC 9776 4.1.1 and 4.1.7: below 128 the code is the value; from 128
  # it is |1| exp | mant |, (mant | 0x10) << (exp + 3).
  def test_time_value
    assert_equal 0, C.time_value(0)
    assert_equal 100, C.time_value(100)
    assert_equal 127, C.time_value(127)
    assert_equal 128, C.time_value(0x80)
    assert_equal 248, C.time_value(0x8f)
    assert_equal 256, C.time_value(0x90)
    assert_equal 31 << 10, C.time_value(0xff)
  end

  # Every code gives a value that gives the code back: no two codes give
  # one value.
  def test_every_code_round_trips
    (0..255).each { assert_equal _1, C.time_code(C.time_value(_1)), "code #{_1}" }
    assert_equal 256, (0..255).map { C.time_value(_1) }.uniq.size
  end

  def test_a_value_no_code_gives
    [129, 255, 257, 592, 31_745, -1, 1.5].each { assert_nil C.time_code(_1), _1.inspect }
    assert_equal 0x8a, C.time_code(208)
  end

  # The checksum of a v2 Leave Linux sent (test/fixtures/igmp.pcap).
  def test_checksum
    leave = ['1700f7faef020202'].pack('H*')
    assert_equal 0xf7fa, C.checksum(leave.dup.tap { _1[2, 2] = "\x00\x00".b })
    assert_equal 0, C.checksum(leave)
    assert_equal C.checksum("\x01\x00".b), C.checksum("\x01".b)
  end

  def test_addresses_are_ipv4
    assert_equal "\xef\x01\x01\x01".b, C.address_octets('239.1.1.1')
    assert_equal '239.1.1.1', C.address_text("\xef\x01\x01\x01".b)
    ['ff3e::1', '239.1.1.0/24', 'x', nil].each { |a| assert_raise(ArgumentError, a.inspect) { C.address_octets(a) } }
  end

  def test_fields
    assert_equal 7, C.int('qrv', 7, 7)
    assert_raise(ArgumentError) { C.int('qrv', 8, 7) }
    assert_raise(ArgumentError) { C.bool('s', 1) }
    assert_raise(ArgumentError) { C.counted('Number of Sources', 65_536, C::U16) }
  end
end
