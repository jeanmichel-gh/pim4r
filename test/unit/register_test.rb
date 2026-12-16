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
require 'pim/register'

class Register_Test < Test::Unit::TestCase
  include PIM

  # An IPv4 UDP packet from 10.9.9.9 to 239.1.1.1.
  PACKET = ['4500001c0001000008110000' \
            '0a090909ef010101' \
            '13881388000800000'].pack('H*').byteslice(0, 28)

  def test_fields_and_bits
    r = Register.new(null: true, border: true, reserved2: 1, packet: PACKET)
    assert_equal 'c0000001', Codec.hex(r.encode.byteslice(4, 4))
    assert_equal({ type: :register, border: true, null: true, reserved2: 1, packet: PACKET },
                 Message.new(r.encode).to_hash)
    assert_equal 'Flags [ Border, Null ]', r.detail
    assert_equal 'Flags [ none ]', Register.new(packet: PACKET).detail
  end

  # The example of the design: a Null-Register, its checksum wrong on
  # purpose.
  def test_the_design_example
    m = Message.new(type: :register, null: true, checksum: 0xdead)
    assert_equal '2100dead40000000', m.to_shex
  end

  # 4.9.3: the checksum covers the first 8 octets only.
  def test_checksum_covers_8_octets
    a = Register.new(packet: PACKET)
    b = Register.new(packet: PACKET.byteslice(0, 20) + ("\xff".b * 8))
    assert_equal a.checksum, b.checksum
    assert_equal 0, Codec.checksum(a.encode.byteslice(0, 8))
    assert_true a.checksum_ok?
    assert_false a.checksum_ok?(whole: true)
  end

  # One over the whole message is told apart: checksum_ok?(whole: true).
  def test_a_whole_message_checksum
    plain = Register.new(packet: PACKET)
    whole = Register.new(packet: PACKET, checksum: plain.computed_checksum(whole: true))
    assert_false whole.checksum_ok?
    assert_true whole.checksum_ok?(whole: true)
    assert_equal 0, Codec.checksum(whole.encode)
  end

  # Over IPv6, the pseudo-header's length is 8 for a Register (4.9).
  def test_a_register_over_ipv6_is_checked_over_8_octets
    inner = Register.dummy_header(source: '2001:db8::9', group: 'ff3e::1')
    r = Register.new(packet: inner)
    assert_true r.ipv6?
    assert_raise(ArgumentError) { r.encode }
    octets = r.encode(src: '2001:db8::1', dst: '2001:db8::2')
    sum = Codec.checksum(Codec.pseudo_header('2001:db8::1', '2001:db8::2', 8) + octets.byteslice(0, 8))
    assert_equal 0, sum
    parsed = Message.new(octets)
    assert_equal octets, parsed.encode
    assert_true parsed.checksum_ok?(src: '2001:db8::1', dst: '2001:db8::2')
  end

  # 4.9.3: "When calculating the checksum, the IPv6 pseudo-header
  # 'Upper-Layer Packet Length' is set to 8", over the whole Register
  # too.
  def test_a_whole_register_over_ipv6_has_length_8
    r = Register.new(packet: Register.dummy_header(source: '2001:db8::9', group: 'ff3e::1'))
    a = { src: '2001:db8::1', dst: '2001:db8::2' }
    covered = r.encode(**a).dup
    covered[2, 2] = "\x00\x00".b
    want = Codec.checksum(Codec.pseudo_header(a[:src], a[:dst], 8) + covered)
    assert_equal want, r.computed_checksum(**a, whole: true)
  end

  def test_inner_source_and_group
    r = Register.new(packet: PACKET)
    assert_equal ['10.9.9.9', '239.1.1.1'], [r.inner_source, r.inner_group]
    assert_nil Register.new(packet: "\x45".b).inner_group
    six = Register.new(packet: Register.dummy_header(source: '2001:db8::9', group: 'ff3e::1'))
    assert_equal ['2001:db8::9', 'ff3e::1'], [six.inner_source, six.inner_group]
  end

  # 4.9.3's table: version 4, header length 5, total length 20, protocol
  # 103, its header checksum.
  def test_ipv4_dummy_header
    h = Register.dummy_header(source: '10.9.9.9', group: '239.1.1.1')
    assert_equal 20, h.bytesize
    assert_equal [0x45, 20, 103], [h.getbyte(0), h.byteslice(2, 2).unpack1('n'), h.getbyte(9)]
    assert_equal 0, Codec.checksum(h)
    assert_true Register.new(null: true, packet: h).inner_checksum_ok?
    bad = h.dup
    bad[10, 2] = "\x12\x34".b
    assert_false Register.new(null: true, packet: bad).inner_checksum_ok?
    zero = h.dup
    zero[10, 2] = "\x00\x00".b
    assert_nil Register.new(null: true, packet: zero).inner_checksum_ok?
  end

  # 4.9.3's IPv6 table: next header 103, length 4, then a dummy PIM
  # header with its checksum over the pseudo-header.
  def test_ipv6_dummy_header
    h = Register.dummy_header(source: '2001:db8::9', group: 'ff3e::1')
    assert_equal 44, h.bytesize
    assert_equal [6, 4, 103], [h.getbyte(0) >> 4, h.byteslice(4, 2).unpack1('n'), h.getbyte(6)]
    pim = h.byteslice(40, 4)
    assert_equal 0, Codec.checksum(Codec.pseudo_header('2001:db8::9', 'ff3e::1', 4) + pim)
  end
end
