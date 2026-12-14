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
require 'pim/option'

class Option_Test < Test::Unit::TestCase
  include PIM

  def test_holdtime
    o = Option.new(type: :holdtime, value: 105)
    assert_instance_of Option::Holdtime, o
    assert_equal '000100020069', o.to_shex
    assert_equal 'Hold Time Option (1), length 2, Value: 1m45s', o.to_s
    assert_equal o, Option.new(o.encode)
    assert_equal 'infinity', Option.new(type: :holdtime, value: 0xffff).to_s[/infinity/]
  end

  # tcpdump's line for FRR's option: "T-bit=0, LAN delay 500ms, ...".
  def test_lan_prune_delay
    o = Option.new(type: :lan_prune_delay, t: true, propagation_delay: 500, override_interval: 2500)
    assert_equal '0002000481f409c4', o.to_shex
    assert_equal({ type: :lan_prune_delay, t: true, propagation_delay: 500, override_interval: 2500 }, Option.new(o.encode).to_hash)
    assert_match(/T-bit=1, LAN delay 500ms, Override interval 2500ms/, o.to_s)
  end

  def test_dr_priority_and_genid
    assert_equal '0013000400000001', Option.new(type: :dr_priority, value: 1).to_shex
    g = Option.new(type: :genid, value: 0x7e1fecb0)
    assert_equal 'Generation ID Option (20), length 4, Value: 0x7e1fecb0', g.to_s
  end

  def test_address_list
    o = Option.new(type: :address_list, addresses: ['10.0.0.2', 'fd99::2'])
    assert_equal({ type: :address_list, addresses: ['10.0.0.2', 'fd99::2'] }, Option.new(o.encode).to_hash)
    assert_equal 24, o.length
  end

  # An unknown type, or a value given as octets, is kept as octets under
  # its type; 18 is the deprecated one.
  def test_unknown_and_octets
    u = Option.new(type: 65001, value: "\x01\x02".b)
    assert_instance_of Option::Unknown, u
    assert_equal 'fde900020102', u.to_shex
    d = Option.new(type: 18, value: "\x00\x00\x00\x00".b)
    assert_equal({ type: 18, value: "\x00\x00\x00\x00".b }, Option.new(d.encode).to_hash)
    raw = Option.new(type: 1, value: "\x00\x00\x00\x69".b)
    assert_instance_of Option::Unknown, raw
    assert_equal 'Hold Time Option (1), length 4, Value: 00000069', raw.to_s
  end

  # A Holdtime of four octets on the wire is not a Holdtime: it is kept.
  def test_known_type_with_the_wrong_length_is_kept_as_octets
    o = Option.new(['0001000400000069'].pack('H*'))
    assert_instance_of Option::Unknown, o
    assert_equal 1, o.type
  end

  # A length that says more than the Hello holds is kept, with what was
  # there.
  def test_read_keeps_a_length_that_overruns
    octets = ['000100090069'].pack('H*')
    o, used = Option.read(octets, 0)
    assert_equal 6, used
    assert_equal({ type: 1, value: "\x00\x69".b, length: 9 }, o.to_hash)
    assert_equal octets, o.encode
  end

  def test_read_fewer_than_four_octets
    o, used = Option.read("\x00\x01\x00".b, 0)
    assert_equal 3, used
    assert_nil o.type
    assert_equal "\x00\x01\x00".b, o.encode
  end

  def test_length_given_on_purpose
    o = Option.new(type: :holdtime, value: 105, length: 7)
    assert_equal '000100070069', o.to_shex
  end

  def test_refuses_what_does_not_fit
    assert_raise(ArgumentError) { Option.new(type: :holdtime, value: 0x10000) }
    assert_raise(ArgumentError) { Option.new(type: :nope) }
    assert_raise(ArgumentError) { Option.new(type: :holdtime, nope: 1) }
  end

  # A value longer than 65535 octets: the length worked out from it
  # cannot be sent, so encode raises, rather than send it mod 65536. A
  # length given is sent as given.
  def test_an_option_length_that_does_not_fit_raises
    big = Option.new(type: 1234, value: 'x' * 65_536)
    assert_raise(ArgumentError) { big.encode }
    assert_equal '04d2ffff', Option.new(type: 1234, value: 'x' * 65_536, length: 0xffff).to_shex[0, 8]
    assert_equal 65_539, Option.new(type: 1234, value: 'x' * 65_535).encode.bytesize
  end


  # Read alone, a known option keeps the octets past its value and
  # writes them back. One whose length is not its type's is an Unknown
  # through Option.new, and keeps its octets either way.
  def test_a_known_option_read_alone_keeps_what_follows
    octets = ['000100020069abcd'].pack('H*')
    h = Option::Holdtime.new(octets)
    assert_equal 105, h.value
    assert_equal "\xab\xcd".b, h.extra
    assert_equal octets, h.encode
    assert_equal h, Option::Holdtime.new(h.to_hash)
    assert_equal h, Option.new(octets)
    lying = ['000100040069abcd'].pack('H*')
    assert_equal lying, Option::Holdtime.new(lying).encode
    assert_kind_of Option::Unknown, Option.new(lying)
    assert_raise(ArgumentError) { Option::DrPriority.new(['0013000200'].pack('H*')) }
  end
end
