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
require 'pim4r'

# The header, the registry, Unknown, and the checksum's contract
# (routescope docs/design/pim-sm.md, "The checksum's contract").
class Message_Test < Test::Unit::TestCase
  include PIM

  HELLO = { type: :hello, options: [{ type: :holdtime, value: 105 }] }.freeze

  def jp6
    { type: :join_prune, upstream: 'fe80::1', groups: [{ group: 'ff3e::1/128', joins: ['2001:db8::9'] }] }
  end

  def test_the_factory_gives_the_class_of_the_type
    { hello: Hello, register: Register, register_stop: RegisterStop, join_prune: JoinPrune,
      bootstrap: Bootstrap, assert: Assert, candidate_rp_adv: CandidateRpAdv }.each do |name, klass|
      assert_equal klass, Message.class_for(name)
      assert_equal name, klass.message_name
    end
    assert_equal [0, 1, 2, 3, 4, 5, 8], Message::REGISTRY.keys.sort
  end

  def test_four_ways
    a = Message.new(HELLO)
    [Message.new(**HELLO), Message.new(a.encode), Message.new(a), Hello.new(HELLO)].each { assert_equal a, _1 }
  end

  def test_header
    m = Message.new(HELLO)
    assert_equal 0x20, m.encode.getbyte(0)
    assert_equal 'PIMv2, Hello, length 10', m.to_s
    odd = Message.new(HELLO.merge(version: 3, reserved: 0xff))
    assert_equal [0x30, 0xff], odd.encode.bytes.first(2)
    assert_equal 'PIMv3, length 10', odd.to_s
    assert_equal({ type: :hello, version: 3, reserved: 0xff, options: HELLO[:options] }, Message.new(odd.encode).to_hash)
  end

  # PIM-DM's Graft and any type PIM-SM does not define are kept as
  # octets, under tcpdump's names.
  def test_unknown_types
    g = Message.new(Message.new(type: 6, body: "\x01".b).encode)
    assert_instance_of Message::Unknown, g
    assert_equal 'PIMv2, Graft, length 5', g.to_s
    assert_equal({ type: 6, body: "\x01".b }, g.to_hash)
    assert_equal g, Message.new(g.to_hash)
    assert_equal 'PIMv2, Unknown Type, length 4', Message.new(type: 12, body: '').to_s
  end

  # A known type too short for its fixed fields is kept whole.
  def test_a_known_type_too_short_is_unknown
    m = Message.new(['250000000100'].pack('H*'))
    assert_instance_of Message::Unknown, m
    assert_equal :assert, m.name
    assert_equal 'PIMv2, Assert, length 6', m.to_s
    assert_equal m, Message.new(m.to_hash)
    assert_equal m.encode, Message.new(m.to_hash).encode
  end

  def test_refuses_fewer_than_four_octets
    assert_raise(ArgumentError) { Message.new("\x20\x00".b) }
    assert_raise(ArgumentError) { Message.new(type: :hello, nope: 1) }
    assert_raise(ArgumentError) { Message.new({}) }
  end

  # 4.9: over the whole message, the checksum field zeroed.
  def test_checksum_over_ipv4
    m = Message.new(HELLO)
    octets = m.encode
    assert_equal 0, Codec.checksum(octets)
    assert_true m.checksum_ok?
    assert_equal octets.byteslice(2, 2).unpack1('n'), m.checksum
  end

  # A checksum given is written as it is, with or without addresses.
  def test_a_wrong_checksum_given_is_kept
    m = Message.new(HELLO.merge(checksum: 0xdead))
    assert_equal 0xdead, m.encode.byteslice(2, 2).unpack1('n')
    assert_equal 0xdead, m.encode(src: 'fe80::1', dst: 'ff02::d').byteslice(2, 2).unpack1('n')
    assert_false m.checksum_ok?
    parsed = Message.new(m.encode)
    assert_equal 0xdead, parsed.given_checksum
    assert_equal({ type: :hello, checksum: 0xdead, options: HELLO[:options] }, parsed.to_hash)
    six = Message.new(jp6.merge(checksum: 0xbeef))
    assert_equal 0xbeef, six.encode.byteslice(2, 2).unpack1('n')
    assert_equal 0xbeef, six.encode(src: 'fe80::2', dst: 'ff02::d').byteslice(2, 2).unpack1('n')
  end

  # A right IPv4 checksum read from the wire is the computed one: to_hash
  # leaves it out.
  def test_a_right_ipv4_checksum_read_is_not_in_the_hash
    m = Message.new(Message.new(HELLO).encode)
    assert_nil m.given_checksum
    assert_equal HELLO, m.to_hash
  end

  # Over IPv6 the checksum covers the pseudo-header; without addresses
  # encode refuses, naming them.
  def test_ipv6_needs_its_addresses
    m = Message.new(jp6)
    assert_true m.ipv6?
    e = assert_raise(ArgumentError) { m.encode }
    assert_match(/src: and dst:/, e.message)
    octets = m.encode(src: 'fe80::2', dst: 'ff02::d')
    assert_equal 0, Codec.checksum(Codec.pseudo_header('fe80::2', 'ff02::d', octets.bytesize) + octets)
    assert_raise(ArgumentError) { m.encode(src: 'fe80::2') }
  end

  # A parsed IPv6 message keeps its checksum, so it encodes back byte for
  # byte with no addresses.
  def test_ipv6_round_trips_without_addresses
    octets = Message.new(jp6).encode(src: 'fe80::2', dst: 'ff02::d')
    m = Message.new(octets)
    assert_equal octets, m.encode
    assert_equal octets, Message.new(m.to_hash).encode
    assert_true m.checksum_ok?(src: 'fe80::2', dst: 'ff02::d')
    assert_false m.checksum_ok?(src: 'fe80::3', dst: 'ff02::d')
  end

  # An IPv6 message built without a checksum, from another instance,
  # goes through its hash, since its octets need addresses.
  def test_ipv6_from_another_instance
    a = Message.new(jp6)
    assert_equal a.to_hash, Message.new(a).to_hash
    assert_equal a, Message.new(a)
  end

  # A Hello names no address its family must match: without src:, its
  # checksum is IPv4's. With an IPv6 src:, the pseudo-header's.
  def test_a_hello_over_ipv6
    m = Message.new(HELLO)
    assert_false m.ipv6?
    six = m.encode(src: 'fe80::2', dst: 'ff02::d')
    assert_not_equal m.encode, six
    assert_true Message.new(six).checksum_ok?(src: 'fe80::2', dst: 'ff02::d')
  end

  def test_trailer_is_kept
    h = { type: :register_stop, group: '239.1.1.1/32', source: '10.9.9.9', trailer: "\xaa".b }
    m = Message.new(Message.new(h).encode)
    assert_equal "\xaa".b, m.trailer
    assert_equal h, m.to_hash
  end

  # Octets added after a message make its checksum wrong: it is kept.
  def test_octets_added_keep_the_old_checksum
    octets = Message.new(type: :register_stop, group: '239.1.1.1', source: '10.9.9.9').encode
    m = Message.new(octets + "\xaa".b)
    assert_equal octets.byteslice(2, 2).unpack1('n'), m.given_checksum
    assert_false m.checksum_ok?
  end
end
