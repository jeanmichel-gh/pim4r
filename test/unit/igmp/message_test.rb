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
require 'igmp'

class IgmpMessage_Test < Test::Unit::TestCase
  include IGMP

  # A v2 Leave and a v3 Report Linux sent (test/fixtures/igmp.pcap).
  LEAVE = '1700f7faef020202'
  REPORT = '2200e9fb0000000104000000ef010101'

  def octets(hex) = [hex].pack('H*')

  def test_the_factory_gives_the_class_of_the_type
    assert_instance_of Query, Message.new(type: :query)
    assert_instance_of Query, Message.new(type: :query, version: 2)
    assert_instance_of Report, Message.new(type: :report, version: 1, group: '239.1.1.1')
    assert_instance_of Report, Message.new(type: :report, version: 2, group: '239.1.1.1')
    assert_instance_of V3Report, Message.new(type: :report, version: 3)
    assert_instance_of V3Report, Message.new(type: :report)
    assert_instance_of Leave, Message.new(type: :leave, group: '239.1.1.1')
    assert_instance_of Leave, Message.new(octets(LEAVE))
    assert_instance_of V3Report, Message.new(octets(REPORT))
    assert_raise(ArgumentError) { Message.new(type: :hello) }
    assert_raise(ArgumentError) { Message.new({}) }
  end

  def test_four_ways
    a = Message.new(type: :leave, group: '239.2.2.2')
    [Message.new({ type: :leave, group: '239.2.2.2' }), Message.new(a.encode), Message.new(a), Leave.new(a.encode)].each do
      assert_equal a, _1
      assert_not_same a, _1
    end
    assert_equal LEAVE, a.to_shex
    assert_raise(ArgumentError) { Leave.new(Message.new(type: :query)) }
  end

  def test_a_constructor_leaves_its_string
    s = octets(REPORT)
    Message.new(s)
    assert_equal REPORT, s.unpack1('H*')
  end

  # RFC 9776 4: unknown types are kept with their octets.
  def test_unknown_types
    m = Message.new(octets('300a1234aabbccdd'))
    assert_instance_of Message::Unknown, m
    assert_equal({ type: 0x30, code: 10, checksum: 0x1234, body: "\xaa\xbb\xcc\xdd".b }, m.to_hash)
    assert_equal '300a1234aabbccdd', m.to_shex
    assert_equal 'igmp-48', m.to_s
    assert_equal 'Unknown Type', m.title
  end

  def test_a_known_type_too_short_is_unknown
    m = Message.new(octets('1700e8ffef02'))
    assert_instance_of Message::Unknown, m
    assert_equal 0x17, m.type
    assert_equal 'Leave', m.title
    assert_equal ' [|igmp]', m.to_s
  end

  # RFC 9776 7.1: a Query of 9 to 11 octets has no version.
  def test_a_query_of_no_version_is_unknown
    [9, 10, 11].each do |n|
      m = Message.new(octets('1164000000000000') + ("\x00".b * (n - 8)))
      assert_instance_of Message::Unknown, m, n.to_s
    end
    assert_raise(ArgumentError) { Query.new(octets('11640000000000000000')) }
  end

  def test_unknown_built_from_a_name
    m = Message.new(type: :query, code: 100, body: "\x00" * 6)
    assert_instance_of Message::Unknown, m
    assert_equal 0x11, m.type
    assert_equal 0x16, Message.new(type: :report, version: 2, body: '').type
    assert_equal 0x22, Message.new(type: :report, body: '').type
  end

  def test_refuses_fewer_than_four_octets
    assert_raise(ArgumentError) { Message.new("\x17\x00\x00".b) }
  end

  def test_checksum_computed
    m = Leave.new(group: '239.2.2.2')
    assert_equal 0xf7fa, m.checksum
    assert_nil m.given_checksum
    assert_true m.checksum_ok?
  end

  def test_a_wrong_checksum_given_is_kept
    m = Leave.new(group: '239.2.2.2', checksum: 0xdead)
    assert_equal 'dead', m.to_shex[4, 4]
    assert_false m.checksum_ok?
    assert_equal 0xdead, Message.new(m.encode).to_hash[:checksum]
  end

  # RFC 1071 1: the receiver sums the message with its checksum field;
  # all ones is right. Where the computed checksum is 0x0000, 0xffff
  # gives that sum too: it is right, and kept as read.
  def test_ffff_for_a_zero_checksum_is_right
    assert_equal 0, Leave.new(group: '232.255.0.0').checksum
    m = Message.new(octets('1700ffffe8ff0000'))
    assert_true m.checksum_ok?
    assert_equal 0xffff, m.checksum
    assert_equal '1700ffffe8ff0000', m.to_shex
    assert_true Message.new(octets('1700' + '0000' + 'e8ff0000')).checksum_ok?
    assert_false Message.new(octets('1700fffee8ff0000')).checksum_ok?
    assert_true Leave.new(group: '232.255.0.0', checksum: 0xffff).checksum_ok?
  end

  def test_a_right_checksum_read_is_not_in_the_hash
    assert_false Message.new(octets(LEAVE)).to_hash.key?(:checksum)
  end

  # The checksum covers the trailer (RFC 9776 4.1.10, 4.2.12; RFC 2236 2.5).
  def test_trailer_is_kept_and_checksummed
    m = Leave.new(group: '239.2.2.2', trailer: "\x01\x02".b)
    assert_equal "#{LEAVE[0, 4]}#{format('%04x', m.checksum)}ef0202020102", m.to_shex
    assert_not_equal 0xf7fa, m.checksum
    back = Message.new(m.encode)
    assert_equal "\x01\x02".b, back.trailer
    assert_true back.checksum_ok?
  end

  def test_octets_added_keep_the_old_checksum
    m = Message.new(octets(LEAVE) + "\x00\x01".b)
    assert_false m.checksum_ok?
    assert_equal 0xf7fa, m.to_hash[:checksum]
  end

  def test_unknown_fields_are_refused
    assert_raise(ArgumentError) { Leave.new(group: '239.1.1.1', holdtime: 1) }
  end

  def test_addresses
    assert_raise(ArgumentError) { Leave.new(group: 'ff3e::1') }
    assert_raise(ArgumentError) { Leave.new }
  end
end
