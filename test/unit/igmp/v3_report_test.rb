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
require 'igmp/v3_report'

class IgmpV3Report_Test < Test::Unit::TestCase
  include IGMP

  # Linux 7.0's, from test/fixtures/igmp.pcap: a join from any source,
  # TO_EX({}); and the answer to a General Query, IS_EX({}) for
  # 239.3.3.3 and IS_IN({10.9.9.9}) for 232.1.1.1.
  TO_EX = '2200e9fb0000000104000000ef010101'
  CURRENT = '2200ece00000000202000000ef03030301000001e80101010a090909'

  def read(hex) = Message.new([hex].pack('H*'))

  def test_linux_join
    r = read(TO_EX)
    assert_instance_of V3Report, r
    assert_equal({ type: :report, version: 3, records: [{ type: :to_ex, group: '239.1.1.1' }] }, r.to_hash)
    assert_equal TO_EX, V3Report.new(records: [{ type: :to_ex, group: '239.1.1.1' }]).to_shex
    assert_equal 'igmp v3 report, 1 group record(s)', r.to_s
  end

  def test_linux_current_state
    r = read(CURRENT)
    assert_equal %i[is_ex is_in], r.records.map(&:type)
    assert_equal ['10.9.9.9'], r.records[1].sources
    assert_equal CURRENT, Message.new(r.to_hash).to_shex
  end

  # 4.2.13: the six types by name, and the codes.
  def test_record_types
    { is_in: 1, is_ex: 2, to_in: 3, to_ex: 4, allow: 5, block: 6 }.each do |name, code|
      r = GroupRecord.new(type: name, group: '239.1.1.1')
      assert_equal code, r.code
      assert_true r.known?
      assert_equal name, GroupRecord.new(r.encode).type
    end
    assert_raise(ArgumentError) { GroupRecord.new(type: :leave, group: '239.1.1.1') }
  end

  # Unrecognized record types are kept with their number (4.2.13).
  def test_unknown_record_type
    r = GroupRecord.new(type: 7, group: '239.1.1.1', sources: ['10.9.9.9'])
    assert_false r.known?
    assert_equal 7, GroupRecord.new(r.encode).type
    assert_equal({ type: 7, group: '239.1.1.1', sources: ['10.9.9.9'] }, r.to_hash)
  end

  # 4.2.7: Aux Data Len counts 32-bit words.
  def test_aux_data
    r = GroupRecord.new(type: :is_ex, group: '239.1.1.1', aux: "\x00\x00\x00\x01\x00\x00\x00\x02".b)
    assert_equal 2, r.aux_len
    assert_equal '02020000', r.to_shex[0, 8]
    back = GroupRecord.new(r.encode)
    assert_equal r.aux, back.aux
    assert_raise(ArgumentError) { GroupRecord.new(type: :is_ex, group: '239.1.1.1', aux: "\x01".b) }
    lie = GroupRecord.new(type: :is_ex, group: '239.1.1.1', aux: "\x01".b, aux_len: 0)
    assert_equal({ type: :is_ex, group: '239.1.1.1', aux_len: 0, aux: "\x01".b }, lie.to_hash)
  end

  # Read alone, a record keeps the octets past it as extra.
  def test_extra
    r = GroupRecord.new(["#{TO_EX[16..]}abcd"].pack('H*'))
    assert_equal "\xab\xcd".b, r.extra
    assert_equal "#{TO_EX[16..]}abcd", r.to_shex
    assert_raise(ArgumentError) { GroupRecord.new(["#{TO_EX[16..]}"[0, 14]].pack('H*')) }
  end

  # A count that lies is kept; records are read while the octets hold a
  # whole one, and the rest is the trailer (4.2.12).
  def test_number_of_records_as_given
    r = V3Report.new(number_of_records: 2, records: [{ type: :allow, group: '239.1.1.1' }])
    back = read(r.to_shex)
    assert_equal 2, back.number_of_records
    assert_equal 1, back.records.size
    assert_equal r, back
    cut = read("#{TO_EX[0, 12]}0002#{TO_EX[16..]}05000001ef01")
    assert_equal 1, cut.records.size
    assert_equal "\x05\x00\x00\x01\xef\x01".b, cut.trailer
  end

  def test_reserved_and_flags
    r = V3Report.new(reserved: 1, flags: 0xffff)
    assert_equal({ type: :report, version: 3, reserved: 1, flags: 0xffff, records: [] }, read(r.to_shex).to_hash)
    assert_raise(ArgumentError) { V3Report.new(version: 2) }
  end

  def test_tcpdump_lines
    assert_equal 'igmp v3 report [invalid len 8]', V3Report.new.to_s
    assert_equal 'igmp v3 report [invalid len 18]',
                 V3Report.new(records: [{ type: :to_ex, group: '239.1.1.1' }], trailer: "\x00\x00".b).to_s
    assert_equal '[gaddr 232.1.1.1 allow, 2 source(s)]',
                 GroupRecord.new(type: :allow, group: '232.1.1.1', sources: ['10.9.9.9', '10.9.9.10']).to_s
    assert_equal '[gaddr 239.1.1.1  [v3-report-#7], 0 source(s)]', GroupRecord.new(type: 7, group: '239.1.1.1').to_s
  end
end
