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
require 'igmp/report'

class IgmpReport_Test < Test::Unit::TestCase
  include IGMP

  # Linux 7.0's, from test/fixtures/igmp.pcap: a host forced to v1, one
  # forced to v2, and that one's Leave.
  V1 = '1200faf6ef040404'
  V2 = '1600f8faef020202'
  LEAVE = '1700f7faef020202'

  def read(hex) = Message.new([hex].pack('H*'))

  def test_linux_v1_report
    r = read(V1)
    assert_instance_of Report, r
    assert_equal({ type: :report, version: 1, group: '239.4.4.4' }, r.to_hash)
    assert_equal 0x12, r.type
    assert_equal V1, Report.new(version: 1, group: '239.4.4.4').to_shex
    assert_equal 'igmp v1 report 239.4.4.4', r.to_s
    assert_equal 'v1 Report', r.title
  end

  def test_linux_v2_report
    r = read(V2)
    assert_equal({ type: :report, version: 2, group: '239.2.2.2' }, r.to_hash)
    assert_equal V2, Report.new(version: 2, group: '239.2.2.2').to_shex
    assert_equal 'igmp v2 report 239.2.2.2', r.to_s
  end

  def test_linux_leave
    l = read(LEAVE)
    assert_instance_of Leave, l
    assert_equal({ type: :leave, group: '239.2.2.2' }, l.to_hash)
    assert_equal 'igmp leave 239.2.2.2', l.to_s
  end

  # RFC 2236 2.2: the second octet is zero when sent, ignored when read;
  # kept here, so a sender can set it.
  def test_reserved_is_kept
    r = Report.new(version: 2, reserved: 100, group: '239.2.2.2')
    assert_equal '64', r.to_shex[2, 2]
    assert_equal 100, read(r.to_shex).reserved
    assert_equal 7, read(Leave.new(group: '239.2.2.2', reserved: 7).to_shex).reserved
  end

  # RFC 2236 2.5: what follows the first 8 octets is the trailer.
  def test_trailer
    r = read("#{V2}00000000")
    assert_equal "\x00\x00\x00\x00".b, r.trailer
    assert_equal 'igmp v2 report 239.2.2.2', r.to_s
  end

  # A type code names the version: 0x12 is v1's Report, 0x16 v2's
  # (RFC 9776 Table 2). A version that says otherwise is refused, not
  # sent under the other code.
  def test_a_type_code_gives_the_version
    assert_equal V1[0, 2], Message.new(type: 0x12, group: '239.4.4.4').to_shex[0, 2]
    assert_equal 1, Message.new(type: 0x12, group: '239.4.4.4').version
    assert_equal 2, Report.new(type: 0x16, group: '239.2.2.2').version
    assert_equal 1, Message.new(type: 0x12, version: 1, group: '239.4.4.4').version
    assert_raise(ArgumentError) { Message.new(type: 0x12, version: 2, group: '239.4.4.4') }
    assert_raise(ArgumentError) { Report.new(type: 0x16, version: 1, group: '239.2.2.2') }
  end

  # A class built with another message's type refuses it.
  def test_another_type_is_refused
    assert_raise(ArgumentError) { Report.new(type: 0x17, group: '239.2.2.2') }
    assert_raise(ArgumentError) { Report.new(type: :leave, version: 2, group: '239.2.2.2') }
    assert_raise(ArgumentError) { Leave.new(type: 0x16, group: '239.2.2.2') }
    assert_raise(ArgumentError) { Leave.new(type: :report, group: '239.2.2.2') }
    assert_equal LEAVE, Leave.new(type: 0x17, group: '239.2.2.2').to_shex
  end

  def test_needs_version_and_group
    assert_raise(ArgumentError) { Report.new(group: '239.1.1.1') }
    assert_raise(ArgumentError) { Report.new(version: 3, group: '239.1.1.1') }
    assert_raise(ArgumentError) { Report.new(version: 2) }
  end
end
