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
require 'igmp/query'

class IgmpQuery_Test < Test::Unit::TestCase
  include IGMP

  # FRR 10.7.1's, from test/fixtures/igmp.pcap: a v3 General Query with
  # Max Resp Time 5 s and Query Interval 10 s; a v3 Group-and-Source
  # Specific Query; a v2 General Query; a v2 Group Specific Query.
  V3_GENERAL = '1132e4c3000000000a0a0000'
  V3_SOURCES = '110aead7ef010101020a00010a080808'
  V2_GENERAL = '1132eecd00000000'
  V2_GROUP = '110afdf0ef020202'

  def read(hex) = Message.new([hex].pack('H*'))

  def test_frr_v3_general
    q = read(V3_GENERAL)
    assert_instance_of Query, q
    assert_equal 3, q.version
    assert_equal :general, q.kind
    # FRR sets S on its General Queries.
    assert_equal({ type: :query, version: 3, max_resp: 5.0, s: true, qrv: 2, qqi: 10 }, q.to_hash)
    assert_equal V3_GENERAL, Query.new(version: 3, max_resp: 5.0, s: true, qrv: 2, qqi: 10).to_shex
    assert_equal 'igmp query v3 [max resp time 5.0s]', q.to_s
  end

  def test_frr_v3_group_and_source
    q = read(V3_SOURCES)
    assert_equal :group_and_source, q.kind
    assert_false q.s?
    assert_equal ['10.8.8.8'], q.sources
    assert_equal V3_SOURCES,
                 Query.new(max_resp: 1.0, group: '239.1.1.1', qqi: 10, sources: ['10.8.8.8']).to_shex
    assert_equal 'igmp query v3 [max resp time 1.0s] [gaddr 239.1.1.1, 1 source(s)]', q.to_s
  end

  def test_frr_v2
    q = read(V2_GENERAL)
    assert_equal({ type: :query, version: 2, max_resp: 5.0 }, q.to_hash)
    assert_equal 'igmp query v2 [max resp time 50]', q.to_s
    q = read(V2_GROUP)
    assert_equal :group, q.kind
    assert_equal V2_GROUP, Query.new(version: 2, max_resp: 1.0, group: '239.2.2.2').to_shex
    assert_nil q.qqi
  end

  # RFC 9776 7.1: 8 octets, Max Resp Code 0.
  def test_v1
    q = Query.new(version: 1)
    assert_equal '1100eeff00000000', q.to_shex
    assert_equal 1, read(q.to_shex).version
    assert_equal({ type: :query, version: 1 }, q.to_hash)
    assert_equal 'igmp query v1', q.to_s
  end

  # Built otherwise, each would be read as another version.
  def test_refuses_what_another_version_would_read
    assert_raise(ArgumentError) { Query.new(version: 1, max_resp: 1.0) }
    assert_raise(ArgumentError) { Query.new(version: 2, max_resp: 0.0) }
    assert_raise(ArgumentError) { Query.new(version: 2, trailer: "\x00".b) }
    assert_raise(ArgumentError) { Query.new(version: 2, qrv: 2) }
    assert_raise(ArgumentError) { Query.new(version: 4) }
  end

  # 4.1.1: in v3 the float form; in v2 the octet's tenths (RFC 2236 2.2).
  def test_max_resp_both_ways
    assert_equal 100, Query.new.max_resp_code
    assert_equal 0x80, Query.new(max_resp: 12.8).max_resp_code
    assert_equal 0xff, Query.new(max_resp: 3174.4).max_resp_code
    assert_equal 3174.4, Query.new(max_resp_code: 0xff).max_resp
    assert_equal 255, Query.new(version: 2, max_resp: 25.5).max_resp_code
    assert_raise(ArgumentError) { Query.new(max_resp: 12.9) }
    assert_raise(ArgumentError) { Query.new(max_resp: 0.05) }
    assert_raise(ArgumentError) { Query.new(version: 2, max_resp: 25.6) }
    assert_raise(ArgumentError) { Query.new(max_resp: 1.0, max_resp_code: 10) }
  end

  # 4.1.7: the QQIC.
  def test_qqi_both_ways
    assert_equal 125, Query.new.qqic
    assert_equal 0x80, Query.new(qqi: 128).qqic
    assert_equal 31_744, Query.new(qqic: 0xff).qqi
    assert_raise(ArgumentError) { Query.new(qqi: 130) }
    assert_raise(ArgumentError) { Query.new(qqi: 125, qqic: 125) }
  end

  # 4.1.4 to 4.1.6: Flags, S and QRV share an octet.
  def test_flags_s_qrv
    q = Query.new(flags: 0x0f, s: true, qrv: 7)
    assert_equal 'ff', q.to_shex[16, 2]
    assert_equal({ type: :query, version: 3, max_resp: 10.0, flags: 15, s: true, qrv: 7, qqi: 125 }, read(q.to_shex).to_hash)
    assert_raise(ArgumentError) { Query.new(qrv: 8) }
    assert_raise(ArgumentError) { Query.new(flags: 16) }
  end

  # A count that lies is sent and read as given; the sources there are
  # read, and the octets after them are the trailer.
  def test_number_of_sources_as_given
    q = Query.new(group: '239.1.1.1', number_of_sources: 3, sources: ['10.9.9.9'])
    assert_equal '0003', q.to_shex[20, 4]
    back = read(q.to_shex)
    assert_equal 3, back.number_of_sources
    assert_equal ['10.9.9.9'], back.sources
    assert_equal q, back
    short = read(Query.new(group: '239.1.1.1', sources: ['10.9.9.9', '10.9.9.10'], number_of_sources: 1).to_shex)
    assert_equal ['10.9.9.9'], short.sources
    assert_equal "\x0a\x09\x09\x0a".b, short.trailer
  end

  def test_tcpdump_lines
    assert_equal 'igmp query v3', Query.new.to_s
    assert_equal 'igmp query v3 [max resp time 1m]', Query.new(max_resp: 60.8).to_s
    assert_equal 'igmp query v3 [max resp time 52m54s]', Query.new(max_resp: 3174.4).to_s
    assert_equal 'igmp query v3 [invalid len 14]', Query.new(trailer: "\x00\x00".b).to_s
    assert_equal 'igmp query v3 [gaddr 239.1.1.1 [invalid number of sources]]',
                 Query.new(group: '239.1.1.1', number_of_sources: 2).to_s
    assert_equal 'igmp query v2 [gaddr 239.1.1.1]', Query.new(version: 2, group: '239.1.1.1').to_s
  end
end
