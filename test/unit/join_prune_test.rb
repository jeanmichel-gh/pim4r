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
require 'pim/join_prune'

class JoinPrune_Test < Test::Unit::TestCase
  include PIM

  # The example of routescope's docs/design/pim-sm.md, "The codec".
  def design
    Message.new(type: :join_prune, upstream: '10.0.0.1', holdtime: 210,
                groups: [{ group: '239.1.1.1/32', joins: [{ source: '10.9.9.9', wildcard: true, rpt: true }] }])
  end

  def test_the_design_example
    m = design
    assert_instance_of JoinPrune, m
    assert_equal '01000a00000100' '0100d2' '01000020ef010101' '00010000' '010007200a090909',
                 Codec.hex(m.encode.byteslice(4..))
    assert_equal :star_g, m.groups[0].joins[0].kind
    assert_equal m, Message.new(m.encode)
  end

  # FRR's (*,G) Join, from test/fixtures/frr-pim.pcap.
  def test_frr_octets
    frr = ['2300cc0b01000a63000b000100d201000020ef010202000100000100' \
           '07200a63000b'].pack('H*')
    m = Message.new(frr)
    assert_equal({ type: :join_prune, upstream: '10.99.0.11', holdtime: 210,
                   groups: [{ group: '239.1.2.2/32', joins: [{ source: '10.99.0.11', wildcard: true, rpt: true }] }] },
                 m.to_hash)
    assert_equal frr, m.encode
    assert_equal 'upstream-neighbor: 10.99.0.11, 1 group(s), holdtime: 3m30s', m.detail
    assert_equal '239.1.2.2, joined sources: 1, pruned sources: 0', m.groups[0].to_s
  end

  def test_joins_and_prunes_of_every_kind
    m = JoinPrune.new(upstream: '10.0.0.1',
                      groups: [{ group: '239.1.1.1', joins: ['10.9.9.9'],
                                 prunes: [{ source: '10.8.8.8', rpt: true }] },
                               { group: '239.2.2.2', prunes: [{ source: '10.1.1.1', wildcard: true, rpt: true }] }])
    back = Message.new(m.encode)
    assert_equal [[:sg], [:sg_rpt]], [back.groups[0].joins.map(&:kind), back.groups[0].prunes.map(&:kind)]
    assert_equal [:star_g], back.groups[1].prunes.map(&:kind)
    assert_equal m.to_hash, back.to_hash
  end

  # Counts that lie are kept, and the sources there are read.
  def test_counts_that_lie
    m = JoinPrune.new(upstream: '10.0.0.1', num_groups: 3,
                      groups: [{ group: '239.1.1.1', joins: ['10.9.9.9'], joined_count: 1, pruned_count: 4 }])
    back = Message.new(m.encode)
    assert_equal [3, 1, 4, 0], [back.num_groups, back.groups.size, back.groups[0].pruned_count, back.groups[0].prunes.size]
    assert_equal m.encode, back.encode
    assert_equal({ group: '239.1.1.1/32', joins: ['10.9.9.9'], pruned_count: 4 }, back.groups[0].to_hash)
  end

  # A source list cut short keeps its count and the sources there.
  def test_a_source_list_cut_short
    whole = design.encode
    cut = whole.byteslice(0, whole.bytesize - 8)
    m = Message.new(cut)
    assert_equal [1, 0], [m.groups[0].joined_count, m.groups[0].joins.size]
    assert_equal cut.byteslice(4..), m.encode.byteslice(4..)
  end

  # A group set cut before its counts ends the message: its octets are
  # the trailer.
  def test_a_group_set_cut_short
    whole = design.encode
    cut = whole.byteslice(0, whole.bytesize - 10)
    m = Message.new(cut)
    assert_instance_of JoinPrune, m
    assert_empty m.groups
    assert_equal cut.byteslice(14..), m.trailer
    assert_equal cut.byteslice(4..), m.encode.byteslice(4..)
  end

  # Too short for the upstream neighbor and the holdtime: Unknown.
  def test_too_short_is_unknown
    assert_instance_of Message::Unknown, Message.new(['230000000100'].pack('H*'))
  end

  def test_group_set_four_ways
    a = JoinPrune::GroupSet.new(group: '239.1.1.1', joins: ['10.9.9.9'])
    [JoinPrune::GroupSet.new({ group: '239.1.1.1', joins: ['10.9.9.9'] }), JoinPrune::GroupSet.new(a.encode),
     JoinPrune::GroupSet.new(a)].each { assert_equal a, _1 }
  end

  # Read alone, a group set keeps the octets after it and writes them
  # back; a Join/Prune hands it only its own.
  def test_a_group_set_read_alone_keeps_what_follows
    a = JoinPrune::GroupSet.new(group: '239.1.1.1', joins: ['10.9.9.9'])
    b = JoinPrune::GroupSet.new(a.encode + "\x00\x01".b)
    assert_equal "\x00\x01".b, b.extra
    assert_equal a.encode + "\x00\x01".b, b.encode
    assert_equal "\x00\x01".b, b.to_hash[:extra]
    assert_equal b, JoinPrune::GroupSet.new(b.to_hash)
    jp = JoinPrune.new(JoinPrune.new(upstream: '10.0.0.1', groups: [b]).encode)
    assert_equal '', jp.groups.last.extra
  end

  def test_ipv6_family_from_the_upstream
    assert_true JoinPrune.new(upstream: 'fe80::1').ipv6?
    assert_false JoinPrune.new(upstream: '10.0.0.1').ipv6?
  end

  def groups(n) = (1..n).map { { group: "239.1.#{_1 / 256}.#{_1 % 256}/32" } }
  def sources(n) = (1..n).map { { source: "10.#{_1 / 65_536}.#{(_1 / 256) % 256}.#{_1 % 256}/32" } }

  # Num groups is 8 bits: 256 groups cannot be counted in it. Given, it
  # is sent as given.
  def test_a_group_count_that_does_not_fit_raises
    assert_raise(ArgumentError) { JoinPrune.new(upstream: '10.0.0.1', groups: groups(256)).encode }
    assert_equal 255, Message.new(JoinPrune.new(upstream: '10.0.0.1', groups: groups(255)).encode).num_groups
    m = JoinPrune.new(upstream: '10.0.0.1', num_groups: 3, groups: groups(256))
    assert_equal 3, m.encode.getbyte(4 + 6 + 1)
  end

  # Number of Joined and Pruned Sources are 16 bits.
  def test_a_source_count_that_does_not_fit_raises
    assert_raise(ArgumentError) do
      JoinPrune::GroupSet.new(group: '239.1.1.1/32', joins: sources(65_536)).encode
    end
    assert_raise(ArgumentError) do
      JoinPrune::GroupSet.new(group: '239.1.1.1/32', prunes: sources(65_536)).encode
    end
    set = JoinPrune::GroupSet.new(group: '239.1.1.1/32', joined_count: 1, joins: sources(65_536))
    assert_equal [1, 0], set.encode.byteslice(8, 4).unpack('nn')
  end

end
