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
require_relative '../../support/pcap'

# What FRR 10.7.1's pimd and Linux hosts sent on 2026-12-19, and the
# messages the codec builds that neither sends.
#
#   igmp          FRR querying at v3 and at v2: General, Group Specific
#                 and Group-and-Source Specific Queries; Linux hosts at
#                 v3 (TO_EX, BLOCK, ALLOW, TO_IN, IS_EX, IS_IN), forced
#                 to v2 (Reports, Leave) and to v1 (Reports).
#                 test/fixtures/record-igmp.sh records it.
#   igmp-crafted  Every version and edge the others lack, in IPv4 with
#                 TTL 1 and the Router Alert.
#                 test/fixtures/record-igmp-crafted.rb writes it.
#
# Each has tcpdump 4.99's line for every packet beside it, and to_s is
# that line, but for the other protocols IGMP carries, which tcpdump
# dissects and the codec does not.
class IgmpFixtures_Test < Test::Unit::TestCase
  include IGMP

  DIR = File.expand_path('../../fixtures', __dir__)

  def packets(name)
    Pcap.packets(File.join(DIR, "#{name}.pcap"), protocol: Pcap::IGMP).map { [_1, Message.new(_1.payload)] }
  end

  def lines(name)
    File.readlines(File.join(DIR, "#{name}.tcpdump.txt"), chomp: true)
  end

  def test_every_packet_round_trips
    %w[igmp igmp-crafted].each do |name|
      list = packets(name)
      assert_operator list.size, :>=, 40, name
      list.each do |pk, m|
        assert_equal pk.payload, m.encode, "#{name}: #{m}"
        assert_equal m, Message.new(m.to_hash), "#{name}: #{m}"
      end
    end
  end

  def test_to_s_is_tcpdumps_line
    other = []
    %w[igmp igmp-crafted].each do |name|
      packets(name).zip(lines(name)).each do |(_pk, m), line|
        next other << m.type if m.is_a?(Message::Unknown) && Message::Unknown::OTHER.key?(m.type)

        assert_equal line, m.to_s, name
      end
    end
    assert_equal [0x13, 0x14, 0x1e, 0x1f], other
  end

  def test_every_kind_was_sent
    list = packets('igmp')
    kinds = list.map { |_, m| m.is_a?(Query) ? [:query, m.version, m.kind] : [m.class.name] }
    assert_include kinds, [:query, 3, :general]
    assert_include kinds, [:query, 3, :group]
    assert_include kinds, [:query, 3, :group_and_source]
    assert_include kinds, [:query, 2, :general]
    assert_include kinds, [:query, 2, :group]
    records = list.flat_map { |_, m| m.is_a?(V3Report) ? m.records.map(&:type) : [] }.uniq.sort
    assert_equal %i[allow block is_ex is_in to_ex to_in], records
    assert_equal [1, 2], list.map(&:last).grep(Report).map(&:version).uniq.sort
    assert_true list.any? { _2.is_a?(Leave) }
  end

  # Every message had TTL 1, the Router Alert and a good checksum, and
  # the router of its network, configured as FRR there was, finds
  # nothing in it.
  def test_validation_finds_nothing
    version = { '10.96.0' => 3, '10.95.0' => 2 }
    packets('igmp').each do |pk, m|
      net = pk.source[/\A\d+\.\d+\.\d+/]
      assert_equal [1, true], [pk.ttl, pk.router_alert], m.to_s
      found = Validation.check(m, src: pk.source, dst: pk.destination, router_alert: true,
                                  subnets: ["#{net}.0/24"], ssm: Validation::SSM, version: version.fetch(net))
      assert_empty found.map(&:to_s), m.to_s
    end
  end
end
