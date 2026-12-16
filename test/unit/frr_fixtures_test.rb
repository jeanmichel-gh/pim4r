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
require_relative '../support/pcap'

# What FRR 10.7.1's pimd and pim6d sent on 2026-12-14, two routers, a
# source and a receiver on three Docker networks, captured on two
# bridges. test/fixtures/record-frr.sh records them and says how.
#
#   frr-pim   Hellos, Join(*,G) and Join(S,G), Register, Null-Register,
#             Register-Stop, Bootstrap with and without an RP-set,
#             Candidate-RP-Advertisement
#   frr-pim6  pim6d's Hellos
#
# Every packet reads and comes back the same, its checksum is right with
# the addresses it came with, and Validation finds nothing in it.
class FrrFixtures_Test < Test::Unit::TestCase
  include PIM

  DIR = File.expand_path('../fixtures', __dir__)

  def packets(name)
    Pcap.packets(File.join(DIR, "frr-#{name}.pcap")).map { [_1, Message.new(_1.payload)] }
  end

  def test_every_packet_round_trips
    %w[pim pim6].each do |name|
      list = packets(name)
      assert_operator list.size, :>=, 6, name
      list.each do |pk, m|
        assert_equal pk.payload, m.encode, "#{name}: #{m}"
        assert_equal m, Message.new(m.to_hash), name
        assert_true m.checksum_ok?(src: pk.source, dst: pk.destination), "#{name}: #{m}"
      end
    end
  end

  def test_every_type_is_there
    types = packets('pim').map { _2.class }.uniq
    assert_equal [Bootstrap, CandidateRpAdv, Hello, JoinPrune, Register, RegisterStop].map(&:name).sort,
                 types.map(&:name).sort
    assert_true packets('pim').any? { _2.is_a?(Register) && _2.null? }
  end

  def test_validation_finds_nothing
    %w[pim pim6].each do |name|
      packets(name).each do |pk, m|
        assert_empty Validation.check(m, src: pk.source, dst: pk.destination, neighbor: true).map(&:to_s), m.to_s
      end
    end
  end

  # pim6d's Hellos carry the pseudo-header's checksum: right with their
  # addresses, wrong over IPv4's rule. So they keep it in the hash.
  def test_pim6d_checksums_cover_the_pseudo_header
    packets('pim6').each do |pk, m|
      assert_true Codec.ipv6?(pk.source)
      assert_not_nil m.given_checksum
      assert_false m.checksum_ok?
    end
  end

  # FRR's Register checksum covers 8 octets, and its Null-Register's
  # dummy header has a zero checksum, which a receiver must not check
  # (4.9.3).
  def test_registers
    regs = packets('pim').map(&:last).grep(Register)
    regs.each { assert_true _1.checksum_ok? }
    assert_true regs.reject(&:null?).all? { !_1.checksum_ok?(whole: true) }
    nulls = regs.select(&:null?)
    assert_equal [20], nulls.map { _1.packet.bytesize }.uniq
    assert_equal [nil], nulls.map(&:inner_checksum_ok?).uniq
    assert_equal [['10.98.0.10', '239.1.1.1']], regs.map { [_1.inner_source, _1.inner_group] }.uniq
  end

  # Measured: FRR's IPv4 Hello carries its IPv6 address in its Address
  # List, and a C-RP-Adv holdtime of 151 with an interval of 5.
  def test_what_frr_sends
    hello = packets('pim').map(&:last).grep(Hello).find { _1.option(:address_list) }
    assert_true hello.option(:address_list).addresses.all?(&:ipv6?)
    assert_equal [151], packets('pim').map(&:last).grep(CandidateRpAdv).map(&:holdtime).uniq
    joins = packets('pim').map(&:last).grep(JoinPrune).map { _1.groups[0].joins[0].kind }
    assert_equal %i[sg star_g], joins.sort
  end
end
