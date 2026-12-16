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

# RP(G), RFC 7761 4.7.1, and the hash of 4.7.2. The expected hash
# values were computed apart from this code, in Python, from 4.7.2's
# formula as printed.
class RpSet_Test < Test::Unit::TestCase
  include PIM

  def set(*rps, group: '239.0.0.0/8', **opts)
    s = RpSet.new(**opts)
    rps.each { s.add(group: group, rp: _1) }
    s
  end

  # ---- 4.7.1 ----

  def test_no_range_no_rp
    assert_nil RpSet.new.rp('239.1.1.1')
    assert_nil set('10.0.0.1').rp('238.1.1.1')
  end

  def test_one_rp
    assert_equal '10.0.0.1', set('10.0.0.1').rp('239.1.1.1')
  end

  # Step 1: the longest range wins, whatever the priorities.
  def test_the_longest_range_wins
    s = RpSet.new
    s.add(group: '239.0.0.0/8', rp: '10.0.0.2', priority: 0)
    s.add(group: '239.1.0.0/16', rp: '10.0.0.1', priority: 200)
    assert_equal '10.0.0.1', s.rp('239.1.2.3')
    assert_equal '10.0.0.2', s.rp('239.2.2.3')
  end

  # Step 2: within the longest range, the best priority, the lowest
  # number (RFC 5059 4.1).
  def test_the_lower_priority_number_wins
    s = RpSet.new
    s.add(group: '239.0.0.0/8', rp: '10.0.0.9', priority: 192)
    s.add(group: '239.0.0.0/8', rp: '10.0.0.1', priority: 10)
    assert_equal '10.0.0.1', s.rp('239.1.1.1')
    assert_equal ['10.0.0.1'], s.candidates('239.1.1.1').map(&:rp)
  end

  # Steps 3 and 4: several left, the hash picks.
  def test_the_hash_picks_among_equals
    s = set('10.0.0.1', '10.0.0.2', '10.0.0.3')
    assert_equal '10.0.0.3', s.rp('239.1.1.1')
    assert_equal '10.0.0.2', s.rp('239.1.1.4')
  end

  # The hash mask keeps four consecutive groups on one RP (4.7.2).
  def test_four_consecutive_groups_share_an_rp
    s = set('10.0.0.1', '10.0.0.2', '10.0.0.3')
    assert_equal ['10.0.0.3'], (0..3).map { s.rp("239.1.1.#{_1}") }.uniq
    assert_equal ['10.0.0.2'], (4..7).map { s.rp("239.1.1.#{_1}") }.uniq
  end

  # A mask of 0 bits: every group the same RP.
  def test_a_hash_mask_of_zero
    s = set('10.0.0.1', '10.0.0.2', '10.0.0.3', hash_mask_len: 0)
    assert_equal ['10.0.0.3'], %w[239.9.9.9 239.1.1.4 239.200.0.1].map { s.rp(_1) }.uniq
    assert_equal 0, s.hash_mask_len(Socket::AF_INET6)
  end

  def test_the_default_masks
    s = RpSet.new
    assert_equal [30, 126], [s.hash_mask_len(Socket::AF_INET), s.hash_mask_len(Socket::AF_INET6)]
    assert_equal 28, RpSet.new(hash_mask_len: { Socket::AF_INET => 28 }).hash_mask_len(Socket::AF_INET)
  end

  # Equal hash values: the highest address. 10.0.0.1 and 138.0.0.1
  # differ only in bit 31, which mod 2^31 drops.
  def test_equal_values_go_to_the_highest_address
    v = RpSet.hash_value('239.1.1.1', '10.0.0.1', 30)
    assert_equal v, RpSet.hash_value('239.1.1.1', '138.0.0.1', 30)
    assert_equal '138.0.0.1', set('10.0.0.1', '138.0.0.1').rp('239.1.1.1')
    assert_equal '138.0.0.1', set('138.0.0.1', '10.0.0.1').rp('239.1.1.1')
  end

  def test_the_same_rp_twice_is_one_candidate
    s = RpSet.new
    s.add(group: '239.0.0.0/8', rp: '10.0.0.1')
    s.add(group: '239.0.0.0/8', rp: '10.0.0.1', priority: 5)
    assert_equal [5], s.mappings.map(&:priority)
  end

  def test_remove
    s = set('10.0.0.1', '10.0.0.2')
    s.add(group: '239.1.0.0/16', rp: '10.0.0.3', origin: :bsr)
    s.remove(group: '239.0.0.0/8', rp: '10.0.0.1')
    assert_equal %w[10.0.0.2 10.0.0.3], s.mappings.map(&:rp)
    s.remove(origin: :bsr)
    assert_equal %w[10.0.0.2], s.mappings.map(&:rp)
    s.remove(group: '239.0.0.0/8')
    assert_equal [], s.mappings
  end

  # A family's ranges never match the other family's groups.
  def test_families_stay_apart
    s = RpSet.new
    s.add(group: '0.0.0.0/0', rp: '10.0.0.1')
    s.add(group: 'ff00::/8', rp: '2001:db8::1')
    assert_equal '10.0.0.1', s.rp('239.1.1.1')
    assert_equal '2001:db8::1', s.rp('ff0e::1')
  end

  # ---- 4.7.2, the formula ----

  def test_the_formula
    {
      ['239.1.1.1', '10.0.0.1'] => 1_679_372_561,
      ['239.1.1.1', '10.0.0.2'] => 694_951_000,
      ['239.1.1.1', '10.0.0.3'] => 1_738_919_403,
      ['239.1.1.4', '10.0.0.1'] => 514_038_453,
      ['239.1.1.4', '10.0.0.2'] => 1_677_100_540,
      ['239.1.1.200', '10.0.0.2'] => 1_752_481_376
    }.each { |(g, c), v| assert_equal v, RpSet.hash_value(g, c, 30), "#{g} #{c}" }
  end

  def test_the_formula_over_ipv6
    {
      ['ff0e::1:2', '2001:db8::1'] => 1_485_922_233,
      ['ff0e::1:2', '3ffe:b00:c18:1::10'] => 1_907_396_673,
      ['ff0e::1:5', '2001:db8::2'] => 1_178_626_884
    }.each { |(g, c), v| assert_equal v, RpSet.hash_value(g, c, 126), "#{g} #{c}" }
    s = set('2001:db8::1', '2001:db8::2', '3ffe:b00:c18:1::10', group: 'ff0e::/16')
    assert_equal '3ffe:b00:c18:1::10', s.rp('ff0e::1:2')
    assert_equal '2001:db8::2', s.rp('ff0e::1:5')
  end

  # 4.7.2's own example: 3ffe:b00:c18:1::10 digests to
  # 0x3ffe0b00 ^ 0x0c180001 ^ 0x00000000 ^ 0x00000010.
  def test_the_ipv6_digest
    assert_equal 0x3ffe0b00 ^ 0x0c180001 ^ 0x00000000 ^ 0x00000010, RpSet.digest(IPAddr.new('3ffe:b00:c18:1::10'))
    assert_equal 0x33e60b11, RpSet.digest(IPAddr.new('3ffe:b00:c18:1::10'))
  end

  # An IPv4-compatible address digests to its IPv4 address.
  def test_an_ipv4_compatible_digest
    assert_equal IPAddr.new('10.1.2.3').to_i, RpSet.digest(IPAddr.new('::10.1.2.3'))
  end

  # ---- with Validation ----

  # Validation.check takes the set as rp:.
  def test_validation_asks_the_set
    s = set('10.0.0.1')
    reg = Register.new(packet: Register.dummy_header(source: '10.9.0.1', group: '239.1.1.1'))
    f = Validation.check(reg, src: '10.9.0.9', dst: '10.0.0.2', own: ['10.0.0.2'], rp: s)
    assert_equal [:register_not_rp], f.map(&:name)
    assert_equal [], Validation.check(reg, src: '10.9.0.9', dst: '10.0.0.1', own: ['10.0.0.1'], rp: s)
  end

  def test_mappings_read_as_text
    assert_equal '239.0.0.0/8 RP 10.0.0.1 priority 0 static', set('10.0.0.1').mappings[0].to_s
  end

  # A BSR's mappings carry its Bootstrap's hash mask length (RFC 5059
  # 3.1.5), and the hash uses it: in 239.1.2.7 mask 30 picks 10.0.0.1,
  # mask 8 picks 10.0.0.2.
  def test_the_hash_uses_the_mappings_mask
    set = RpSet.new
    %w[10.0.0.1 10.0.0.2].each { set.add(group: '239.0.0.0/8', rp: _1, origin: :bsr) }
    assert_equal '10.0.0.1', set.rp('239.1.2.7')
    set = RpSet.new
    %w[10.0.0.1 10.0.0.2].each { set.add(group: '239.0.0.0/8', rp: _1, origin: :bsr, hash_mask_len: 8) }
    assert_equal '10.0.0.2', set.rp('239.1.2.7')
    assert_equal [8, 8], set.mappings.map(&:hash_mask_len)
  end

  # RP(G) is kept for each group until a mapping is added or removed;
  # each change is seen.
  def test_each_change_is_seen
    s = set('10.0.0.1')
    assert_equal '10.0.0.1', s.rp('239.1.1.1')
    s.add(group: '239.1.0.0/16', rp: '10.0.0.2')
    assert_equal '10.0.0.2', s.rp('239.1.1.1')
    s.remove(group: '239.1.0.0/16')
    assert_equal '10.0.0.1', s.rp('239.1.1.1')
    s.remove(origin: :static)
    assert_nil s.rp('239.1.1.1')
    s.add(group: '239.0.0.0/8', rp: '10.0.0.3')
    assert_equal '10.0.0.3', s.rp(IPAddr.new('239.1.1.1'))
  end

  def test_the_groups_kept_stay_few
    s = set('10.0.0.1')
    5000.times { s.rp("239.1.#{_1 / 256}.#{_1 % 256}") }
    assert_operator s.instance_variable_get(:@chosen).size, :<=, RpSet::CHOSEN
    assert_equal '10.0.0.1', s.rp('239.1.19.135')
  end

end
