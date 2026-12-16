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

# One test per rule, named for it (CLAUDE.md, "Conventions"). Each shows
# the finding on a message that breaks the rule, and none on one that
# keeps it.
class Validation_Test < Test::Unit::TestCase
  include PIM
  V = Validation

  PACKET = Register.dummy_header(source: '10.9.9.9', group: '239.1.1.1')
  RP = ->(g) { g.start_with?('239.') ? '10.0.0.9' : nil }

  def names(message, **ctx)
    V.check(message, **ctx).map(&:name)
  end

  def find(message, name, **ctx)
    V.check(message, **ctx).find { _1.name == name }
  end

  def jp(groups, upstream: '10.0.0.1')
    JoinPrune.new(upstream: upstream, groups: groups)
  end

  def star(rp = '10.0.0.9')
    { source: rp, wildcard: true, rpt: true }
  end

  def hello
    Hello.new(options: [{ type: :holdtime, value: 105 }])
  end

  def test_every_rule_has_a_test
    missing = V::RULES.keys.reject { self.class.method_defined?("test_#{_1}") }
    assert_empty missing
  end

  def test_good_messages_have_no_finding
    assert_empty names(hello, src: '10.0.0.2', dst: '224.0.0.13')
    assert_empty names(jp([{ group: '239.1.1.1', joins: [star] }]), dst: '224.0.0.13', neighbor: true, rp: RP,
                                                                    ssm: ['232.0.0.0/8'])
    assert_empty names(Register.new(packet: PACKET), dst: '10.0.0.9', own: ['10.0.0.9'], rp: RP, ssm: ['232.0.0.0/8'])
  end

  def test_bad_checksum
    f = find(Hello.new(options: [], checksum: 0x1234), :bad_checksum)
    assert_equal :discard, f.action
    assert_match(/0x1234/, f.reason)
    assert_true V.discard?([f])
  end

  # Over IPv6 the checksum is checked only with the addresses.
  def test_bad_checksum_over_ipv6
    octets = Message.new(type: :hello, options: []).encode(src: 'fe80::2', dst: 'ff02::d')
    m = Message.new(octets)
    assert_empty names(m, src: 'fe80::2', dst: 'ff02::d')
    assert_include names(m, src: 'fe80::3', dst: 'ff02::d'), :bad_checksum
    six = JoinPrune.new(upstream: 'fe80::1', checksum: 1)
    assert_not_include names(six), :bad_checksum
  end

  # 4.9.3: one over the whole Register "should also be accepted";
  # :strict may refuse it. The packet has data: over a bare IPv4 header
  # with its own checksum right, both checksums are the same.
  def test_register_checksum_whole
    data = PACKET + "\x01\x02".b
    whole = Register.new(packet: data).computed_checksum(whole: true)
    f = find(Register.new(packet: data, checksum: whole), :register_checksum_whole)
    assert_equal :accept, f.action
    assert_equal :discard, V.action(f, :strict)
    assert_equal :accept, V.action(f, :lenient)
    assert_not_include names(Register.new(packet: data, checksum: whole)), :bad_checksum
    assert_equal Register.new(packet: PACKET).checksum, Register.new(packet: PACKET).computed_checksum(whole: true)
  end

  def test_bad_version
    assert_include names(Hello.new(version: 1)), :bad_version
    assert_include names(Message.new(type: 12, version: 3, body: '')), :bad_version
  end

  def test_unknown_type
    f = find(Message.new(type: 6, body: ''), :unknown_type)
    assert_match(/PIM-DM's Graft/, f.reason)
    assert_include names(Message.new(type: 15, body: '')), :unknown_type
    assert_not_include names(Message.new(type: :assert, body: "\x01".b)), :unknown_type
  end

  def test_wrong_destination
    assert_include names(hello, dst: '10.0.0.1'), :wrong_destination
    assert_include names(Register.new(packet: PACKET), dst: '224.0.0.13'), :wrong_destination
    assert_include names(CandidateRpAdv.new(rp: '10.0.0.2', groups: ['239.0.0.0/8']), dst: '224.0.0.13'), :wrong_destination
    assert_include names(Bootstrap.new(bsr: '10.0.0.1'), dst: '239.1.1.1'), :wrong_destination
    assert_empty names(Bootstrap.new(bsr: '10.0.0.1'), dst: '10.0.0.2')
    assert_empty names(Assert.new(group: '239.1.1.1'), dst: '224.0.0.13')
    assert_empty names(JoinPrune.new(upstream: 'fe80::1', checksum: 0), dst: 'ff02::d')
  end

  def test_bad_length
    short = Message.new(type: :assert, body: "\x01".b)
    assert_equal [:bad_length], names(short)
    assert_include names(Message.new(RegisterStop.new(group: '239.1.1.1', trailer: "\x00".b).encode)), :bad_length
    assert_include names(Hello.new(options: [{ type: 1, value: "\x00\x00\x00\x01".b }])), :bad_length
    assert_include names(Hello.new(options: [{ type: :holdtime, value: 1, length: 9 }])), :bad_length
    assert_include names(Message.new(hello.encode + "\x00\x01\x00".b)), :bad_length
    assert_include names(JoinPrune.new(upstream: '10.0.0.1', num_groups: 2)), :bad_length
    assert_include names(jp([{ group: '239.1.1.1', joined_count: 3 }])), :bad_length
    assert_include names(Bootstrap.new(bsr: '10.0.0.1', ranges: [{ group: '239.0.0.0/8', frag_rp_count: 1 }])), :bad_length
    assert_include names(CandidateRpAdv.new(rp: '10.0.0.1', prefix_count: 2, groups: ['239.0.0.0/8'])), :bad_length
    assert_equal :record, find(short, :bad_length).action
  end

  # 4.3.1, 4.6; RFC 5059 3.1.3: Join/Prune, Assert and Bootstrap only
  # from a router with Hello state.
  def test_not_a_neighbor
    [jp([]), Assert.new(group: '239.1.1.1'), Bootstrap.new(bsr: '10.0.0.1')].each do |m|
      assert_include names(m, neighbor: false), :not_a_neighbor
      assert_empty names(m, neighbor: true)
      assert_empty names(m)
    end
    assert_empty names(hello, neighbor: false)
  end

  # 4.5.1: a Join(*,G) whose RP is not RP(G) is dropped; the other
  # entries, and a Prune(*,G), are kept.
  def test_rp_mismatch
    m = jp([{ group: '239.1.1.1', joins: [star('10.0.0.7'), { source: '10.9.9.9' }], prunes: [star('10.0.0.7')] }])
    found = V.check(m, rp: RP).select { _1.name == :rp_mismatch }
    assert_equal ['group 0 join 0'], found.map(&:entry)
    assert_equal :ignore_entry, found[0].action
    assert_not_include names(m, rp: ->(_) {}), :rp_mismatch
    assert_not_include names(jp([{ group: '239.1.1.1', joins: [star] }]), rp: RP), :rp_mismatch
  end

  # 4.4.2: a Register to an address that is not ours is dropped silently.
  def test_register_not_for_me
    f = find(Register.new(packet: PACKET), :register_not_for_me, dst: '10.0.0.8', own: ['10.0.0.9'])
    assert_equal :discard_silently, f.action
    assert_true V.discard?([f])
  end

  # 4.4.2: ours, but we are not RP(G): a Register-Stop.
  def test_register_not_rp
    r = Register.new(packet: PACKET)
    f = find(r, :register_not_rp, dst: '10.0.0.8', own: ['10.0.0.8', '10.0.0.9'], rp: RP)
    assert_equal :register_stop, f.action
    assert_false V.discard?([f])
    assert_include names(r, dst: '10.0.0.8', own: ['10.0.0.8'], rp: ->(_) {}), :register_not_rp
    assert_empty names(r, dst: '10.0.0.9', own: ['10.0.0.9'], rp: RP)
  end

  # 4.8.1: in the SSM range, (*,G) and (S,G,rpt) entries are ignored.
  def test_ssm_shared_tree
    m = jp([{ group: '232.1.1.1', joins: [star, { source: '10.9.9.9' }], prunes: [{ source: '10.8.8.8', rpt: true }] }])
    found = V.check(m, ssm: ['232.0.0.0/8']).select { _1.name == :ssm_shared_tree }
    assert_equal ['group 0 join 0', 'group 0 prune 0'], found.map(&:entry)
    assert_empty names(m)
  end

  def test_ssm_register
    r = Register.new(packet: Register.dummy_header(source: '10.9.9.9', group: '232.1.1.1'))
    assert_equal :register_stop, find(r, :ssm_register, ssm: ['232.0.0.0/8']).action
    assert_empty names(Register.new(packet: PACKET), ssm: ['232.0.0.0/8'])
  end

  # A Number of Pruned Sources above the prunes the message holds: the
  # ones there are acted on.
  def test_too_many_prunes
    m = Message.new(jp([{ group: '239.1.1.1', prunes: ['10.9.9.9'], pruned_count: 5 }]).encode)
    assert_equal :keep_first, find(m, :too_many_prunes).action
    assert_not_include names(m), :bad_length
  end

  def test_deprecated_option
    f = find(Hello.new(options: [{ type: 18, value: "\x00\x00\x00\x00".b }]), :deprecated_option)
    assert_equal [:ignore, 'option 0'], [f.action, f.entry]
  end

  def test_border_bit
    assert_equal :ignore, find(Register.new(border: true, packet: PACKET), :border_bit).action
  end

  # 4.9.1: "A router SHOULD ignore any messages received with any other
  # mask length."
  def test_bad_source_mask
    m = jp([{ group: '239.1.1.1', joins: ['10.9.9.0/24'] }])
    assert_equal :discard, find(m, :bad_source_mask).action
  end

  def test_wildcard_without_rpt
    m = jp([{ group: '239.1.1.1', joins: [{ source: '10.0.0.9', wildcard: true }] }])
    assert_equal :record, find(m, :wildcard_without_rpt).action
  end

  # 4.9.5: only the addresses of the upstream neighbor's family.
  def test_mixed_families
    m = jp([{ group: 'ff3e::1/128', joins: ['2001:db8::9'] }, { group: '239.1.1.1', joins: ['2001:db8::9'] }])
    assert_equal ['group 0', 'group 0 join 0', 'group 1 join 0'],
                 V.check(m).select { _1.name == :mixed_families }.map(&:entry)
  end

  # 4.9.5.1's "no" cells, and two (*,G) entries.
  def test_undefined_combination
    both = jp([{ group: '239.1.1.1', joins: [star], prunes: [star] }])
    assert_include names(both), :undefined_combination
    sg = jp([{ group: '239.1.1.1', joins: ['10.9.9.9'], prunes: ['10.9.9.9'] }])
    assert_include names(sg), :undefined_combination
    rpt = jp([{ group: '239.1.1.1', joins: [{ source: '10.9.9.9', rpt: true }], prunes: [{ source: '10.9.9.9', rpt: true }] }])
    assert_include names(rpt), :undefined_combination
    ok = jp([{ group: '239.1.1.1', joins: [star, '10.9.9.9'], prunes: [{ source: '10.9.9.9', rpt: true }] }])
    assert_empty names(ok)
  end

  # 4.9.3: a Null-Register's IPv4 header checksum, when not zero, is
  # checked. FRR 10.7.1 sends zero.
  def test_null_register_checksum
    bad = PACKET.dup
    bad[10, 2] = "\x12\x34".b
    assert_equal :discard, find(Register.new(null: true, packet: bad), :null_register_checksum).action
    zero = PACKET.dup
    zero[10, 2] = "\x00\x00".b
    assert_empty names(Register.new(null: true, packet: zero))
  end

  def test_crp_no_prefix
    assert_equal :record, find(CandidateRpAdv.new(rp: '10.0.0.1'), :crp_no_prefix).action
  end

  def test_policies
    f = V.finding(:bad_version, 'x')
    assert_equal :discard, V.action(f, :lenient)
    assert_raise(ArgumentError) { V.action(f, :nope) }
  end
end
