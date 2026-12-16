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

# PIM::Fault's catalog against Validation: each entry, built and sent,
# makes the one finding it names.
class Fault_Test < Test::Unit::TestCase
  include PIM

  PEER = '10.0.0.2'
  RECEIVER = '10.0.0.1'

  def findings(message, name) = Validation.check(message, **Fault.context(name, peer: PEER, receiver: RECEIVER))

  def test_every_finding_has_an_entry
    assert_empty Validation::RULES.keys - Fault.catalog.map { _1[:finding] }
  end

  def test_names_are_unique
    assert_equal Fault.names.uniq, Fault.names
  end

  # As built and as the receiver decodes it from the wire: one finding,
  # the entry's, with its rule's action.
  def test_each_entry_makes_its_finding
    Fault.names.each do |name|
      e = Fault.entry(name)
      built = Fault.build(name, peer: PEER, receiver: RECEIVER)
      read = Message.new(Fault.wire(name, peer: PEER, receiver: RECEIVER))
      [built, read].each do |m|
        found = findings(m, name)
        assert_equal [e[:finding]], found.map(&:name).uniq, "#{name}: #{found.map(&:to_s)}"
        assert_equal [e[:action]], found.map(&:action).uniq, name.to_s
      end
    end
  end

  # Without the one wrong thing the same context finds nothing: a good
  # Hello, Join/Prune and Register to the receiver.
  def test_the_context_alone_finds_nothing
    ctx = ->(dst) { { src: PEER, dst: dst, neighbor: true, own: [RECEIVER], rp: ->(_) { RECEIVER }, ssm: Fault::SSM } }
    assert_empty Validation.check(Hello.new(options: Fault.holdtime), **ctx.call(Message::ALL_PIM_ROUTERS))
    jp = Fault.join_prune(RECEIVER, [{ group: Fault::G, joins: [Fault.star(RECEIVER)] }])
    assert_empty Validation.check(jp, **ctx.call(Message::ALL_PIM_ROUTERS))
    assert_empty Validation.check(Register.new(packet: Fault.packet), **ctx.call(RECEIVER))
  end

  def test_destinations
    assert_equal Message::ALL_PIM_ROUTERS, Fault.destination(:bad_version, receiver: RECEIVER)
    assert_equal RECEIVER, Fault.destination(:border_bit, receiver: RECEIVER)
    assert_equal RECEIVER, Fault.destination(:crp_no_prefix, receiver: RECEIVER)
    assert_equal RECEIVER, Fault.destination(:wrong_destination, receiver: RECEIVER)
    assert_equal Fault::OTHER, Fault.destination(:register_not_for_me, receiver: RECEIVER)
  end

  def test_an_entry_s_rfc_is_its_rule_s
    e = Fault.entry(:option_overrun)
    assert_equal [:bad_length, :record, 'RFC 7761 4.9, 4.9.2, 4.9.5'], e.values_at(:finding, :action, :rfc)
    assert_equal :discard, Fault.entry(:register_checksum_whole)[:escalate]
  end

  def test_the_document_names_every_entry
    doc = File.read(File.expand_path('../../docs/fault.md', __dir__))
    assert_empty Fault.names.reject { doc.include?("| `#{_1}` |") }
  end

  def test_an_unknown_name
    assert_raise(ArgumentError) { Fault.entry(:nonesuch) }
  end
end
