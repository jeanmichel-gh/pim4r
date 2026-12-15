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
require_relative 'lab'

# The Assert wire check of step 3e (routescope docs/design/pim-sm.md,
# "Tests", and protocol-conventions.md, amendment 1), both ways, on an
# SSM group so that no RP or Register takes part. Root.
#
# - We win: FRR, a last-hop router, joins (S,G) to us for a source on
#   our LAN; a packet from S on our LAN to FRR makes us assert there.
#   FRR loses to us, and our AssertCancel, when FRR leaves, ends it.
# - FRR wins: we join (S,G) to FRR for a source on its LAN; an
#   RPT-bit Assert of ours naming S makes FRR, a forwarder there,
#   assert (4.6.1, NoInfo, "Receive Assert with RPTbit set and
#   CouldAssert"). We lose to FRR, and when we leave, FRR's
#   AssertCancel follows our Prune.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/assert_wire_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class AssertWire_Test < Test::Unit::TestCase
  G = '232.1.1.1'
  INF_PREF = PIM::Assert::INFINITE_PREFERENCE
  INF_METRIC = PIM::Assert::INFINITE_METRIC

  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("as#{rand(10_000)}")
  end

  def teardown
    @lab&.stop
  end

  def message(line) = PIM::Message.new([line['sent'].delete(' ')].pack('H*'))

  # FRR's assert table, `show ip pim assert` (no JSON in FRR 10.7.1):
  # one hash per row.
  def frr_asserts
    @lab.frr_text('show ip pim assert').lines.drop(1).map(&:split).select { _1.size >= 6 }.map do |r|
      { interface: r[0], source: r[2], group: r[3], state: r[4], winner: r[5] }
    end
  end

  def sent_asserts(lines) = lines.select { _1['sent'] && message(_1).is_a?(PIM::Assert) }.map { message(_1).to_hash }

  def received_asserts(lines) = lines.select { _1['received'] && _1['hash']['type'] == 'assert' }

  def changes(lines) = lines.select { _1['event'] == 'AssertChange' }.map { _1['text'] }

  def test_frr_loses_to_our_assert_and_reads_our_cancel
    s = '10.0.98.50'
    @lab.start(lan: ['ip pim', 'ip igmp'], peer_routes: ["10.0.98.0/24 via #{Lab::OURS}"])
    joined = @lab.wait_for do
      @lab.frr_config("interface #{Lab::LAN}", "ip igmp join-group #{G} #{s}")
      @lab.frr_text('show ip pim local-membership').include?(G)
    end
    assert joined, "FRR's local membership of (#{s},#{G})"
    frr_won = frr_after = join = nil
    data = { interface: Lab::IF, source: s, group: G }
    lines = @lab.ours(seconds: 30, after: 0, holdtime: 60,
                      receiver: { interface: 'recv0', address: '10.0.98.1' },
                      traffic: { interface: 'recv0', source: s, group: G, every: 0.5, from: 1 },
                      # Connected, 0 and 0, as KernelMrib gives them: an
                      # unavailable metric would assert nothing.
                      routes: [{ prefix: '10.0.12.0/24', interface: Lab::IF, pref: 0, metric: 0 },
                               { prefix: '10.0.98.0/24', interface: 'recv0', pref: 0, metric: 0 }],
                      script: [{ on: 'joined', data: data }, { on: 'done', stop: true }]) do |line|
      # Our SPT bit needs a packet from S once FRR's Join is in: then
      # the packet on veth0.
      if line['event'] == 'DownstreamChange' && line['text'].end_with?('no_info -> join')
        join = :heard
      elsif line['event'] == 'Traffic' && join == :heard
        join = :spt
        @lab.signal('joined')
      elsif line['event'] == 'AssertChange' && line['text'].end_with?('no_info -> winner')
        frr_won = @lab.wait_for(3) { frr_asserts.any? { _1[:state] == 'LOSER' } } && frr_asserts
        @lab.frr_config("interface #{Lab::LAN}", "no ip igmp join-group #{G} #{s}")
      elsif line['sent'] && message(line).is_a?(PIM::Assert) && message(line).cancel?
        frr_after = @lab.wait_for(3) { frr_asserts.empty? } && frr_asserts
        @lab.signal('done')
      end
    end
    puts "\n#{@lab.frr_version}"

    assert_equal [{ interface: Lab::IF, source: s, group: G, state: 'LOSER', winner: Lab::OURS }], frr_won
    assert_equal [], frr_after, 'our AssertCancel, after FRR\'s Prune'
    assert_equal ["(#{s},#{G}) assert on #{Lab::IF}: no_info -> winner", "(#{s},#{G}) assert on #{Lab::IF}: winner -> no_info"],
                 changes(lines)
    assert_equal [{ type: :assert, group: "#{G}/32", source: s, preference: 0, metric: 0 },
                  { type: :assert, group: "#{G}/32", source: s, rpt: true, preference: INF_PREF, metric: INF_METRIC }],
                 sent_asserts(lines)
    assert_empty lines.select { _1['event'] == 'Findings' }
    assert_equal [], lines.find { _1['state'] }['state']['asserts']
  end

  # FRR sets its SPT bit for a connected source on a scan, not on the
  # first packet: 37 to 41 s after the first, measured on FRR 10.7.1.
  # Until then it could not assert, so our Assert waits for it.
  def test_we_lose_to_frrs_assert_and_read_its_cancel
    s = '10.0.99.50'
    @lab.start(lan: ['ip pim'], lan_host: s)
    spt = frr_view = nil
    n = 0
    lines = @lab.ours(seconds: 100, after: 0, holdtime: 60, jp_period: 5,
                      receiver: { interface: 'recv0', address: '10.0.98.1' },
                      traffic: { interface: Lab::LAN, source: s, group: G, every: 0.5, from: 1 },
                      routes: [{ prefix: '10.0.12.0/24', interface: Lab::IF },
                               { prefix: '10.0.99.0/24', interface: Lab::IF, next_hop: Lab::PEER }],
                      script: [{ at: 0, include: { group: G, source: s } },
                               { on: 'spt', assert: { group: "#{G}/32", source: s, rpt: true, preference: 0, metric: 0 } },
                               { on: 'leave', clear: { group: G, source: s } },
                               { on: 'done', stop: true }]) do |line|
      if line['event'] == 'Traffic' && spt.nil? && ((n += 1) % 4).zero?
        up = @lab.frr_json('show ip pim upstream json').dig(G, s)
        if up&.fetch('sptBit') == 1
          spt = up
          @lab.signal('spt')
        end
      elsif line['event'] == 'AssertChange' && line['text'].end_with?('no_info -> loser')
        frr_view = @lab.wait_for(3) { frr_asserts.any? { _1[:state] == 'WINNER' } } && frr_asserts
        @lab.signal('leave')
      elsif line['received'] && line['hash']['type'] == 'assert' && line['hash']['rpt'] &&
            line['hash']['preference'] == INF_PREF
        @lab.signal('done')
      end
    end
    puts "\n#{@lab.frr_version}"

    assert spt, 'FRR set its SPT bit'
    assert_equal [{ interface: Lab::IF, source: s, group: G, state: 'WINNER', winner: Lab::PEER }], frr_view
    got = received_asserts(lines)
    assert_equal 2, got.size, got.inspect
    won, cancel = got
    assert_equal [Lab::PEER, '224.0.0.13', true, true], won.values_at('src', 'dst', 'round_trip', 'checksum_ok')
    assert_equal({ 'type' => 'assert', 'group' => "#{G}/32", 'source' => s }, won['hash'].slice('type', 'group', 'source'))
    assert_nil won['hash']['rpt']
    assert_equal({ 'type' => 'assert', 'group' => "#{G}/32", 'source' => s, 'rpt' => true, 'preference' => INF_PREF,
                   'metric' => INF_METRIC }, cancel['hash'])
    puts "FRR's Assert(S,G): preference #{won['hash']['preference']}, metric #{won['hash']['metric']}"
    assert_operator won['hash']['preference'], :<, INF_PREF, 'a finite metric: FRR forwards S'
    assert_equal ["(#{s},#{G}) assert on #{Lab::IF}: no_info -> loser", "(#{s},#{G}) assert on #{Lab::IF}: loser -> no_info"],
                 changes(lines)
    loser = lines.index { _1['text']&.end_with?('no_info -> loser') }
    prune = lines.index { _1['sent'] && message(_1).is_a?(PIM::JoinPrune) && message(_1).to_hash[:groups][0][:prunes] }
    assert_operator loser, :<, prune, 'the loss, then our Prune'
    assert_equal({ upstream: Lab::PEER, groups: [{ group: "#{G}/32", prunes: [s] }] },
                 message(lines[prune]).to_hash.slice(:upstream, :groups))
    assert_empty lines.select { _1['event'] == 'Findings' }
  end
end
