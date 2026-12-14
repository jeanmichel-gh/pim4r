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

# The upstream wire check of step 3c (routescope docs/design/pim-sm.md,
# "Tests", and protocol-conventions.md, amendment 1): PIM::Tree, a
# last-hop router with local members, joins FRR's pimd, the RP, and a
# source behind it; FRR reads our Joins and holds the state we asked
# for, refreshed by our periodic Joins, until our Prunes take it away.
# Root.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/upstream_wire_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class UpstreamWire_Test < Test::Unit::TestCase
  G = '239.1.1.1'
  SSM_G = '232.1.1.1'
  # A host on FRR's LAN. FRR drops an (S,G) Join's state when it has no
  # route to S (measured on FRR 10.7.1): this one it has.
  S = '10.0.99.50'
  PERIOD = 2

  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("up#{rand(10_000)}")
  end

  def teardown
    @lab&.stop
  end

  def jp(line) = PIM::Message.new([line['sent'].delete(' ')].pack('H*'))

  # FRR's join state on veth0: { group => [source, ...] }, with each
  # entry's expiry in seconds.
  def frr_joins
    @lab.frr_json('show ip pim join json').fetch(Lab::IF, {}).each_with_object({}) do |(k, v), h|
      next unless v.is_a?(Hash) && k.include?('.')

      v.each { |s, e| h[[k, s]] = [e['channelJoinName'], e['expire'].split(':').map(&:to_i).then { _1 * 60 + _2 }] }
    end
  end

  # We join G toward FRR, the RP on our LAN, and S in the SSM range,
  # Join/Prune period 2 s (Holdtime 7 s); then the members leave, the
  # shared tree first.
  def test_frr_holds_our_joins_and_drops_them_on_our_prunes
    @lab.start(global: ["ip pim rp #{Lab::PEER} 239.0.0.0/8"], lan: ['ip pim'])
    views = []
    after_star = after_sg = nil
    lines = @lab.ours(seconds: 12, after: 0, holdtime: 60, rp: Lab::PEER, rp_group: '239.0.0.0/8',
                      jp_period: PERIOD,
                      routes: [{ prefix: '10.0.12.0/24', interface: Lab::IF },
                               { prefix: '10.0.99.0/24', interface: Lab::IF, next_hop: Lab::PEER }],
                      receiver: { interface: 'recv0', address: '10.0.98.1' },
                      script: [{ at: 1, include: { group: G } }, { at: 1, include: { group: SSM_G, source: S } },
                               { at: 8, clear: { group: G } }, { at: 10, clear: { group: SSM_G, source: S } }]) do |line|
      next unless line['sent'] && jp(line).is_a?(PIM::JoinPrune)

      prunes = jp(line).to_hash[:groups].flat_map { _1[:prunes] || [] }
      if prunes.empty?
        sleep 0.3
        views << frr_joins
      elsif prunes.first.is_a?(Hash)
        after_star = @lab.wait_for(3) { !frr_joins.key?([G, '*']) } && frr_joins
      else
        after_sg = @lab.wait_for(3) { frr_joins.empty? } && frr_joins
      end
    end
    puts "\n#{@lab.frr_version}"

    held = views.find { _1.key?([G, '*']) && _1.key?([SSM_G, S]) }
    assert held, "FRR held both our Joins: #{views.inspect}"
    assert_equal 'JOIN', held[[G, '*']].first
    assert_equal 'JOIN', held[[SSM_G, S]].first
    assert_operator held[[G, '*']].last, :<=, 7, 'FRR keeps our Holdtime, 7 s'
    assert_equal [[SSM_G, S]], after_star&.keys, 'our Prune(*,G) left the (S,G) alone'
    assert_equal({}, after_sg, 'our Prune(S,G) took the rest')

    sent = lines.select { _1['sent'] }.map { jp(_1) }.grep(PIM::JoinPrune).map(&:to_hash)
    star = { source: Lab::PEER, wildcard: true, rpt: true }
    assert sent.all? { _1[:upstream] == Lab::PEER && _1[:holdtime] == 7 }, sent.inspect
    joins = sent.select { |h| h[:groups].any? { _1[:joins] } }
    assert_operator joins.size, :>=, 4, 'a Join every 2 s'
    sets = joins.flat_map { _1[:groups] }
    assert_includes sets, { group: "#{G}/32", joins: [star] }
    assert_includes sets, { group: "#{SSM_G}/32", joins: [S] }
    assert_equal [{ type: :join_prune, upstream: Lab::PEER, holdtime: 7, groups: [{ group: "#{G}/32", prunes: [star] }] },
                  { type: :join_prune, upstream: Lab::PEER, holdtime: 7, groups: [{ group: "#{SSM_G}/32", prunes: [S] }] }],
                 sent.reject { |h| h[:groups].any? { _1[:joins] } }

    changes = lines.select { _1['event'] == 'UpstreamChange' }.map { _1['text'] }
    assert_equal ["(*,#{G}) upstream: not_joined -> joined", "(#{S},#{SSM_G}) upstream: not_joined -> joined",
                  "(*,#{G}) upstream: joined -> not_joined", "(#{S},#{SSM_G}) upstream: joined -> not_joined"],
                 changes
    assert_empty lines.select { _1['event'] == 'Findings' }
    assert_equal [], lines.find { _1['state'] }['state']['upstream']
  end
end
