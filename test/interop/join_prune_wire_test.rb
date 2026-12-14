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
require_relative 'lab'

# The Join/Prune wire check of step 3b (routescope
# docs/design/pim-sm.md, "Tests", and protocol-conventions.md,
# amendment 1): FRR's pimd, a last-hop router with a receiver, sends
# Join(*,G) and then Prune(*,G) to us, its RP; our codec reads each
# and PIM::Tree's (*,G) downstream machine (Figure 2) moves with them.
# Root.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/join_prune_wire_test.rb
#
# The other way, FRR reading our Joins, comes with the upstream
# machines in step 3c. Without root or FRR a case omits, unless
# PIM4R_REQUIRE_FRR=1: then it fails. CI sets it.
class JoinPruneWire_Test < Test::Unit::TestCase
  G = '239.1.1.1'

  def setup
    why = Lab.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @lab = Lab.new("jp#{rand(10_000)}")
  end

  def teardown
    @lab&.stop
  end

  # FRR joins G as a host on its LAN (its own IGMP report makes the
  # local membership; a static-group did not, in FRR 10.7.1), with us
  # as the RP for 239.0.0.0/8 only: as RP for 224.0.0.0/4, FRR 10.5.1
  # also joined the AutoRP groups toward us. The host joins once lan0
  # is up: natively, pimd reads its file before the lab makes lan0, and
  # a join-group there never took; and a join sent before pimd answers
  # is lost, so it is sent until FRR shows the membership. Once our
  # Tree has G's Join, the host leaves, and FRR prunes.
  def test_frr_joins_and_prunes_the_rp_tree_to_us
    @lab.start(global: ["ip pim rp #{Lab::OURS} 239.0.0.0/8"], lan: ['ip pim', 'ip igmp'])
    joined = @lab.wait_for do
      @lab.frr_config("interface #{Lab::LAN}", "ip igmp join-group #{G}")
      @lab.frr_text('show ip pim local-membership').include?(G)
    end
    assert joined, "FRR's local membership of #{G} on #{Lab::LAN}"
    frr = nil
    lines = @lab.ours(seconds: 25, after: 0, holdtime: 60, rp: Lab::OURS) do |line|
      next unless frr.nil? && line['event'] == 'DownstreamChange' && line['text'].start_with?("(*,#{G})")

      frr = @lab.frr_json('show ip pim upstream json').dig(G, '*') || {}
      @lab.frr_config("interface #{Lab::LAN}", "no ip igmp join-group #{G}")
    end
    puts "\n#{@lab.frr_version}"

    jps = lines.select { _1['received'] && _1['hash']['type'] == 'join_prune' }
    assert_operator jps.size, :>=, 2, "a Join and a Prune from FRR: #{lines.map { _1['message'] || _1['text'] }}"
    jps.each do |l|
      assert_equal [Lab::PEER, '224.0.0.13', 1], [l['src'], l['dst'], l['ttl']]
      assert l['round_trip'], 'our codec writes back what FRR sent'
      assert l['checksum_ok']
      assert_empty l['findings']
    end
    entry = { 'source' => Lab::OURS, 'wildcard' => true, 'rpt' => true }
    join, prune = jps.first(2).map { _1['hash'] }
    assert_equal({ 'type' => 'join_prune', 'upstream' => Lab::OURS, 'holdtime' => 210,
                   'groups' => [{ 'group' => "#{G}/32", 'joins' => [entry] }] }, join)
    assert_equal({ 'type' => 'join_prune', 'upstream' => Lab::OURS, 'holdtime' => 210,
                   'groups' => [{ 'group' => "#{G}/32", 'prunes' => [entry] }] }, prune)

    assert_equal %w[Joined veth0 10.0.12.1], frr.values_at('joinState', 'inboundInterface', 'rpfAddress'),
                 "FRR's (*,G) upstream, joined toward us"
    changes = lines.select { _1['event'] == 'DownstreamChange' }.map { _1['text'] }
    assert_equal ["(*,#{G}) on veth0: no_info -> join", "(*,#{G}) on veth0: join -> prune_pending",
                  "(*,#{G}) on veth0: prune_pending -> no_info"], changes,
                 'one neighbor on the LAN: the Prune-Pending Timer expires at once (4.5.1)'
    assert_empty lines.select { _1['sent'] && _1['sent'] !~ /^20/ }, 'no PruneEcho with one neighbor'
    assert_equal [], lines.find { _1['state'] }['state']['downstream']
  end
end
