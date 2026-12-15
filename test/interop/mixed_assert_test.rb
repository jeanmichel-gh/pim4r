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
require_relative 'frr_ns'
require_relative 'pim4rds'

# Mixed-vendor forwarding: an Assert between pim4rd and FRR's pimd
# (routescope docs/design/pim-sm.md, "Tests"), through the kernel,
# root. Two forwarders on one transit LAN, each with a downstream router
# that chose it, so both forward S's packets there until the Assert
# (RFC 7761 4.6). An SSM group: no RP takes part.
#
#        src 10.1.0.2
#         |  srcl, 10.1.0.0/24
#     A -----+----- B -- bl -- bh    A pim4rd, B FRR, a member on bl
#         |  mid, 10.6.0.0/24
#     C1 ----+---- C2                pim4rd each; C1's route to S via
#     |            |                 A, C2's via B
#   rcv1          rcv2               a static join each
#
# A and B both reach S on srcl, connected: preference 0 and metric 0 on
# both, and the higher address on mid wins (4.6.3). A has the higher.
# - pim4rd wins on the address. FRR loses, and reads pim4rd's Assert
#   off the wire as {0, 0, A}. C2, whose RPF' was FRR, joins A (4.5.5,
#   "RPF'(S,G) changes due to an Assert": within t_override). FRR
#   10.7.1 as the loser goes on forwarding on mid (docs/mixed-vendor.md):
#   C1 gets both copies. That is reported, not checked.
# - FRR wins on the preference: A's file gives its connected routes
#   preference 5. A loses, reads FRR's Assert off the wire as {0, 0, B},
#   stops forwarding on mid, and C1 joins B.
#
# FRR can assert only with its SPT bit set (CouldAssert, 4.6.1). It sets
# it on a NOCACHE upcall, or when its poll of an (S,G)'s counters finds
# packets: each (S,G) every 31 s (pimd/pim_upstream.c, the timer wheel
# of pim_upstream_init, 10.7.1). An entry made by a Join before any
# packet waits for the poll, and until then FRR loses to any Assert. So
# the data flows first, to C1 through A and to FRR's own member on bl,
# until FRR's (S,G) shows T; then C2 starts, B adds mid, and the two
# assert.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/mixed_assert_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class MixedAssert_Test < Test::Unit::TestCase
  include Pim4rds

  S = '10.1.0.2'
  G = '232.1.1.1'
  LOW = '10.6.0.11'
  HIGH = '10.6.0.12'

  def setup
    why = Lab.missing || (system('command -v ethtool > /dev/null') ? nil : 'needs ethtool')
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @net = Netns.new('ma')
  end

  def teardown
    stop_pim4rds
    @frr&.stop
    @net&.stop
  end

  def diagnostics
    "FRR's mroutes:\n#{@frr.text('show ip mroute')}\nFRR's asserts:\n#{@frr.text('show ip pim assert')}\n" \
      "FRR's joins:\n#{@frr.text('show ip pim join')}\nFRR's neighbors:\n#{@frr.text('show ip pim neighbor')}\n" \
      "FRR's IGMP:\n#{@frr.text('show ip igmp join')}#{@frr.text('show ip igmp groups')}\nFRR's logs:\n#{@frr.logs[-3000..] || @frr.logs}"
  end

  # The topology, A's address on mid a, B's b, and pim4rd on A and C1;
  # C2's after warm_up. Answers pim4rd's clients.
  def topology(a:, b:, a_preferences: {})
    @frr = FrrNs.new(@net, :b, [], srcl: ['ip pim'], mid: ['ip pim'], bl: ['ip pim', 'ip igmp'])
    @net.bridge(:sw, 'bsrc')
    @net.bridge(:sw, 'bmid')
    @net.port(:sw, 'bsrc', :src, 'srcl', "#{S}/24")
    @net.port(:sw, 'bsrc', :a, 'srcl', '10.1.0.11/24')
    @net.port(:sw, 'bsrc', :b, 'srcl', '10.1.0.12/24')
    @net.port(:sw, 'bmid', :a, 'mid', "#{a}/24")
    @net.port(:sw, 'bmid', :b, 'mid', "#{b}/24")
    @net.port(:sw, 'bmid', :c1, 'mid', '10.6.0.3/24')
    @net.port(:sw, 'bmid', :c2, 'mid', '10.6.0.4/24')
    @net.link(:b, 'bl', '10.9.0.1/24', :bh, 'bl', '10.9.0.2/24')
    @net.link(:c1, 'lan', '10.7.0.1/24', :rcv1, 'lan', '10.7.0.2/24')
    @net.link(:c2, 'lan', '10.8.0.1/24', :rcv2, 'lan', '10.8.0.2/24')
    @net.run(:src, 'ethtool -K srcl tx off')
    { c1: a, c2: b }.each { |c, via| @net.run(c, "ip route add 10.1.0.0/24 via #{via} proto static") }
    @net.run(:rcv1, 'ip route add default via 10.7.0.1')
    @net.run(:rcv2, 'ip route add default via 10.8.0.1')
    %i[a b c1 c2].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
    # B's own receiver, once bl is up. FRR 10.5.1 did not join from its
    # file, read before bl existed; 10.7.1 did (docs/mixed-vendor.md).
    @frr.config('interface bl', "ip igmp join-group #{G} #{S}")
    wait_for(10, "B's join on bl") { @frr.text('show ip igmp join').include?(G) }
    puts "\n#{@frr.version} (#{@frr.mode}) as B"
    a_file = { interfaces: { srcl: { address: '10.1.0.11' }, mid: { address: a } } }
    a_file[:preferences] = a_preferences unless a_preferences.empty?
    @ours = { a: pim4rd(:a, a_file), c1: pim4rd(:c1, downstream('10.7.0.1', '10.6.0.3')) }
    wait_for(20, 'neighbors') { neighbors(@ours[:a]) == [b, '10.1.0.12', '10.6.0.3'].sort }
    wait_for(15, "C1's Join at A") { sg(@ours[:a])&.fetch('downstream', nil)&.any? { _1['interface'] == 'mid' } }
    @ours
  end

  def downstream(lan, mid)
    { interfaces: { mid: { address: mid }, lan: { address: lan } },
      static_joins: [{ interface: 'lan', group: G, source: S }] }
  end

  # FRR's flags for (S,G) in `show ip mroute`: T once its SPT bit is set.
  def frr_flags = @frr.text('show ip mroute').lines.map(&:split).find { _1[0] == S && _1[1] == G }&.dig(2).to_s

  # The source on, every 0.25 s for count packets, to C1 through A and
  # to FRR's member through B, until FRR's (S,G) shows T; then C2 joins
  # through B. Answers what each receiver got from there on, with the
  # seconds FRR took.
  def run_source(count = 240)
    got = {}
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 0.5
    sender = Thread.new do
      sleep 0.5
      @net.send_data(:src, S, G, count, 1, 0.25)
    end
    got[:rcv1] = @net.receiving(:rcv1, '10.7.0.2', G, count / 4 + 3) do
      wait_for(40, "FRR's SPT bit") { frr_flags.include?('T') }
      waited = [Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, 0].max
      puts "FRR's SPT bit after #{waited.round(1)} s of data"
      @ours[:c2] = pim4rd(:c2, downstream('10.8.0.1', '10.6.0.4'))
      got[:rcv2] = @net.receiving(:rcv2, '10.8.0.2', G, count / 4 - waited - 2) do
        wait_for(15, "C2's Join at FRR") { @frr.json('show ip pim join json').dig('mid', G, S) }
      end
      sender.join
    end
    got
  end

  # None is lost at either receiver: rcv1 from the first packet, rcv2
  # from its first. From C2's Join both copies may reach C1 until the
  # Assert: some packets may come twice. With once:, the last 20 come
  # once at both.
  def assert_delivered(got, once: true)
    first, last = got[:rcv2].minmax
    flunk("rcv2 got nothing\n#{diagnostics}") unless first
    { rcv1: (1..240), rcv2: (first..last) }.each do |rcv, range|
      seqs = got[rcv]
      puts "#{rcv}: #{range}, #{report(seqs, range.last)}"
      assert_equal range.to_a, seqs.uniq.sort, "#{rcv}: #{report(seqs, range.last)}"
      next unless once

      late = seqs.tally.select { |n, k| k > 1 && n > range.last - 20 }.keys
      assert_empty late, "#{rcv}: #{report(seqs, range.last)}"
    end
  end

  # FRR's view of the winner's Assert on mid, `show ip pim
  # assert-winner-metric`: [RPT, preference, metric, address].
  def frr_winner_metric
    row = @frr.text('show ip pim assert-winner-metric').lines.map(&:split).find { _1[0] == 'mid' && _1[2] == S }
    row&.values_at(4, 5, 6, 7)
  end

  def a_assert(ours) = sg(ours[:a])['asserts']&.find { _1['interface'] == 'mid' }

  def sg(client) = client.call('show.mroutes', 'group' => G).find { _1['kind'] == 'sg' && _1['source'] == S }

  # FRR's assert table, `show ip pim assert` (no JSON in FRR 10.7.1).
  def frr_asserts
    @frr.text('show ip pim assert').lines.drop(1).map(&:split).select { _1.size >= 6 }.map do |r|
      { interface: r[0], source: r[2], group: r[3], state: r[4], winner: r[5] }
    end
  end

  def frr_oil = @frr.json('show ip mroute json').dig(G, S, 'oil')&.keys.to_a

  def test_pim4rd_wins_on_the_address
    ours = topology(a: HIGH, b: LOW)
    assert_delivered(run_source, once: false)
    assert_equal 'winner', a_assert(ours)&.dig('state'), "A's assert on mid: #{sg(ours[:a])}"
    assert_include sg(ours[:a])['olist'], 'mid'
    assert_equal [{ interface: 'mid', source: S, group: G, state: 'LOSER', winner: HIGH }],
                 frr_asserts.select { _1[:interface] == 'mid' }, diagnostics
    assert_equal ['no', '0', '0', HIGH], frr_winner_metric, "pim4rd's Assert as FRR read it\n#{diagnostics}"
    assert_equal "#{HIGH} on mid", sg(ours[:c2]).dig('upstream', 'rpf'), 'C2 joins the winner, A'
    puts "FRR, the loser, forwards on mid: #{frr_oil.include?('mid')}"
  end

  def test_frr_wins_on_the_preference
    ours = topology(a: HIGH, b: LOW, a_preferences: { 2 => 5 })
    assert_delivered(run_source)
    assert_equal ['loser', LOW, "{0,0,0,#{LOW}}"], a_assert(ours)&.values_at('state', 'winner', 'metric'),
                 "A's assert on mid, FRR's Assert as A read it: #{sg(ours[:a])}"
    assert_equal [{ interface: 'mid', source: S, group: G, state: 'WINNER', winner: LOW }],
                 frr_asserts.select { _1[:interface] == 'mid' }, diagnostics
    assert_not_include sg(ours[:a])['olist'].to_a, 'mid', 'A, the loser, still forwards on mid'
    assert_include frr_oil, 'mid', diagnostics
    assert_equal "#{LOW} on mid", sg(ours[:c1]).dig('upstream', 'rpf'), 'C1 joins the winner, B'
  end
end
