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

# RP failover through FRR's BSR (step 5d; routescope
# docs/design/pim-sm.md, "Tests" and "The labs"): pim4rd's RP goes, and
# FRR, the BSR and the other candidate RP, takes its groups. Two cases,
# with the BSR kept alive so they time the RP alone: a graceful stop,
# whose C-RP-Adv with holdtime 0 the BSR acts on at once (RFC 5059 3.2,
# 3.3), and a crash, which the BSR keeps until its holdtime runs out.
# Each times the mapping at each router, L's (*,G) Join and D's
# Registers moving to B, and delivery, by numbered packets. Root.
#
#   src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
#                 D --df/fd-- B --fl/lf-- L
#
# D, R and L are pim4rd; B is FRR. R is the RP, 10.9.9.9 on its
# loopback, C-RP priority 10; B is the BSR and a C-RP at priority 100,
# 10.8.8.8 on its loopback. L stays on the RP tree (spt_switch: never),
# so the RP's loss shows in delivery. Routes are static.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/rp_failover_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class RpFailover_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'
  RANGE = '239.0.0.0/8'
  R = '10.9.9.9'
  B = '10.8.8.8'
  RECEIVER = '10.4.0.2'
  INTERVAL = 0.5
  TO_B = '10.7.0.1 on lf'

  FILES = {
    d: { interfaces: { da: { address: '10.1.0.1' }, dr: { address: '10.2.0.1' }, df: { address: '10.6.0.1' } } },
    r: { interfaces: { rd: { address: '10.2.0.2' }, rl: { address: '10.3.0.1' } }, addresses: [R],
         candidate_rp: { address: R, groups: [RANGE], priority: 10 } },
    l: { interfaces: { lr: { address: '10.3.0.2' }, lb: { address: '10.4.0.1' }, lf: { address: '10.7.0.2' } },
         static_joins: [{ interface: 'lb', group: G }], spt_switch: 'never' }
  }.freeze

  include Pim4rds

  def setup
    why = Lab.missing || (system('command -v ethtool > /dev/null') ? nil : 'needs ethtool')
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @net = Netns.new('fo')
  end

  def teardown
    stop_pim4rds
    @frr&.stop
    @net&.stop
  end

  def topology
    @frr = FrrNs.new(@net, :b, ['router pim', " bsr candidate-bsr priority 200 source address #{B}",
                                " bsr candidate-rp priority 100 source address #{B}", " bsr candidate-rp group #{RANGE}"],
                     lo: ['ip pim'], fd: ['ip pim'], fl: ['ip pim'])
    @net.link(:src, 'sa', "#{S}/24", :d, 'da', '10.1.0.1/24')
    @net.link(:d, 'dr', '10.2.0.1/24', :r, 'rd', '10.2.0.2/24')
    @net.link(:r, 'rl', '10.3.0.1/24', :l, 'lr', '10.3.0.2/24')
    @net.link(:l, 'lb', '10.4.0.1/24', :rcv, 'ba', "#{RECEIVER}/24")
    @net.link(:d, 'df', '10.6.0.1/24', :b, 'fd', '10.6.0.2/24')
    @net.link(:b, 'fl', '10.7.0.1/24', :l, 'lf', '10.7.0.2/24')
    @net.run(:r, "ip addr add #{R}/32 dev lo")
    @net.run(:b, "ip addr add #{B}/32 dev lo")
    @net.run(:src, 'ethtool -K sa tx off')
    routes = {
      src: ['default via 10.1.0.1'],
      d: ["#{R}/32 via 10.2.0.2", "#{B}/32 via 10.6.0.2", '10.3.0.0/24 via 10.2.0.2', '10.4.0.0/24 via 10.6.0.2',
          '10.7.0.0/24 via 10.6.0.2'],
      r: ['10.1.0.0/24 via 10.2.0.1', "#{B}/32 via 10.2.0.1", '10.6.0.0/24 via 10.2.0.1', '10.4.0.0/24 via 10.3.0.2',
          '10.7.0.0/24 via 10.3.0.2'],
      l: ["#{R}/32 via 10.3.0.1", "#{B}/32 via 10.7.0.1", '10.1.0.0/24 via 10.7.0.1', '10.2.0.0/24 via 10.3.0.1',
          '10.6.0.0/24 via 10.7.0.1'],
      b: ['10.1.0.0/24 via 10.6.0.1', "#{R}/32 via 10.6.0.1", '10.2.0.0/24 via 10.6.0.1', '10.3.0.0/24 via 10.7.0.2',
          '10.4.0.0/24 via 10.7.0.2'],
      rcv: ['default via 10.4.0.1']
    }
    routes.each { |ns, list| list.each { @net.run(ns, "ip route add #{_1} proto static") } }
    %i[d r l b].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
    puts "\n#{@frr.version} (#{@frr.mode}) as B"
    @ours = %i[d r l].to_h { [_1, pim4rd(_1, FILES.fetch(_1))] }
  end

  def diagnostics
    "FRR's BSR RP-Set:\n#{@frr.text('show ip pim bsr rp-info')}\nFRR's C-RP:\n#{@frr.text('show ip pim bsr candidate-rp')}\n" \
      "FRR's mroutes:\n#{@frr.text('show ip mroute')}\nFRR's joins:\n#{@frr.text('show ip pim join')}\n" \
      "FRR's neighbors:\n#{@frr.text('show ip pim neighbor')}"
  end

  def rps(client) = client.call('show.rp').select { _1['origin'] == 'bsr' && _1['group'] == RANGE }.map { _1['rp'] }.sort
  def frr_rps = @frr.json('show ip pim bsr rp-info json').fetch(RANGE, {}).keys.grep(/\A\d/).sort
  def frr_rp = @frr.json('show ip pim rp-info json').find { |_rp, rows| rows.any? { _1['group'] == RANGE } }&.first
  def star_g = @ours[:l].call('show.mroutes', 'group' => G).find { _1['kind'] == 'star_g' }

  # R's (*,G) joined on rl: R holds L's Join.
  def r_joined?
    row = @ours[:r].call('show.mroutes', 'group' => G).find { _1['kind'] == 'star_g' }
    row.to_h.fetch('downstream', []).any? { _1['interface'] == 'rl' && _1['state'] == 'join' }
  end

  def sg_register
    @ours[:d].call('show.mroutes', 'group' => G).find { _1['kind'] == 'sg' && _1['source'] == S }&.dig('register')
  end

  # What the pim4rds say, polled every 0.05 s, and FRR, slower: each
  # change with its time after the failure.
  def ours_state
    l = star_g
    { d: rps(@ours[:d]), l: rps(@ours[:l]), join: l && [l['rp'], l.dig('upstream', 'rpf')],
      register: sg_register&.values_at('rp', 'state') }
  end

  def frr_state = { b: frr_rps, b_rp: frr_rp }

  def watch(t0, timeline, every, &state)
    Thread.new do
      last = nil
      until @done
        now = state.call
        timeline << [(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0).round(2), now] if now != last
        last = now
        sleep every
      end
    end
  end

  # The BSR elected, both C-RPs at every router, R the RP, L's Join
  # toward R; then numbered packets every INTERVAL for seconds, with the
  # failure once traffic flows through R. Answers the timeline, each change and its time
  # after the failure, and the receiver's numbers.
  def fail_over(signal, seconds)
    topology
    wait_for(90, 'the RP-Set from the BSR at every router') do
      [frr_rps, rps(@ours[:d]), rps(@ours[:l]), rps(@ours[:r])].all? { _1 == [B, R] }
    end
    wait_for(20, "L's (*,G) Join toward R") { star_g&.dig('upstream', 'rpf') == '10.3.0.1 on lr' }
    # R holds L's Join. B is L's neighbor, so L may take R as RP(G) from
    # B's Bootstrap before R does. Then L's Join reaches R while R's RP(G)
    # is still B, and R drops it (RFC 7761 4.5.1, rp_mismatch). L sends it
    # again only after t_periodic, 60 s. Meanwhile R answers D's first
    # Register with a Register-Stop, as its olist is empty, and the RP
    # tree delivers nothing. Seen in 3 runs of 8 on ospflab, and in CI.
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    wait_for(75, "R's (*,G) joined on rl") { r_joined? }
    puts "  R held L's Join #{(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t).round(1)} s after L joined toward R"
    count = (seconds / INTERVAL).to_i
    timeline = []
    age = nil
    # The sender's sleeps drift: the receiver listens a while longer.
    seqs = @net.receiving(:rcv, RECEIVER, G, seconds + 15) do
      sender = Thread.new { @net.send_data(:src, S, G, count, 1, INTERVAL) }
      # Traffic through R: D has (S,G) and registers to R. On a loaded
      # machine the sender may take seconds to start.
      wait_for(60, "D's Registers to R") { ours_state[:register]&.first == R }
      sleep 2
      assert_equal [R, '10.3.0.1 on lr'], ours_state[:join], 'R the RP before the failure'
      # R's last C-RP-Adv, every 60 s after its first three. Not within
      # 5 s of the next: when it was due 1.1 s after this read, FRR's BSR
      # counted R's holdtime from it (CI, 2026-12-16), so the kill waits
      # until it has gone.
      due = @ours[:r].call('show.bsr').dig('candidate_rp', 'advertisement_in')
      if due < 5
        sleep due + 1
        due = @ours[:r].call('show.bsr').dig('candidate_rp', 'advertisement_in')
      end
      age = (60 - due).round(1)
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      puts "  the failure #{age} s after R's last C-RP-Adv"
      stop_pim4rd(:r, signal)
      @done = false
      watchers = [watch(t0, timeline, 0.05) { ours_state }, watch(t0, timeline, 0.2) { frr_state }]
      sender.join
      @done = true
      watchers.each(&:join)
    end
    timeline.sort_by!(&:first)
    timeline.each { puts "  #{_1[0]} s: #{_1[1]}" }
    puts "  received #{seqs.size} of #{count}: #{report(seqs, count)}"
    [timeline, seqs, count, age]
  end

  # When each moved to B, after the failure.
  def moved(timeline)
    first = ->(&ok) { timeline.find { ok.call(_1[1]) }&.first }
    { b: first.call { _1[:b] == [B] }, d: first.call { _1[:d] == [B] }, l: first.call { _1[:l] == [B] },
      join: first.call { _1[:join] == [B, TO_B] }, register: first.call { _1[:register]&.first == B } }
  end

  # Delivery: packets before the failure, then one run lost, for at
  # most outage seconds, then every packet; none twice. The run is
  # counted in packets, not placed by the clock: on a loaded machine
  # the sender starts seconds late.
  def check_delivery(seqs, count, outage)
    why = report(seqs, count)
    lost = (1..count).to_a - seqs
    assert_empty seqs.tally.select { _2 > 1 }, why
    return if lost.empty?

    assert_equal (lost.first..lost.last).to_a, lost, "one run lost: #{why}"
    assert_operator lost.first, :>, 2, "packets before the failure: #{why}"
    assert_operator lost.size * INTERVAL, :<=, outage, why
  end

  # Each moved to B: answers when each did, after the failure, and
  # asserts the pim4rds' moves came within 3 s of each other. FRR's
  # time is when a poll first saw it, by vtysh in a container: up to
  # 5 s late on a loaded ospflab, so it bounds FRR and no more.
  def check_moved(timeline)
    at = moved(timeline)
    at.each { |what, t| assert t, "#{what} never moved to B: #{at}\n#{diagnostics}" }
    ours = at.except(:b).values
    assert_operator ours.max - ours.min, :<=, 3, at.inspect
    at
  end

  # TERM: R's C-RP-Adv with holdtime 0, then its Hellos with holdtime 0.
  # FRR's BSR drops R and sends its Bootstrap: on ospflab, with FRR
  # 10.7.1, D and L took B 1.05 s after the stop, L's Join and D's
  # Registers with it, and 3 packets were lost.
  def test_a_graceful_stop
    timeline, seqs, count, = fail_over('TERM', 40)
    moved = check_moved(timeline)
    puts "  graceful: #{moved}"
    ours = moved.except(:b).values.max
    assert_operator ours, :<=, 5, moved.inspect
    check_delivery(seqs, count, ours + 3)
  end

  # KILL: R sends nothing more, and its kernel's routes go with its
  # socket. FRR's BSR keeps R until its holdtime, 150 s, has run out
  # since R's last C-RP-Adv (RFC 5059 3.3), then sends its Bootstrap.
  def test_a_crash
    timeline, seqs, count, age = fail_over('KILL', 220)
    moved = check_moved(timeline)
    expiry = 150 - age
    puts "  crash: #{moved}; R's holdtime ran out at the BSR #{expiry.round(1)} s after the crash"
    ours = moved.except(:b).values
    assert_operator ours.min, :>=, expiry - 1, "the BSR kept R for its holdtime: #{moved}"
    assert_operator ours.max, :<=, expiry + 8, moved.inspect
    check_delivery(seqs, count, ours.max + 3)
  end
end
