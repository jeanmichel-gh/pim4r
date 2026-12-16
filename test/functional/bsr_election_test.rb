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
require_relative '../support/core_net'

# A BSR election across several hops (RFC 5059), on CoreNet: pim4rd's
# Cores, their Bootstraps forwarded router by router.
#
#   A --ab-- B --bc-- C
#            |
#            e (a LAN: B, D, E)
#            |
#            D --df-- F --h-- receivers of 239.1.1.1
#
# A, D and E are candidate BSRs: A at priority 20, D and E at 10, E
# with the higher address. C is the C-RP for 239.0.0.0/8, E for
# 224.0.0.0/4. F has a receiver of 239.1.1.1, so its Join(*,G) goes
# through D and B to C, the RP of the longer range.
class BsrElection_Test < Test::Unit::TestCase
  G = '239.1.1.1'
  STEP = 0.25

  def lo(n) = "10.255.0.#{n}"
  def a = lo(1)
  def c = lo(3)
  def e = lo(5)

  def setup
    @net = CoreNet.new
    @net.router('A', { 'ab' => ['10.0.1.1/24', :ab] }, addresses: [a],
                                                        candidate_bsr: { 'address' => a, 'priority' => 20 })
    @net.router('B', { 'ab' => ['10.0.1.2/24', :ab], 'bc' => ['10.0.2.2/24', :bc], 'e' => ['10.0.5.2/24', :e] },
                addresses: [lo(2)])
    @net.router('C', { 'bc' => ['10.0.2.3/24', :bc] }, addresses: [c],
                                                        candidate_rp: { 'address' => c, 'groups' => ['239.0.0.0/8'] })
    @net.router('D', { 'e' => ['10.0.5.4/24', :e], 'df' => ['10.0.6.4/24', :df] }, addresses: [lo(4)],
                                                                                  candidate_bsr: { 'address' => lo(4), 'priority' => 10 })
    @net.router('E', { 'e' => ['10.0.5.5/24', :e] }, addresses: [e],
                                                      candidate_bsr: { 'address' => e, 'priority' => 10 },
                                                      candidate_rp: { 'address' => e, 'groups' => ['224.0.0.0/4'] })
    @net.router('F', { 'df' => ['10.0.6.6/24', :df], 'h' => ['10.0.7.6/24', :h] }, addresses: [lo(6)],
                                                                                   static_joins: [{ 'interface' => 'h', 'group' => G }])
    @t0 = @net.now
  end

  def bsr(name) = @net.core(name).bsr_view
  def mappings(name) = @net.core(name).rp_view.map { "#{_1[:group]} #{_1[:rp]}" }.sort
  def rp_of_g(name) = @net.core(name).mroutes_view(G).find { _1[:kind] == :star_g }&.dig(:rp)
  def live = @net.names.select { @net.live?(_1) }

  # Runs to t in steps of STEP, and answers each router's history:
  # name => [[time, [state, BSR, mappings, F's RP(G)]], ...], a line at
  # each change.
  def watch(t)
    seen = Hash.new { |h, k| h[k] = [] }
    loop do
      live.each do |n|
        now = [bsr(n)[:state], bsr(n)[:bsr], mappings(n), rp_of_g(n)]
        seen[n] << [@net.now.round(2), now] unless seen[n].last&.last == now
      end
      break if @net.now >= t

      @net.run([@net.now + STEP, t].min)
    end
    seen
  end

  def last_bootstrap(from)
    @net.log.select { _1[1] == from && _1[3].start_with?("sends Bootstrap(#{bsr_address(from)}") }.last&.first
  end

  def bsr_address(name) = { 'A' => a, 'D' => lo(4), 'E' => e }.fetch(name)

  BOTH = ['224.0.0.0/4 10.255.0.5', '239.0.0.0/8 10.255.0.3'].freeze

  # Every candidate claims at BS_Rand_Override, 5 s with no BSR known
  # (5059 section 5); the best Bootstrap, A's, wins on every router.
  # Each router forwards each of A's Bootstraps once on every interface
  # with neighbors, the one it came on included (3.4), and takes a copy
  # only from its RPF neighbor toward A: D drops E's copy of each.
  def test_the_best_candidate_is_elected_everywhere
    @net.start
    @net.run(@t0 + 40)
    assert_equal [:elected, a], [bsr('A')[:state], bsr('A')[:bsr]]
    assert_equal %i[accept_preferred accept_preferred candidate candidate accept_preferred],
                 %w[B C D E F].map { bsr(_1)[:state] }
    assert_equal [a] * 6, @net.names.map { bsr(_1)[:bsr] }
    assert_equal [BOTH] * 6, @net.names.map { mappings(_1) }
    assert_equal [c] * 4, %w[B C D F].map { rp_of_g(_1) }
    assert_equal ["10.0.5.2 on e", "10.0.6.4 on df"], %w[D F].map { @net.core(_1).mroutes_view(G).first.dig(:upstream, :rpf) }

    # The first Bootstraps: each candidate's at 5 s, A's empty, then
    # A's with the RP-Set at least BS_Min_Interval later (3.3).
    own = @net.log.select do |_, r, _, text|
      %w[A D E].include?(r) && text.start_with?("sends Bootstrap(#{bsr_address(r)} ")
    end
    assert_equal({ 'A' => 5.0, 'D' => 5.0, 'E' => 5.0 }, own.group_by { _1[1] }.transform_values { (_1.first[0] - @t0).round(1) })
    full = @net.log.find { _1[1] == 'A' && _1[3].include?("(#{a} prio 20: ") }[0]
    assert_operator full - @t0, :>=, 15.0

    # One period of A's Bootstraps, once quiet.
    t = @net.now
    @net.run(t + 60)
    got = @net.sends(t, match: /^sends Bootstrap\(#{Regexp.escape(a)} /).map { _1.sub(/ sends .*/, '') }.sort
    assert_equal ['A ab', 'B ab', 'B bc', 'B e', 'C bc', 'D df', 'D e', 'E e', 'F df'], got
    assert_operator bsr('D')[:dropped].values.sum, :>=, 1, bsr('D')[:dropped].inspect
  end

  # A's power cut. Its last Bootstrap ages out at BS_Timeout, 130 s:
  # the routers that are not candidates keep its RP-Set, refreshed then
  # (3.1.2); D and E go Pending, and E, the higher address at the same
  # priority, is elected after BS_Rand_Override.
  #
  # The candidates do not refresh: 3.1.1 has C-BSR's timer expiry go to
  # P-BSR with no "Refresh RP-Set". So their mappings end at their
  # holdtime, 150 s after A's last Bootstrap, and come back with E's
  # first Bootstrap that has an RP-Set, BS_Min_Interval after its first
  # (3.3: "routers may not have a usable RP-set"). Here that leaves D,
  # on F's path to C, without an RP for 4 s, and F's Join(*,G) is
  # pruned off B and C until it joins again.
  def test_a_crashed_bsr
    @net.start
    @net.run(@t0 + 60)
    last = last_bootstrap('A')
    @net.crash('A')
    seen = watch(@t0 + 300)

    elected = seen['E'].find { _2[0] == :elected }[0]
    assert_in_delta last + 130 + 13.9, elected, 0.3
    assert_equal [:candidate, e], [bsr('D')[:state], bsr('D')[:bsr]]
    assert_equal [e] * 4, %w[B C D F].map { bsr(_1)[:bsr] }

    %w[B C F].each do |n|
      assert_equal [], seen[n].reject { _2[2] == BOTH }, "#{n} kept the RP-Set"
    end
    %w[D E].each do |n|
      gap = seen[n].select { _2[2].empty? }.map(&:first)
      back = seen[n].find { _1[0] > gap.first && _1[1][2] == BOTH }&.first
      assert_in_delta last + 150, gap.first, STEP, n
      assert_in_delta elected + 10, back, 1.0, n
    end
    assert_equal BOTH, mappings('D')
    assert_equal [c] * 4, %w[B C D F].map { rp_of_g(_1) }
  end

  # A stopped: its last Bootstrap at priority 0 (3.2, 3.3) makes D and
  # E Pending at once, so E is elected after BS_Rand_Override, not
  # BS_Timeout; that Bootstrap carries the RP-Set, and no router is
  # ever without it.
  def test_a_stopped_bsr
    @net.start
    @net.run(@t0 + 60)
    t = @net.now
    @net.stop('A')
    seen = watch(t + 200)
    assert_equal ["A ab sends Bootstrap(#{a} prio 0: 224.0.0.0/4 #{e} hold 150, 239.0.0.0/8 #{c} hold 150)"],
                 @net.sends(t, match: /prio 0/).grep(/^A /)
    elected = seen['E'].find { _2[0] == :elected }[0]
    assert_in_delta t + 13.9, elected, 0.3
    %w[B C D E F].each do |n|
      assert_equal [], seen[n].reject { _2[2] == BOTH }, "#{n} kept the RP-Set"
      assert_equal [c], seen[n].map { _2[3] }.uniq, n unless n == 'E'
    end
  end

  # A started late. It begins Pending and keeps forwarding E's
  # Bootstraps, which it does not prefer, until its own timer, 5 s, as
  # the best priority it knows is its own (5059 section 5): then it is
  # elected and everyone follows it. The RP-Set never moves.
  def test_a_better_candidate_preempts
    @net.start('B', 'C', 'D', 'E', 'F')
    @net.run(@t0 + 60)
    assert_equal [e] * 5, %w[B C D E F].map { bsr(_1)[:bsr] }
    assert_equal [BOTH] * 5, %w[B C D E F].map { mappings(_1) }
    t = @net.now
    @net.start('A')
    seen = watch(t + 150)
    elected = seen['A'].find { _2[0] == :elected }[0]
    assert_in_delta t + 5.0, elected, STEP
    assert_equal [a] * 6, @net.names.map { bsr(_1)[:bsr] }
    assert_equal %i[candidate candidate], %w[D E].map { bsr(_1)[:state] }
    %w[B C D E F].each do |n|
      assert_equal [], seen[n].reject { _2[2] == BOTH }, "#{n} kept the RP-Set"
    end
    assert_equal [BOTH], seen['A'].map { _2[2] }.uniq - [[]]
  end

  # C, the C-RP for 239/8, stops: its holdtime 0 reaches A, A's next
  # Bootstrap, at once since the last was more than BS_Min_Interval
  # ago, names C with holdtime 0, and every router maps G to E,
  # the RP of 224/4; F's Join(*,G) follows, through D straight to E on
  # e, and B, off that path, forgets G. C started again is primed by
  # B with the stored Bootstrap (3.5), advertises to A within
  # C_RP_Adv_Backoff, 3 s at most (3.2), and G maps to C again.
  def test_a_c_rp_leaves_and_comes_back
    @net.start
    @net.run(@t0 + 60)
    t = @net.now
    @net.stop('C')
    seen = watch(t + 30)
    moved = seen['F'].find { _2[3] == e }&.first
    assert_operator moved - t, :<=, STEP
    assert_equal [['224.0.0.0/4 10.255.0.5']] * 5, %w[A B D E F].map { mappings(_1) }
    assert_equal [nil, e, e], %w[B D F].map { rp_of_g(_1) }
    assert_equal '10.0.5.5 on e', @net.core('D').mroutes_view(G).first.dig(:upstream, :rpf)
    assert_include @net.sends(t), "A ab sends Bootstrap(#{a} prio 20: 224.0.0.0/4 #{e} hold 150, 239.0.0.0/8 #{c} hold 0)"

    t = @net.now
    @net.start('C')
    seen = watch(t + 30)
    back = seen['F'].find { |time, now| time > t && now[3] == c }&.first
    assert_operator back - t, :<=, 3 + 2 * STEP
    assert_equal [BOTH] * 6, @net.names.map { mappings(_1) }
    assert_equal [c] * 4, %w[B C D F].map { rp_of_g(_1) }
  end
end
