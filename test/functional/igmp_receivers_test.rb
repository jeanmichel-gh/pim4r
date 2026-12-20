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
require_relative '../support/net'

# A receiver LAN on Net, IGMP's routers and hosts on it, and PIM's Trees
# taking their membership as pim4rd gives it (routescope
# docs/design/igmp.md, "Tests"): the querier, the DR and the assert
# winner are three routers, and the hosts keep their traffic through
# the assert, whoever wins it.
#
#   S --s-- A --a-1-- U1 --+
#           |              t (hosts) -- D1 --r1
#           +--a-2-- U2 --+
#
# On t, D1 is 10.7.0.1, the lowest, so IGMP's querier (RFC 9776 6.6.2);
# U2 is 10.7.0.3, the highest, so PIM's DR (RFC 7761 4.3.2). D1 reaches
# S through U1. The assert winner on t is whichever of U1 and U2 has the
# better metric to S.
class IgmpReceivers_Test < Test::Unit::TestCase
  SSM_G = '232.1.1.1'
  S = '10.1.0.50'
  D1 = '10.7.0.1'
  U1 = '10.7.0.2'
  U2 = '10.7.0.3'

  def lan(u1_metric:, u2_metric:)
    @net = Net.new(PIM::RpSet.new)
    @net.router('A', { 's' => ['10.1.0.1/24', :s], 'a-1' => ['10.21.0.1/24', :a1], 'a-2' => ['10.22.0.1/24', :a2] })
    @net.router('U1', { 'a-1' => ['10.21.0.2/24', :a1], 't' => ["#{U1}/24", :t] },
                routes: { '10.1.0.0/24' => ['a-1', '10.21.0.1', 110, u1_metric] })
    @net.router('U2', { 'a-2' => ['10.22.0.2/24', :a2], 't' => ["#{U2}/24", :t] },
                routes: { '10.1.0.0/24' => ['a-2', '10.22.0.1', 110, u2_metric] })
    @net.router('D1', { 't' => ["#{D1}/24", :t], 'r1' => ['10.8.1.1/24', :r1] },
                routes: { '10.1.0.0/24' => ['t', U1, 110, 30] })
    # Each started as it is made: the first Queries reach only those
    # before it, the second startup Query, at 31.25 s, every one (8.6).
    %w[D1 U1 U2].each { @net.igmp(_1, 't') }
    @net.run(40)
    @host = @net.host(:t, '10.7.0.50')
  end

  def tree(name) = @net.routers.fetch(name).tree

  def packets(n)
    first = nil
    n.times do
      @net.run(@net.now.floor + 1)
      seq = @net.send_data(:s, S, SSM_G)
      first ||= seq
    end
    @net.run(@net.now + 0.5)
    (first..first + n - 1).to_a
  end

  def forwarders(from, to)
    @net.log.select { _1[0] >= from && _1[0] < to && _1[3].match?(/^forwards .* on .*\bt\b/) }.map { _1[1] }.uniq.sort
  end

  # Three roles, three routers.
  def assert_roles
    assert_equal [true, false, false], %w[D1 U1 U2].map { @net.igmp_router(_1, 't').querier? }, 'the querier'
    assert_equal [U2] * 3, %w[D1 U1 U2].map { @net.routers[_1].neighbors['t'].dr.to_s }, 'the DR'
  end

  # U1, not the DR nor the querier, wins the assert with the better
  # metric. The DR loses, and stops forwarding to its own hosts (4.1.6,
  # pim_include's lost_assert); U1 forwards to them because it keeps
  # IGMP's state as a non-querier, and its AssertWinner(S,G,t) and
  # local_receiver_include make pim_include. D1's receiver goes, and
  # still U1 alone forwards onto t, for the hosts.
  def test_the_winner_is_neither_querier_nor_dr
    lan(u1_metric: 10, u2_metric: 20)
    @net.listen(@host, SSM_G, :include, [S])
    @net.receiver(:r1, 'D1', 'r1', SSM_G, S)
    @net.run(@net.now + 2)
    assert_roles
    election = packets(5)
    assert_empty election - @net.delivered[:t], 'every packet of the election reaches t'
    assert_equal %i[winner loser], %w[U1 U2].map { tree(_1).assert_state(S, SSM_G, 't') }
    t = @net.now
    sent = packets(200)
    assert_equal ['U1'], forwarders(t, @net.now)
    assert_equal sent, @net.delivered[:t].last(200), 'each once, through U1'

    t = @net.now
    @net.leave(:r1, 'D1', 'r1', SSM_G, S)
    @net.run(@net.now + 10)
    assert_include @net.log.select { _1[0] >= t }.map { "#{_1[1]} #{_1[3]}" }, "D1 sends Prune(#{S},#{SSM_G}) to #{U1}"
    t = @net.now
    sent = packets(400)
    assert_equal ['U1'], forwarders(t, @net.now), 'U1 for the hosts alone'
    assert_equal sent, @net.delivered[:t].last(400)
    assert_equal %i[winner loser], %w[U1 U2].map { tree(_1).assert_state(S, SSM_G, 't') }
  end

  # The DR wins: it forwards for the hosts and for D1, U1 stops, and D1's
  # Joins move to it (4.1.6, RPF').
  def test_the_dr_wins
    lan(u1_metric: 20, u2_metric: 10)
    @net.listen(@host, SSM_G, :include, [S])
    @net.receiver(:r1, 'D1', 'r1', SSM_G, S)
    @net.run(@net.now + 2)
    assert_roles
    election = packets(5)
    assert_empty election - @net.delivered[:t], 'every packet of the election reaches t'
    assert_empty election - @net.delivered[:r1]
    assert_equal %i[loser winner], %w[U1 U2].map { tree(_1).assert_state(S, SSM_G, 't') }
    assert_equal PIM::Tree::Rpf.new('t', U2), tree('D1').rpf_prime(S, SSM_G)
    t = @net.now
    sent = packets(400)
    assert_equal ['U2'], forwarders(t, @net.now)
    assert_equal sent, @net.delivered[:t].last(400)
    assert_equal sent, @net.delivered[:r1].last(400)
  end
end

# A receiver LAN whose (*,G) and (S,G) assert winners are two routers
# (routescope docs/design/igmp.md, "Tests"), and hosts on it whose
# membership asks for some sources and not others.
#
#   S1 S2 S3 --s-- A --a-x-- X --+
#                  |  \          t (hosts) -- D1 --r1
#                  |   a-y-- Y --+---------- D2 --r2
#                  a-r
#                  R (RP)
#
# X reaches the RP with a metric of 10, Y with 20, so X wins the (*,G)
# assert on t. D1 stays on the RP tree. D2 switches to the SPT and
# reaches S1 through Y, S3 through X: Y forwards S1 on the SPT while X
# forwards it on the RP tree, so Y wins the (S1,G) assert, an SPT Assert
# winning over an RPT one whatever their metrics (RFC 7761 4.6.3). Both
# downstream receivers take any source but S2. X is IGMP's querier on
# t, D2 PIM's DR.
class IgmpReceiversTwoWinners_Test < Test::Unit::TestCase
  G = '239.1.1.1'
  RP = '10.9.9.9'
  S1 = '10.1.0.51'
  S2 = '10.1.0.52'
  S3 = '10.1.0.53'
  X = '10.7.0.2'
  Y = '10.7.0.3'

  def setup
    rps = PIM::RpSet.new
    rps.add(group: '224.0.0.0/4', rp: RP)
    @net = Net.new(rps)
    @net.router('A', { 's' => ['10.1.0.1/24', :s], 'a-x' => ['10.21.0.1/24', :ax], 'a-y' => ['10.22.0.1/24', :ay],
                       'a-r' => ['10.23.0.1/24', :ar] },
                routes: { "#{RP}/32" => ['a-r', '10.23.0.2'] })
    @net.router('R', { 'a-r' => ['10.23.0.2/24', :ar] }, addresses: [RP],
                routes: { '10.1.0.0/24' => ['a-r', '10.23.0.1'] })
    @net.router('X', { 'a-x' => ['10.21.0.2/24', :ax], 't' => ["#{X}/24", :t] },
                routes: { '10.1.0.0/24' => ['a-x', '10.21.0.1', 110, 10], "#{RP}/32" => ['a-x', '10.21.0.1', 110, 10] })
    @net.router('Y', { 'a-y' => ['10.22.0.2/24', :ay], 't' => ["#{Y}/24", :t] },
                routes: { '10.1.0.0/24' => ['a-y', '10.22.0.1', 110, 10], "#{RP}/32" => ['a-y', '10.22.0.1', 110, 20] })
    @net.router('D1', { 't' => ['10.7.0.11/24', :t], 'r1' => ['10.8.1.1/24', :r1] },
                routes: { '10.1.0.0/24' => ['t', X, 110, 30], "#{RP}/32" => ['t', X, 110, 30] }, spt_switch: :never)
    @net.router('D2', { 't' => ['10.7.0.12/24', :t], 'r2' => ['10.8.2.1/24', :r2] },
                routes: { '10.1.0.0/24' => ['t', X, 110, 30], "#{S1}/32" => ['t', Y, 110, 30],
                          "#{RP}/32" => ['t', Y, 110, 30] })
    %w[X Y D1 D2].each { @net.igmp(_1, 't') }
    @net.run(40)
  end

  def tree(name) = @net.routers.fetch(name).tree

  # One packet from each source each second, n seconds: the phase,
  # each packet's number and its source.
  def packets(n)
    phase = {}
    n.times do
      @net.run(@net.now.floor + 1)
      [S1, S2, S3].each { |s| phase[@net.send_data(:s, s, G)] = s }
    end
    @net.run(@net.now + 0.5)
    phase
  end

  # Each packet of the phase: the routers that forwarded it onto t, a
  # name for each copy, and how many copies reached a host there that
  # wanted it.
  def onto_t(phase)
    copies = @net.log.filter_map { |_, r, _, text| [text[/\d+/].to_i, r] if text.match?(/^forwards \d+ on .*\bt\b/) }
                 .group_by(&:first).transform_values { |l| l.map(&:last).sort }
    delivered = @net.delivered[:t].tally
    phase.to_h { |q, src| [q, [src, copies.fetch(q, []), delivered.fetch(q, 0)]] }
  end

  # The steady state: each packet of a source once onto t through the
  # router expected, and once delivered; a source through nobody, never.
  def assert_through(phase, expected)
    onto_t(phase).each do |q, (src, routers, delivered)|
      want = expected.fetch(src)
      assert_equal [want ? [want] : [], want ? 1 : 0], [routers, delivered], "packet #{q} from #{src}"
    end
  end

  # The election: each packet a host on t wants reaches t, copies
  # allowed; a source nobody there wants, never onto t.
  def assert_election(phase, wanted)
    onto_t(phase).each do |q, (src, routers, delivered)|
      if wanted.include?(src)
        assert_operator delivered, :>=, 1, "packet #{q} from #{src}"
      else
        assert_equal [[], 0], [routers, delivered], "packet #{q} from #{src}"
      end
    end
  end

  # The two winners, and the routers' roles on t. Once the downstream
  # receivers are gone, Y has no (*,G) state on t to track, so it leaves
  # the loser's state (AssertTrackingDesired(*,G,t) false, 4.6.2); X
  # stays the (S1,G) loser, t in its pim_include(*,G) as the (*,G)
  # winner (AssertTrackingDesired(S,G,I)'s first line, 4.6.1).
  def assert_winners(y_star: :loser)
    assert_equal [:winner, y_star], %w[X Y].map { tree(_1).assert_state_star(G, 't') }, '(*,G)'
    assert_equal %i[loser winner], %w[X Y].map { tree(_1).assert_state(S1, G, 't') }, '(S1,G)'
    assert_true @net.igmp_router('X', 't').querier?
    assert_true @net.routers['D2'].neighbors['t'].i_am_dr?
  end

  # One host in EXCLUDE mode: S1 wanted (its record went from EXCLUDE
  # {S1, S2} to EXCLUDE {S2}, an ALLOW(S1): the routers' EXCLUDE ({S1},
  # {S2}), Table 9), S2 excluded, S3 unlisted. Once the downstream
  # receivers are gone, each source reaches t through its winner: S1
  # through Y, pim_include(S1,G) as the (S1,G) winner; S3 through X,
  # pim_include(*,G) as the (*,G) winner; S2 through neither,
  # pim_exclude(S2,G) at X (4.1.6).
  def test_a_wanted_an_excluded_and_an_unlisted_source
    @net.receiver(:r1, 'D1', 'r1', G, except: [S2])
    @net.receiver(:r2, 'D2', 'r2', G, except: [S2])
    h = @net.host(:t, '10.7.0.50')
    @net.listen(h, G, :exclude, [S1, S2])
    @net.run(@net.now + 5)
    @net.listen(h, G, :exclude, [S2])
    @net.run(@net.now + 5)
    m = @net.igmp_router('X', 't').group(G).membership
    assert_equal [:exclude, [S1], [S2]], [m.mode, m.include, m.exclude]
    assert_election(packets(20), [S1, S3])
    assert_winners

    @net.leave(:r1, 'D1', 'r1', G)
    @net.leave(:r2, 'D2', 'r2', G)
    @net.run(@net.now + 10)
    assert_through(packets(300), S1 => 'Y', S2 => nil, S3 => 'X')
    assert_winners(y_star: :no_info)
  end

  # Two hosts, one in INCLUDE mode wanting S1, one in EXCLUDE mode
  # excluding it: the routers' EXCLUDE ({S1}, {}), and S1 reaches the
  # first through the (S1,G) winner, Y (Table 9; 4.1.6). The second
  # wants S2 and S3, which come through the (*,G) winner, X.
  def test_include_and_exclude_hosts
    @net.receiver(:r1, 'D1', 'r1', G, except: [S2])
    @net.receiver(:r2, 'D2', 'r2', G, except: [S2])
    a = @net.host(:t, '10.7.0.50')
    b = @net.host(:t, '10.7.0.51')
    @net.listen(a, G, :include, [S1])
    @net.listen(b, G, :exclude, [S1])
    @net.run(@net.now + 5)
    m = @net.igmp_router('Y', 't').group(G).membership
    assert_equal [:exclude, [S1], []], [m.mode, m.include, m.exclude]
    assert_election(packets(20), [S1, S2, S3])
    assert_winners

    @net.leave(:r1, 'D1', 'r1', G)
    @net.leave(:r2, 'D2', 'r2', G)
    @net.run(@net.now + 10)
    assert_through(packets(300), S1 => 'Y', S2 => 'X', S3 => 'X')
  end
end
