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

# RFC 7761 section 3, the overview, played by Trees on Net, the
# in-memory network, message by message. Section 3 is "NOT definitive":
# each step here is what section 4 makes of it.
#
#   S --s-- A --a-r-- R --r-c-- C --r-- receivers
#           |                   |
#           +--a-b--- B --b-c---+
#
# R is the RP, 10.9.9.9, for 224.0.0.0/4. C reaches the RP through R
# and S through B, so its SPT leaves the RP tree; B reaches both
# through A. A is S's DR, C the receivers'.
class SectionThree_Test < Test::Unit::TestCase
  G = '239.1.1.1'
  SSM_G = '232.1.1.1'
  S = '10.1.0.50'
  RP = '10.9.9.9'

  def setup
    rps = PIM::RpSet.new
    rps.add(group: '224.0.0.0/4', rp: RP)
    @net = Net.new(rps)
    @net.router('A', { 's' => ['10.1.0.1/24', :s], 'a-r' => ['10.2.0.1/24', :ar], 'a-b' => ['10.3.0.1/24', :ab] },
                routes: { "#{RP}/32" => ['a-r', '10.2.0.2'], '10.4.0.0/24' => ['a-r', '10.2.0.2'],
                          '10.5.0.0/24' => ['a-b', '10.3.0.2'], '10.6.0.0/24' => ['a-b', '10.3.0.2'] })
    @net.router('R', { 'a-r' => ['10.2.0.2/24', :ar], 'r-c' => ['10.4.0.2/24', :rc] }, addresses: [RP],
                routes: { '10.1.0.0/24' => ['a-r', '10.2.0.1'], '10.3.0.0/24' => ['a-r', '10.2.0.1'],
                          '10.5.0.0/24' => ['r-c', '10.4.0.3'], '10.6.0.0/24' => ['r-c', '10.4.0.3'] })
    @net.router('B', { 'a-b' => ['10.3.0.2/24', :ab], 'b-c' => ['10.5.0.2/24', :bc] },
                routes: { '10.1.0.0/24' => ['a-b', '10.3.0.1'], "#{RP}/32" => ['a-b', '10.3.0.1'],
                          '10.2.0.0/24' => ['a-b', '10.3.0.1'], '10.4.0.0/24' => ['b-c', '10.5.0.3'],
                          '10.6.0.0/24' => ['b-c', '10.5.0.3'] })
    @c = @net.router('C', { 'r-c' => ['10.4.0.3/24', :rc], 'b-c' => ['10.5.0.3/24', :bc], 'r' => ['10.6.0.1/24', :r] },
                     routes: { "#{RP}/32" => ['r-c', '10.4.0.2'], '10.1.0.0/24' => ['b-c', '10.5.0.2'],
                               '10.2.0.0/24' => ['r-c', '10.4.0.2'], '10.3.0.0/24' => ['b-c', '10.5.0.2'] },
                     spt_switch: :never)
    @net.run(10)
  end

  # One packet from S each second from the next whole second, n of them.
  def packets(n, group: G)
    n.times do
      @net.run(@net.now.floor + 1)
      @net.send_data(:s, S, group)
    end
    @net.run(@net.now + 0.5)
  end

  def between(from, to, match: /./)
    @net.log.select { _1[0] >= from && _1[0] < to && _1[3].match?(match) }.map { "#{_1[1]} #{_1[2]} #{_1[3]}".squeeze(' ') }
  end

  def sends(from, to) = between(from, to, match: /^sends /)

  # The three phases (3.1 to 3.3). C switches only in phase three, by
  # its policy changed then, so each phase is seen on its own.
  def test_the_three_phases
    # Phase one: the receiver's DR joins toward the RP; S's DR registers
    # the first packet; the RP decapsulates it down the RP tree. The RP
    # joins toward S at once, which is phase two's start (3.2: "when the
    # RP receives a register-encapsulated data packet ... it will
    # normally initiate an (S,G) source-specific Join").
    @net.receiver(:r, 'C', 'r', G)
    t1 = @net.now
    packets(1)
    assert_equal ["C r-c sends Join(*,#{G}) to 10.4.0.2",
                  "A sends Register(#{S},#{G}) to #{RP}",
                  "R a-r sends Join(#{S},#{G}) to 10.2.0.1"], sends(t1, @net.now)
    assert_equal ["A s forwards 1 on pimreg", "R decapsulates 1 on r-c", "C r-c forwards 1 on r"],
                 between(t1, @net.now, match: /forwards|decapsulates/)

    # Phase two: the next packet comes to the RP both ways. The native
    # one sets the RP's SPT bit and goes down the RP tree; the
    # Register is answered with a Register-Stop, and A stops.
    t2 = @net.now
    packets(1)
    assert_equal ["A s forwards 2 on a-r pimreg", "R a-r forwards 2 on r-c", "C r-c forwards 2 on r"],
                 between(t2, @net.now, match: /forwards|decapsulates/)
    assert_equal ["A sends Register(#{S},#{G}) to #{RP}",
                  "R sends Register-Stop(#{S},#{G}) to 10.1.0.1"], sends(t2, @net.now)
    assert_equal ["A (#{S},#{G}) register: join -> prune"], between(t2, @net.now, match: /register:/)
    t = @net.now
    packets(3)
    assert_equal [], sends(t, @net.now)
    assert_equal ['A s forwards 5 on a-r', 'R a-r forwards 5 on r-c', 'C r-c forwards 5 on r'],
                 between(@net.now - 1, @net.now, match: /forwards/)

    # Phase three: C switches. The packet on the RP tree starts C's
    # Join(S,G) toward S through B; the next comes both ways, and the
    # one from B sets C's SPT bit, so C sends the Prune(S,G,rpt) to the
    # RP, which, needing S no more, prunes itself off A.
    @c.tree.spt_switch = :first_packet
    t3 = @net.now
    packets(1)
    assert_equal ["C b-c sends Join(#{S},#{G}) to 10.5.0.2",
                  "B a-b sends Join(#{S},#{G}) to 10.3.0.1"], sends(t3, @net.now)
    t = @net.now
    packets(1)
    assert_equal ["C r-c sends Prune(#{S},#{G},rpt) to 10.4.0.2",
                  "R a-r sends Prune(#{S},#{G}) to 10.2.0.1"], sends(t, @net.now)
    assert_equal ['A s forwards 7 on a-b a-r', 'B a-b forwards 7 on b-c', 'R a-r forwards 7 on r-c',
                  'C b-c forwards 7 on r'], between(t, @net.now, match: /forwards/)
    assert_equal ["A a-r (#{S},#{G}) on a-r: join -> prune_pending",
                  "A a-r (#{S},#{G}) on a-r: prune_pending -> no_info"], between(t, @net.now, match: /^\(.*on a-r:/)

    # The final tree (3.3): S's packets go A, B, C only, each once.
    t = @net.now
    packets(3)
    assert_equal ['A s forwards 10 on a-b', 'B a-b forwards 10 on b-c', 'C b-c forwards 10 on r'],
                 between(@net.now - 1, @net.now, match: /forwards/)
    assert_equal [], between(t, @net.now, match: /^R .*forwards/)
    assert_equal (1..10).to_a, @net.delivered[:r]

    # And it holds: each minute's Joins, C's Join(*,G) carrying the
    # Prune(S,G,rpt) (4.5.7), and A's Null-Register answered by the RP.
    t = @net.now
    @net.run(t + 130)
    got = sends(t, @net.now)
    assert_equal 2, got.count("C r-c sends Join(*,#{G}) Prune(#{S},#{G},rpt) to 10.4.0.2"), got.inspect
    assert_equal 2, got.count("C b-c sends Join(#{S},#{G}) to 10.5.0.2")
    assert_equal 2, got.count("B a-b sends Join(#{S},#{G}) to 10.3.0.1")
    assert_operator got.count("A sends Null-Register(#{S},#{G}) to #{RP}"), :>=, 1
    assert_equal got.count("A sends Null-Register(#{S},#{G}) to #{RP}"),
                 got.count("R sends Register-Stop(#{S},#{G}) to 10.1.0.1")
    assert_equal [], got - got.grep(/Join|Null-Register|Register-Stop/)
  end

  # 3.4: on an SSM group the receiver's DR joins S at once, through B;
  # S's DR registers nothing, and no message goes toward the RP. A
  # receiver of any source joins nothing.
  def test_source_specific_joins
    @net.receiver(:r, 'C', 'r', SSM_G, S)
    @net.receiver(:r, 'C', 'r', SSM_G)
    t = @net.now
    packets(3, group: SSM_G)
    assert_equal ["C b-c sends Join(#{S},#{SSM_G}) to 10.5.0.2",
                  "B a-b sends Join(#{S},#{SSM_G}) to 10.3.0.1"], sends(t, @net.now)
    assert_equal ['A s forwards 3 on a-b', 'B a-b forwards 3 on b-c', 'C b-c forwards 3 on r'],
                 between(@net.now - 1, @net.now, match: /forwards/)
    assert_equal [1, 2, 3], @net.delivered[:r]
  end

  # 3.5: a receiver of G that excludes S. C joins (*,G) with the
  # Prune(S,G,rpt) in the same message; the RP then has nowhere to
  # send S's packets, so it answers A's first Register with a
  # Register-Stop (4.4.2, with erratum 5342) and forwards nothing.
  def test_source_specific_prunes
    @net.receiver(:r, 'C', 'r', G, except: [S])
    t = @net.now
    packets(3)
    assert_equal ["C r-c sends Join(*,#{G}) Prune(#{S},#{G},rpt) to 10.4.0.2",
                  "A sends Register(#{S},#{G}) to #{RP}",
                  "R sends Register-Stop(#{S},#{G}) to 10.1.0.1"], sends(t, @net.now)
    assert_equal [], between(t, @net.now, match: /^R .*(forwards|decapsulates)|^C .*forwards/)
    assert_equal [], @net.delivered[:r]
  end
end

# 3.6: a multi-access transit LAN. D1 and D2 reach S through
# different upstream routers on LAN t, U1 and U2, so both forward S's
# packets onto it. The Assert elects U1, which has the better metric to
# S (10 against 20), U2 stops, and D2's Joins move to U1.
#
#   S --s-- A --a-1-- U1 --+
#           |              t-- D1 --r1
#           +--a-2-- U2 --+-- D2 --r2
class SectionThreeLan_Test < Test::Unit::TestCase
  SSM_G = '232.1.1.1'
  S = '10.1.0.50'
  U1 = '10.7.0.1'
  U2 = '10.7.0.2'

  def setup
    @net = Net.new(PIM::RpSet.new)
    @net.router('A', { 's' => ['10.1.0.1/24', :s], 'a-1' => ['10.21.0.1/24', :a1], 'a-2' => ['10.22.0.1/24', :a2] })
    @net.router('U1', { 'a-1' => ['10.21.0.2/24', :a1], 't' => ["#{U1}/24", :t] },
                routes: { '10.1.0.0/24' => ['a-1', '10.21.0.1', 110, 10] })
    @net.router('U2', { 'a-2' => ['10.22.0.2/24', :a2], 't' => ["#{U2}/24", :t] },
                routes: { '10.1.0.0/24' => ['a-2', '10.22.0.1', 110, 20] })
    @net.router('D1', { 't' => ['10.7.0.11/24', :t], 'r1' => ['10.8.1.1/24', :r1] },
                routes: { '10.1.0.0/24' => ['t', U1, 110, 30] })
    @net.router('D2', { 't' => ['10.7.0.12/24', :t], 'r2' => ['10.8.2.1/24', :r2] },
                routes: { '10.1.0.0/24' => ['t', U2, 110, 30] })
    @net.run(10)
  end

  def packets(n)
    n.times do
      @net.run(@net.now.floor + 1)
      @net.send_data(:s, S, SSM_G)
    end
    @net.run(@net.now + 0.5)
  end

  def between(from, to, match: /./)
    @net.log.select { _1[0] >= from && _1[0] < to && _1[3].match?(match) }.map { "#{_1[1]} #{_1[2]} #{_1[3]}".squeeze(' ') }
  end

  def sends(from, to) = between(from, to, match: /^sends /)

  def test_an_assert_elects_one_forwarder
    @net.receiver(:r1, 'D1', 'r1', SSM_G, S)
    @net.receiver(:r2, 'D2', 'r2', SSM_G, S)
    @net.run(@net.now + 0.5)
    assert_equal ["D1 t sends Join(#{S},#{SSM_G}) to #{U1}",
                  "D2 t sends Join(#{S},#{SSM_G}) to #{U2}",
                  "U1 a-1 sends Join(#{S},#{SSM_G}) to 10.21.0.1",
                  "U2 a-2 sends Join(#{S},#{SSM_G}) to 10.22.0.1"], sends(0, @net.now)

    # The first packet reaches t twice. Each upstream router sees the
    # other's copy on an olist interface and asserts (4.6.1, the data
    # event); U1 answers U2's inferior Assert (A3); U2 loses, and,
    # with t out of its olist, prunes itself off A. D1 and D2 track
    # the Assert: RPF'(S,G) becomes U1 on both (4.1.6).
    t = @net.now
    packets(1)
    assert_equal ["U2 t sends Assert(#{S},#{SSM_G})", "U1 t sends Assert(#{S},#{SSM_G})",
                  "U1 t sends Assert(#{S},#{SSM_G})", "U2 a-2 sends Prune(#{S},#{SSM_G}) to 10.22.0.1"],
                 sends(t, @net.now).grep_v(/ t sends Join/)
    assert_equal %i[winner loser loser loser], %w[U1 U2 D1 D2].map { @net.routers[_1].tree.assert_state(S, SSM_G, 't') }
    assert_equal [PIM::Tree::Rpf.new('t', U1)] * 2, %w[D1 D2].map { @net.routers[_1].tree.rpf_prime(S, SSM_G) }

    # RPF' moved by the Assert brings each one's Join forward to
    # t_override (4.5.5). D1's, the first, goes to U1, and D2, whose
    # RPF' is now U1 too, suppresses its own on hearing it.
    @net.run(@net.now + 3)
    assert_equal ["D1 t sends Join(#{S},#{SSM_G}) to #{U1}"], sends(t, @net.now).grep(/ t sends Join/)

    # Quiet, past two of the winner's Assert refreshes (Assert_Time
    # less Assert_Override_Interval, 177 s): one copy of each packet,
    # through U1 alone, and every Join on t to U1.
    t = @net.now
    packets(400)
    assert_equal [1, 1, *2..401], @net.delivered[:r1]
    assert_equal @net.delivered[:r1], @net.delivered[:r2]
    assert_equal [], between(t, @net.now, match: /^(U2 .*forwards|A s forwards .*a-2)/)
    got = sends(t, @net.now)
    assert_equal 2, got.count("U1 t sends Assert(#{S},#{SSM_G})"), got.inspect
    assert_equal [], got.grep(/to #{U2}/)
    assert_operator got.grep(/ t sends Join\(#{S},#{SSM_G}\) to #{U1}/).size, :>=, 6
  end
end
