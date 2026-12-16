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
require 'pim/tree/assert'

# Every cell of RFC 7761's Figures 8 and 9, the Assert machine alone,
# and the assert metric's order (4.6.3).
class AssertMachine_Test < Test::Unit::TestCase
  include PIM
  M = Tree::AssertMachine
  Metric = Tree::AssertMetric
  INF = Metric.infinite

  ME = '10.0.0.1'
  # Metrics, best first.
  SPT_GOOD = Metric.new(false, 10, 5, '10.0.0.9')
  SPT_MINE = Metric.new(false, 110, 20, ME)
  SPT_BAD = Metric.new(false, 120, 20, '10.0.0.8')
  RPT_GOOD = Metric.new(true, 10, 5, '10.0.0.9')
  RPT_MINE = Metric.new(true, 110, 20, ME)
  RPT_BAD = Metric.new(true, 120, 20, '10.0.0.8')

  def machine(kind = :sg, state = M::NO_INFO, winner: nil, at: nil)
    m = M.new(kind, assert_time: 180, override_interval: 3)
    m.instance_variable_set(:@state, state)
    m.instance_variable_set(:@winner, winner&.address)
    m.instance_variable_set(:@winner_metric, winner)
    m.instance_variable_set(:@at, at)
    m
  end

  def recv(m, metric, my: SPT_MINE, could: true, tracking: true, me: SPT_MINE, now: 10)
    m.receive(now, metric: metric, my: my, could: could, tracking: tracking, me: me)
  end

  def view(m) = [m.state, m.winner, m.at]

  # ---- 4.6.3.

  def test_the_metric_order
    assert Metric.new(false, 200, 900, '1.1.1.1').better_than?(Metric.new(true, 0, 0, '9.9.9.9')), 'the RPT bit first'
    assert Metric.new(false, 10, 900, '1.1.1.1').better_than?(Metric.new(false, 11, 0, '9.9.9.9')), 'then preference'
    assert Metric.new(false, 10, 5, '1.1.1.1').better_than?(Metric.new(false, 10, 6, '9.9.9.9')), 'then metric'
    assert Metric.new(false, 10, 5, '10.0.0.10').better_than?(Metric.new(false, 10, 5, '10.0.0.9')),
           'then the higher address'
    assert_false SPT_MINE.better_than?(SPT_MINE)
    assert INF.infinite?
    assert_false RPT_MINE.infinite?
  end

  # ---- Figure 8, (S,G), NoInfo.

  def test_sg_ni_inferior_spt_assert_wins
    m = machine
    assert_equal [:send_assert], recv(m, SPT_BAD)
    assert_equal [:winner, ME, 187], view(m)
    assert_equal SPT_MINE, m.winner_metric
  end

  def test_sg_ni_an_rpt_assert_wins_when_i_could_assert
    m = machine
    assert_equal [:send_assert], recv(m, RPT_GOOD)
    assert_equal :winner, m.state
    assert_equal [], recv(machine, RPT_GOOD, could: false)
  end

  def test_sg_ni_data_wins_optimistically
    m = machine
    assert_equal [:send_assert], m.data_arrives(10, SPT_MINE)
    assert_equal [:winner, ME, 187], view(m)
    assert_equal [], m.data_arrives(11, SPT_MINE), 'Winner has no data event'
  end

  def test_sg_ni_acceptable_spt_assert_loses_and_sets_the_spt_bit
    m = machine
    assert_equal [:set_spt_bit], recv(m, SPT_GOOD)
    assert_equal [:loser, '10.0.0.9', 190], view(m)
    assert_equal SPT_GOOD, m.winner_metric
  end

  def test_sg_ni_acceptable_but_not_tracked_is_ignored
    m = machine
    assert_equal [], recv(m, SPT_GOOD, tracking: false)
    assert m.no_info?
  end

  def test_sg_ni_with_an_infinite_metric_nothing_is_inferior
    m = machine
    assert_equal [], recv(m, SPT_BAD, my: INF, could: false, tracking: false)
    assert m.no_info?, 'acceptable, untracked; never inferior'
    assert_equal [], recv(m, INF, my: RPT_MINE, could: false), 'nor is an infinite metric acceptable'
    assert m.no_info?
  end

  # 4.6.4: a cancel "will cause any other router that has forwarding
  # state to send its own assert": it has the RPT bit, and CouldAssert.
  def test_sg_ni_a_cancel_makes_a_forwarder_assert
    m = machine
    assert_equal [:send_assert], recv(m, INF.with(address: '10.0.0.9'))
    assert_equal :winner, m.state
  end

  # ---- Figure 9, (*,G), NoInfo.

  def test_star_ni_inferior_rpt_assert_wins_when_i_could_assert
    m = machine(:star_g)
    assert_equal [:send_assert], recv(m, RPT_BAD, my: RPT_MINE, me: RPT_MINE)
    assert_equal [:winner, ME, 187], view(m)
    assert_equal [], recv(machine(:star_g), RPT_BAD, my: RPT_MINE, could: false)
  end

  def test_star_ni_acceptable_rpt_assert_loses
    m = machine(:star_g)
    assert_equal [], recv(m, RPT_GOOD, my: RPT_MINE)
    assert_equal [:loser, '10.0.0.9', 190], view(m)
    assert_equal [], recv(machine(:star_g), RPT_GOOD, my: RPT_MINE, tracking: false)
  end

  # An AssertCancel(*,G) is not acceptable even against an infinite
  # metric of mine, whose address, zero, it would beat.
  def test_star_ni_a_cancel_is_never_acceptable
    m = machine(:star_g)
    assert_equal [], recv(m, INF.with(address: '10.0.0.9'), my: INF, could: false)
    assert m.no_info?
  end

  def test_star_ni_reads_only_rpt_asserts
    m = machine(:star_g)
    assert_equal [], recv(m, SPT_GOOD, my: RPT_MINE)
    assert m.no_info?
  end

  # ---- Winner, both figures.

  def test_w_rst_expiry_resends
    [:sg, :star_g].each do |kind|
      m = machine(kind, M::WINNER, winner: SPT_MINE, at: 187)
      assert_equal [:send_assert], m.assert_timer_expires(187)
      assert_equal [:winner, ME, 364], view(m)
    end
  end

  def test_w_inferior_assert_resends
    m = machine(:sg, M::WINNER, winner: SPT_MINE, at: 187)
    assert_equal [:send_assert], recv(m, RPT_BAD, now: 50), 'an (S,G) assert or an RPT one mentioning S'
    assert_equal [:winner, ME, 227], view(m)
  end

  def test_w_preferred_assert_loses
    m = machine(:sg, M::WINNER, winner: SPT_MINE, at: 187)
    assert_equal [], recv(m, SPT_GOOD)
    assert_equal [:loser, '10.0.0.9', 190], view(m)
  end

  def test_w_could_assert_false_cancels
    m = machine(:sg, M::WINNER, winner: SPT_MINE, at: 187)
    assert_equal [:send_cancel], m.could_assert_false(20)
    assert_equal [:no_info, nil, nil], view(m)
    assert_equal SPT_MINE.class, Metric
  end

  # ---- Loser, both figures.

  def loser(kind = :sg, winner = SPT_GOOD) = machine(kind, M::LOSER, winner: winner, at: 190)

  def test_l_preferred_assert_changes_the_winner
    m = loser(:sg, Metric.new(false, 50, 5, '10.0.0.7'))
    assert_equal [], recv(m, SPT_GOOD, now: 20)
    assert_equal [:loser, '10.0.0.9', 200], view(m)
  end

  def test_l_acceptable_assert_from_the_winner_keeps_it
    m = loser
    worse = Metric.new(false, 50, 5, '10.0.0.9')
    assert_equal [], recv(m, worse, now: 20)
    assert_equal [:loser, '10.0.0.9', 200], view(m)
    assert_equal worse, m.winner_metric, 'its metric may be worse than before'
  end

  def test_l_sg_an_acceptable_rpt_assert_from_the_winner_is_not_its_cell
    m = loser
    assert_equal [], recv(m, Metric.new(true, 1, 1, '10.0.0.9'), my: RPT_MINE, now: 20)
    assert_equal [:loser, '10.0.0.9', 190], view(m)
  end

  def test_l_star_an_acceptable_rpt_assert_from_the_winner_keeps_it
    m = loser(:star_g, RPT_GOOD)
    assert_equal [], recv(m, Metric.new(true, 50, 5, '10.0.0.9'), my: RPT_MINE, now: 20)
    assert_equal [:loser, 200], [m.state, m.at]
  end

  def test_l_inferior_assert_or_cancel_from_the_winner_forgets
    m = loser
    assert_equal [], recv(m, Metric.new(false, 200, 5, '10.0.0.9'))
    assert_equal [:no_info, nil, nil], view(m)
    m = loser
    assert_equal [], recv(m, Metric.infinite.with(address: '10.0.0.9'), my: INF, could: false)
    assert m.no_info?, 'a cancel, even with my metric infinite'
  end

  def test_l_inferior_assert_from_another_router_is_ignored
    m = loser
    assert_equal [], recv(m, SPT_BAD)
    assert_equal [:loser, '10.0.0.9', 190], view(m)
  end

  def test_l_rst_expiry_forgets
    m = loser
    assert_equal [], m.assert_timer_expires(190)
    assert_equal [:no_info, nil, nil], view(m)
  end

  def test_l_the_other_events_forget
    m = loser
    assert_equal [], m.lose_loser(20)
    assert m.no_info?
    m = machine(:sg, M::WINNER, winner: SPT_MINE, at: 187)
    assert_equal [], m.lose_loser(20), 'Winner has no such cell'
    assert_equal :winner, m.state
    assert_equal [], machine.could_assert_false(20), 'nor NoInfo'
  end

  def test_the_timer_event_stops_its_timer_in_no_info
    m = machine(:sg, M::NO_INFO, at: 5)
    assert_equal [], m.assert_timer_expires(5)
    assert_nil m.due
  end

  # ---- An unavailable metric (routescope docs/design/pim-sm.md, "An
  # unavailable field"): the yield.

  SPT_NONE = Metric.new(false, nil, nil, ME)
  RPT_NONE = Metric.new(true, 110, nil, ME)

  def test_an_unavailable_metric_loses_to_every_metric
    assert SPT_NONE.unavailable?
    assert RPT_NONE.unavailable?
    assert_false SPT_MINE.unavailable?
    assert_false INF.unavailable?
    [RPT_BAD, SPT_BAD, INF].each do |other|
      assert other.better_than?(SPT_NONE), other.to_s
      assert_false SPT_NONE.better_than?(other), other.to_s
    end
    assert_false SPT_NONE.better_than?(SPT_NONE)
    assert_equal '{0,?,?,10.0.0.1}', SPT_NONE.to_s
  end

  def test_sg_ni_an_rpt_assert_is_yielded_to
    m = machine
    assert_equal [], recv(m, RPT_BAD, my: SPT_NONE, me: SPT_NONE)
    assert_equal [M::LOSER, '10.0.0.8', 190], view(m)
  end

  def test_sg_ni_a_cancel_is_not_yielded_to
    m = machine
    assert_equal [], recv(m, INF, my: SPT_NONE, me: SPT_NONE)
    assert_equal [M::NO_INFO, nil, nil], view(m)
  end

  def test_sg_ni_an_spt_assert_is_yielded_to
    m = machine
    assert_equal [:set_spt_bit], recv(m, SPT_BAD, my: SPT_NONE, me: SPT_NONE)
    assert_equal M::LOSER, m.state
  end

  def test_star_ni_an_rpt_assert_is_yielded_to
    m = machine(:star_g)
    assert_equal [], recv(m, RPT_BAD, my: RPT_NONE, me: RPT_NONE)
    assert_equal M::LOSER, m.state
  end

  # In the yield, the winner's RPT Assert restarts Assert_Time though
  # my_assert_metric is infinite (no SPT bit since the Prune).
  def test_l_the_winners_rpt_assert_restarts_a_yield
    m = machine(:sg, M::LOSER, winner: RPT_BAD, at: 190)
    assert_equal [], recv(m, RPT_BAD, my: INF, could: false, me: SPT_NONE, now: 50)
    assert_equal [M::LOSER, '10.0.0.8', 230], view(m)
    assert_equal [], recv(m, RPT_BAD, my: INF, could: false, me: SPT_MINE, now: 60)
    assert_equal 230, m.at, '4.6.1: no restart with a metric'
  end

  def test_l_the_winners_cancel_ends_a_yield
    m = machine(:sg, M::LOSER, winner: RPT_BAD, at: 190)
    assert_equal [], recv(m, INF.with(address: '10.0.0.8'), my: INF, could: false, me: SPT_NONE)
    assert_equal M::NO_INFO, m.state
  end

  def test_withhold_leaves_winner_with_no_cancel
    m = machine(:sg, M::WINNER, winner: SPT_MINE, at: 187)
    assert_equal [], m.withhold
    assert_equal [M::NO_INFO, nil, nil], view(m)
    m = machine(:sg, M::LOSER, winner: SPT_BAD, at: 190)
    assert_equal [], m.withhold
    assert_equal M::LOSER, m.state
  end
end
