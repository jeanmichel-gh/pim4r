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
require 'pim/tree/downstream'

# Every cell of RFC 7761's Figures 2, 3 and 4, each machine alone.
class Downstream_Test < Test::Unit::TestCase
  include PIM
  D = Tree::Downstream
  R = Tree::DownstreamRpt

  # A machine in state, at time 100: ET due at 300, PPT (if any) at 103.
  def star(state)
    m = D.new
    return m if state == :no_info

    m.receive_join(0, 300)
    m.receive_prune(100, override: 3, echo: true) if state == :prune_pending
    m
  end

  def rpt(state)
    m = R.new
    return m if state == :no_info

    m.receive_prune_rpt(0, 300, override: 3)
    m.prune_pending_timer_expires(3) if %i[prune prune_tmp].include?(state)
    m.receive_join_star_g(100) if %i[prune_tmp prune_pending_tmp].include?(state)
    m
  end

  # Figures 2 and 3 are the same table: (*,G) and (S,G) share D.
  # [state, event] => [next state, actions]
  FIGURE_2 = {
    %i[no_info join] => [:join, []], %i[no_info prune] => [:no_info, []],
    %i[no_info ppt] => [:no_info, []], %i[no_info et] => [:no_info, []],
    %i[join join] => [:join, []], %i[join prune] => [:prune_pending, []],
    %i[join ppt] => [:join, []], %i[join et] => [:no_info, []],
    %i[prune_pending join] => [:join, []], %i[prune_pending prune] => [:prune_pending, []],
    %i[prune_pending ppt] => [:no_info, [:prune_echo]], %i[prune_pending et] => [:no_info, []]
  }.freeze

  def fire(m, event, now = 100)
    case event
    when :join then m.receive_join(now, 210)
    when :prune then m.receive_prune(now, override: 3, echo: true)
    when :ppt then m.prune_pending_timer_expires(now)
    when :et then m.expiry_timer_expires(now)
    end
  end

  def test_figures_2_and_3_every_cell
    FIGURE_2.each do |(state, event), (to, actions)|
      m = star(state)
      assert_equal state, m.state
      assert_equal actions, fire(m, event), "#{state} on #{event}"
      assert_equal to, m.state, "#{state} on #{event}"
    end
  end

  def test_join_starts_et_at_the_holdtime_from_no_info
    m = D.new
    m.receive_join(10, 210)
    assert_equal 220, m.expiry_at
    assert_nil m.prune_pending_at
  end

  # "set to the maximum of its current value and the HoldTime".
  def test_join_restarts_et_at_the_larger
    m = star(:join)
    m.receive_join(100, 60)
    assert_equal 300, m.expiry_at, 'the current value is larger'
    m.receive_join(100, 250)
    assert_equal 350, m.expiry_at, 'the holdtime is larger'
  end

  def test_join_in_prune_pending_cancels_ppt_without_its_expiry
    m = star(:prune_pending)
    assert_equal 103, m.prune_pending_at
    assert_equal [], m.receive_join(101, 60)
    assert_nil m.prune_pending_at
    assert_equal 300, m.expiry_at
    assert_equal [], m.prune_pending_timer_expires(103), 'no PruneEcho after a cancel'
  end

  def test_prune_starts_ppt_at_the_override_and_keeps_et
    m = star(:join)
    m.receive_prune(100, override: 3, echo: true)
    assert_equal 103, m.prune_pending_at
    assert_equal 300, m.expiry_at
    m.receive_prune(101, override: 3, echo: true)
    assert_equal 103, m.prune_pending_at, 'a second Prune leaves PPT'
  end

  def test_no_prune_echo_when_not_wanted
    m = star(:join)
    m.receive_prune(100, override: 0, echo: false)
    assert_equal [], m.prune_pending_timer_expires(100)
    assert_equal :no_info, m.state
  end

  def test_holdtime_0xffff_never_expires
    m = D.new
    m.receive_join(0, 0xffff)
    assert_equal Float::INFINITY, m.expiry_at
    assert_nil m.due
    m.receive_join(10, 60)
    assert_equal Float::INFINITY, m.expiry_at, 'the larger stays forever'
  end

  def test_due_puts_ppt_first_on_a_tie
    m = D.new
    m.receive_join(0, 103)
    m.receive_prune(100, override: 3, echo: true)
    assert_equal [103, :prune_pending_timer_expires], m.due
  end

  def test_no_info_forgets_its_timers
    m = star(:prune_pending)
    m.expiry_timer_expires(300)
    assert_nil m.expiry_at
    assert_nil m.prune_pending_at
    assert_nil m.due
  end

  # Figure 4. [state, event] => next state.
  FIGURE_4 = {
    %i[no_info join_star] => :no_info, %i[no_info join_rpt] => :no_info,
    %i[no_info prune_rpt] => :prune_pending, %i[no_info eom] => :no_info,
    %i[no_info ppt] => :no_info, %i[no_info et] => :no_info,
    %i[prune join_star] => :prune_tmp, %i[prune join_rpt] => :no_info,
    %i[prune prune_rpt] => :prune, %i[prune eom] => :prune,
    %i[prune ppt] => :prune, %i[prune et] => :no_info,
    %i[prune_pending join_star] => :prune_pending_tmp, %i[prune_pending join_rpt] => :no_info,
    %i[prune_pending prune_rpt] => :prune_pending, %i[prune_pending eom] => :prune_pending,
    %i[prune_pending ppt] => :prune, %i[prune_pending et] => :prune_pending,
    %i[prune_tmp join_star] => :prune_tmp, %i[prune_tmp join_rpt] => :prune_tmp,
    %i[prune_tmp prune_rpt] => :prune, %i[prune_tmp eom] => :no_info,
    %i[prune_pending_tmp join_star] => :prune_pending_tmp, %i[prune_pending_tmp join_rpt] => :prune_pending_tmp,
    %i[prune_pending_tmp prune_rpt] => :prune_pending, %i[prune_pending_tmp eom] => :no_info
  }.freeze

  def fire_rpt(m, event, now = 100)
    case event
    when :join_star then m.receive_join_star_g(now)
    when :join_rpt then m.receive_join_rpt(now)
    when :prune_rpt then m.receive_prune_rpt(now, 210, override: 3)
    when :eom then m.end_of_message(now)
    when :ppt then m.prune_pending_timer_expires(now)
    when :et then m.expiry_timer_expires(now)
    end
  end

  def test_figure_4_every_cell
    FIGURE_4.each do |(state, event), to|
      m = rpt(state)
      assert_equal state, m.state
      assert_equal [], fire_rpt(m, event), "#{state} on #{event}"
      assert_equal to, m.state, "#{state} on #{event}"
    end
  end

  def test_rpt_prune_from_no_info_starts_both_timers
    m = R.new
    m.receive_prune_rpt(10, 210, override: 3)
    assert_equal 220, m.expiry_at
    assert_equal 13, m.prune_pending_at
  end

  def test_rpt_prune_restarts_et_at_the_larger
    m = rpt(:prune)
    m.receive_prune_rpt(100, 60, override: 3)
    assert_equal 300, m.expiry_at
    m.receive_prune_rpt(100, 250, override: 3)
    assert_equal 350, m.expiry_at
    t = rpt(:prune_pending_tmp)
    t.receive_prune_rpt(100, 250, override: 3)
    assert_equal [:prune_pending, 350, 3], [t.state, t.expiry_at, t.prune_pending_at], 'PP\' keeps PPT'
  end

  def test_rpt_prune_in_prune_pending_changes_no_timer
    m = rpt(:prune_pending)
    m.receive_prune_rpt(1, 250, override: 3)
    assert_equal [300, 3], [m.expiry_at, m.prune_pending_at]
  end

  def test_rpt_join_and_end_of_message_cancel_the_timers
    [%i[prune join_rpt], %i[prune_pending join_rpt], %i[prune_tmp eom], %i[prune_pending_tmp eom]].each do |state, ev|
      m = rpt(state)
      fire_rpt(m, ev)
      assert_equal [nil, nil, nil], [m.expiry_at, m.prune_pending_at, m.due], "#{state} on #{ev}"
    end
  end

  def test_rpt_ppt_moves_to_prune_and_keeps_et
    m = rpt(:prune_pending)
    m.prune_pending_timer_expires(3)
    assert_equal [:prune, 300, nil], [m.state, m.expiry_at, m.prune_pending_at]
  end

  # A Holdtime shorter than the override: ET runs out in PP, where the
  # figure has no transition. It stops; PPT then moves it to P.
  def test_rpt_et_in_prune_pending_stops_and_stays
    m = R.new
    m.receive_prune_rpt(0, 1, override: 3)
    assert_equal [1, :expiry_timer_expires], m.due
    m.expiry_timer_expires(1)
    assert_equal [:prune_pending, nil], [m.state, m.expiry_at]
    assert_equal [3, :prune_pending_timer_expires], m.due
    m.prune_pending_timer_expires(3)
    assert_equal [:prune, nil], [m.state, m.due]
  end

  # Whatever the state, a timer event stops the timer it is, so Tree's
  # tick never fires one twice.
  def test_each_timer_event_stops_its_own_timer
    machines = %i[no_info join prune_pending].map { [star(_1), _1] } +
               %i[no_info prune prune_pending].map { [rpt(_1), _1] }
    machines.each do |m, state|
      m.instance_variable_set(:@prune_pending_at, 50)
      m.prune_pending_timer_expires(50)
      assert_nil m.prune_pending_at, "#{m.class} #{state}"
      m.instance_variable_set(:@expiry_at, 60) unless m.no_info?
      m.expiry_timer_expires(60)
      assert_nil m.expiry_at, "#{m.class} #{state}"
    end
  end
end
