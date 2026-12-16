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
require 'pim/tree/upstream'

# Every cell of RFC 7761's Figures 5, 6 and 7, each machine alone.
class Upstream_Test < Test::Unit::TestCase
  include PIM
  U = Tree::Upstream
  R = Tree::UpstreamRpt

  def joined(now = 0)
    m = U.new(period: 60)
    m.join_desired_true(now)
    m
  end

  # ---- Figures 5 and 6: NotJoined.

  def test_nj_join_desired_true_joins_sends_and_starts_jt
    m = U.new(period: 60)
    assert_equal [:send_join], m.join_desired_true(5)
    assert_equal [:joined, [65, :join_timer_expires]], [m.state, m.due]
  end

  def test_nj_join_desired_false_does_nothing
    m = U.new(period: 60)
    assert_equal [], m.join_desired_false(5)
    assert_equal [:not_joined, nil], [m.state, m.due]
    assert m.no_info?
  end

  def test_nj_ignores_the_joined_events
    m = U.new(period: 60)
    %i[see_join see_prune see_prune_rpt see_prune_star rpf_changes_due_to_assert genid_changes].each do |e|
      assert_equal [], m.public_send(e, 5, 1)
    end
    assert_equal [], m.rpf_changes_not_due_to_assert(5)
    assert_equal [:not_joined, nil], [m.state, m.due]
  end

  # ---- Joined.

  def test_j_join_desired_true_does_nothing
    m = joined
    assert_equal [], m.join_desired_true(5)
    assert_equal 60, m.join_at
  end

  def test_j_join_desired_false_prunes_cancels_jt_and_clears_the_spt_bit
    m = joined
    m.spt_bit = true
    assert_equal [:send_prune], m.join_desired_false(5)
    assert_equal [:not_joined, nil, false], [m.state, m.due, m.spt_bit]
  end

  def test_j_timer_expires_sends_join_and_restarts_jt
    m = joined
    assert_equal [:send_join], m.join_timer_expires(60)
    assert_equal [:joined, 120], [m.state, m.join_at]
  end

  def test_j_see_join_increases_jt_to_t_joinsuppress
    m = joined
    m.see_join(10, 75)
    assert_equal 85, m.join_at, 'JT was 60, less than 10 + 75'
    m.see_join(20, 30)
    assert_equal 85, m.join_at, 'JT later than 20 + 30 is left'
  end

  def test_j_prunes_asserts_and_genids_decrease_jt_to_t_override
    %i[see_prune see_prune_rpt see_prune_star rpf_changes_due_to_assert genid_changes].each do |e|
      m = joined
      m.public_send(e, 10, 2)
      assert_equal 12, m.join_at, e
      m.public_send(e, 11, 2)
      assert_equal 12, m.join_at, "#{e}: JT sooner than 11 + 2 is left"
      assert_equal :joined, m.state
    end
  end

  def test_j_rpf_change_not_due_to_an_assert_moves_the_join
    m = joined
    assert_equal %i[send_join send_prune_old], m.rpf_changes_not_due_to_assert(30)
    assert_equal [:joined, 90], [m.state, m.join_at]
  end

  def test_the_timer_event_stops_its_timer_when_not_joined
    m = U.new(period: 60)
    m.instance_variable_set(:@join_at, 5)
    assert_equal [], m.join_timer_expires(5)
    assert_nil m.due
  end

  # ---- Figure 7.

  def test_nj_prune_desired_true_prunes_without_a_message
    m = R.new
    assert_equal [], m.prune_desired_true(0)
    assert_equal :pruned, m.state
  end

  def test_nj_inherited_olist_non_null_is_not_pruned
    m = R.new
    assert_equal [], m.inherited_olist_rpt_non_null(0)
    assert_equal :not_pruned, m.state
  end

  def test_nj_ignores_the_others
    m = R.new
    assert_equal [], m.prune_desired_false(0)
    assert_equal [], m.rpt_join_desired_false(0)
    assert_equal [], m.see_prune_rpt(0, 1)
    assert_equal [], m.see_prune_sg(0, 1)
    assert_equal [], m.rpf_rpt_changes_to_rpf_star(0, 1)
    assert_equal [], m.see_join_rpt(0)
    assert_equal [:rpt_not_joined, nil], [m.state, m.due]
  end

  def test_p_prune_desired_false_joins
    m = R.new(R::PRUNED)
    assert_equal [:send_join_rpt], m.prune_desired_false(0)
    assert_equal :not_pruned, m.state
  end

  def test_p_rpt_join_desired_false_is_not_joined
    m = R.new(R::PRUNED)
    assert_equal [], m.rpt_join_desired_false(0)
    assert_equal :rpt_not_joined, m.state
  end

  def test_p_ignores_the_others
    m = R.new(R::PRUNED)
    assert_equal [], m.prune_desired_true(0)
    assert_equal [], m.inherited_olist_rpt_non_null(0)
    assert_equal [], m.see_prune_rpt(0, 1)
    assert_equal [], m.see_prune_sg(0, 1)
    assert_equal [], m.rpf_rpt_changes_to_rpf_star(0, 1)
    assert_equal [:pruned, nil], [m.state, m.due]
  end

  def test_np_prune_desired_true_prunes_and_cancels_ot
    m = R.new(R::NOT_PRUNED)
    m.see_prune_rpt(0, 2)
    assert_equal [:send_prune_rpt], m.prune_desired_true(1)
    assert_equal [:pruned, nil], [m.state, m.due]
  end

  def test_np_rpt_join_desired_false_cancels_ot
    m = R.new(R::NOT_PRUNED)
    m.see_prune_rpt(0, 2)
    assert_equal [], m.rpt_join_desired_false(1)
    assert_equal [:rpt_not_joined, nil], [m.state, m.due]
  end

  def test_np_override_timer_expires_joins_and_leaves_ot_unset
    m = R.new(R::NOT_PRUNED)
    m.see_prune_rpt(0, 2)
    assert_equal [2, :override_timer_expires], m.due
    assert_equal [:send_join_rpt], m.override_timer_expires(2)
    assert_equal [:not_pruned, nil], [m.state, m.due]
  end

  def test_np_prunes_and_the_rpf_change_set_ot_to_the_sooner
    %i[see_prune_rpt see_prune_sg rpf_rpt_changes_to_rpf_star].each do |e|
      m = R.new(R::NOT_PRUNED)
      m.public_send(e, 0, 2)
      assert_equal 2, m.override_at, "#{e}: min(not-running, t_override)"
      m.public_send(e, 1, 2)
      assert_equal 2, m.override_at, "#{e}: a later one is left"
      m.public_send(e, 1, 0.5)
      assert_equal 1.5, m.override_at, "#{e}: a sooner one is taken"
    end
  end

  def test_np_see_join_rpt_cancels_ot
    m = R.new(R::NOT_PRUNED)
    m.see_prune_sg(0, 2)
    assert_equal [], m.see_join_rpt(1)
    assert_equal [:not_pruned, nil], [m.state, m.due]
  end

  def test_np_ignores_prune_desired_false_and_olist_non_null
    m = R.new(R::NOT_PRUNED)
    assert_equal [], m.prune_desired_false(0)
    assert_equal [], m.inherited_olist_rpt_non_null(0)
    assert_equal :not_pruned, m.state
  end

  def test_the_override_timer_outside_np_sends_nothing
    m = R.new(R::NOT_PRUNED)
    m.see_prune_rpt(0, 2)
    m.instance_variable_set(:@state, R::PRUNED)
    assert_equal [], m.override_timer_expires(2)
    assert_nil m.due
  end
end
