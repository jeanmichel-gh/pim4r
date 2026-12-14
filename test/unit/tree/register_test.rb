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
require 'pim/tree/register'

# Every cell of RFC 7761's Figure 1, the Register machine alone, and
# the Keepalive Timer.
class RegisterMachine_Test < Test::Unit::TestCase
  include PIM
  M = Tree::RegisterMachine

  def machine(state = M::NO_INFO, stop_at: nil)
    m = M.new(probe: 5)
    m.instance_variable_set(:@state, state)
    m.instance_variable_set(:@stop_at, stop_at)
    m
  end

  # ---- NoInfo.

  def test_ni_could_register_true_joins_and_adds_the_tunnel
    m = machine
    assert_equal [:add_tunnel], m.could_register_true(0)
    assert_equal [:join, nil], [m.state, m.due]
  end

  def test_ni_ignores_the_others
    m = machine
    assert_equal [], m.could_register_false(0)
    assert_equal [], m.register_stop_received(0, 55)
    assert_equal [], m.rp_changed(0)
    assert_equal [:no_info, nil], [m.state, m.due]
    assert m.no_info?
  end

  # ---- Join.

  def test_j_could_register_false_removes_the_tunnel
    m = machine(M::JOIN)
    assert_equal [:remove_tunnel], m.could_register_false(0)
    assert_equal :no_info, m.state
  end

  def test_j_register_stop_prunes_removes_the_tunnel_and_sets_rst
    m = machine(M::JOIN)
    assert_equal [:remove_tunnel], m.register_stop_received(10, 55)
    assert_equal [:prune, [65, :register_stop_timer_expires]], [m.state, m.due]
  end

  def test_j_rp_changed_updates_the_tunnel
    m = machine(M::JOIN)
    assert_equal [:update_tunnel], m.rp_changed(0)
    assert_equal :join, m.state
  end

  def test_j_ignores_could_register_true
    m = machine(M::JOIN)
    assert_equal [], m.could_register_true(0)
    assert_equal :join, m.state
  end

  # ---- Join-Pending.

  def test_jp_rst_expires_joins_and_adds_the_tunnel
    m = machine(M::JOIN_PENDING, stop_at: 5)
    assert_equal [:add_tunnel], m.register_stop_timer_expires(5)
    assert_equal [:join, nil], [m.state, m.due]
  end

  def test_jp_could_register_false_is_no_info_and_cancels_rst
    m = machine(M::JOIN_PENDING, stop_at: 5)
    assert_equal [], m.could_register_false(1)
    assert_equal [:no_info, nil], [m.state, m.due]
  end

  def test_jp_register_stop_prunes_and_sets_rst
    m = machine(M::JOIN_PENDING, stop_at: 5)
    assert_equal [], m.register_stop_received(3, 55)
    assert_equal [:prune, 58], [m.state, m.stop_at]
  end

  def test_jp_rp_changed_joins_adds_the_tunnel_and_cancels_rst
    m = machine(M::JOIN_PENDING, stop_at: 5)
    assert_equal [:add_tunnel], m.rp_changed(1)
    assert_equal [:join, nil], [m.state, m.due]
  end

  def test_jp_ignores_could_register_true
    m = machine(M::JOIN_PENDING, stop_at: 5)
    assert_equal [], m.could_register_true(1)
    assert_equal [:join_pending, 5], [m.state, m.stop_at]
  end

  # ---- Prune.

  def test_p_rst_expires_is_join_pending_sends_a_null_register_and_probes
    m = machine(M::PRUNE, stop_at: 55)
    assert_equal [:send_null_register], m.register_stop_timer_expires(55)
    assert_equal [:join_pending, 60], [m.state, m.stop_at]
  end

  def test_p_could_register_false_is_no_info
    m = machine(M::PRUNE, stop_at: 55)
    assert_equal [], m.could_register_false(1)
    assert_equal [:no_info, nil], [m.state, m.due]
  end

  def test_p_rp_changed_joins_adds_the_tunnel_and_cancels_rst
    m = machine(M::PRUNE, stop_at: 55)
    assert_equal [:add_tunnel], m.rp_changed(1)
    assert_equal [:join, nil], [m.state, m.due]
  end

  def test_p_ignores_could_register_true_and_register_stop
    m = machine(M::PRUNE, stop_at: 55)
    assert_equal [], m.could_register_true(1)
    assert_equal [], m.register_stop_received(1, 80)
    assert_equal [:prune, 55], [m.state, m.stop_at]
  end

  def test_the_timer_event_stops_its_timer_in_any_state
    [M::NO_INFO, M::JOIN].each do |state|
      m = machine(state, stop_at: 5)
      assert_equal [], m.register_stop_timer_expires(5)
      assert_nil m.due
    end
  end

  # ---- The Keepalive Timer.

  def test_keepalive
    k = Tree::Keepalive.new(nil)
    assert_equal [:stopped, nil], [k.state, k.due]
    k.set(10, 210)
    assert_equal [:running, [220, :keepalive_timer_expires]], [k.state, k.due]
    k.set(20, 210)
    assert_equal 230, k.at, 'restarted'
    assert_equal [], k.keepalive_timer_expires(230)
    assert k.no_info?
  end
end
