#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'pim/runtime/clock'

class Clock_Test < Test::Unit::TestCase
  include PIM::Runtime

  def test_the_manual_clock_moves_only_when_told
    c = ManualClock.new
    assert_equal 0.0, c.now
    c.advance(1.5)
    assert_equal 1.5, c.now
    c.set(10)
    assert_equal 10.0, c.now
    assert_equal ManualClock::WALL_START + 10, c.wall
  end

  def test_a_monotonic_clock_cannot_go_back
    c = ManualClock.new(5)
    assert_raise(ArgumentError) { c.advance(-1) }
    assert_raise(ArgumentError) { c.set(4) }
  end

  def test_the_monotonic_clock_does_not_go_back
    c = MonotonicClock.new
    a = c.now
    assert_operator c.now, :>=, a
    assert_kind_of Time, c.wall
  end
end
