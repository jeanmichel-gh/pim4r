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
