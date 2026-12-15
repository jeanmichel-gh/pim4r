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
require 'stringio'
require 'pim/logging'

class Logging_Test < Test::Unit::TestCase
  def test_lines_from_the_level_up
    out = StringIO.new
    log = PIM::Logging.to_io(out, level: :info, clock: PIM::Runtime::ManualClock.new)
    log.call(:debug, 'hidden')
    log.call(:warn, 'shown')
    assert_match(/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z WARN shown\n\z/, out.string)
  end

  def test_an_unknown_level
    assert_raise(ArgumentError) { PIM::Logging.to_io(StringIO.new, level: :loud) }
  end

  def test_null
    assert_nil PIM::Logging.null.call(:error, 'x')
  end
end
