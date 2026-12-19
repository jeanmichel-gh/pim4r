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

# Protocol code, PIM's and IGMP's, never reads the system clock and
# never sleeps (CLAUDE.md, "Time and execution"). Only
# pim/runtime/clock.rb may.
class TimeGuard_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  ALLOWED = ['pim/runtime/clock.rb'].freeze

  def test_no_clock_or_sleep_in_the_library
    files = Dir.chdir(ROOT) { Dir['pim/**/*.rb'] + Dir['igmp/**/*.rb'] } - ALLOWED
    assert_operator files.size, :>=, 10
    assert_operator files.grep(%r{\Aigmp/}).size, :>=, 10
    offenders = files.flat_map do |f|
      File.readlines(File.join(ROOT, f)).each_with_index.filter_map do |line, i|
        code = line.sub(/#.*/, '')
        "#{f}:#{i + 1}: #{line.strip}" if code.match?(/\bTime\.now\b|Process\.clock_gettime|(?<![.\w])sleep\b/)
      end
    end
    assert_empty offenders
  end
end
