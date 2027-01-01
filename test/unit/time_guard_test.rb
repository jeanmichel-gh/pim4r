#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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
