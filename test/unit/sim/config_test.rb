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
require 'tempfile'
require 'pim/sim/config'

class SimConfig_Test < Test::Unit::TestCase
  include PIM

  def test_the_api_and_its_default
    assert_equal '127.0.0.1:8080', Sim::Config.new.api
    assert_equal '0.0.0.0:9', Sim::Config.new('api' => '0.0.0.0:9').api
  end

  def test_pim4rd_keys_are_refused_by_name
    e = assert_raise(Sim::Config::Error) { Sim::Config.new('interfaces' => {}, 'static_rps' => []) }
    assert_match(/interfaces, static_rps: that is pim4rd's file/, e.message)
  end

  def test_unknown_keys_and_bad_files
    assert_raise_message(/unknown key colour/) { Sim::Config.new('colour' => 1) }
    assert_raise_message(/not a YAML mapping/) { Sim::Config.new([1]) }
    Tempfile.create(['sim', '.yml']) do |f|
      f.write("api: 9090\n")
      f.flush
      assert_equal '9090', Sim::Config.load(f.path).api
      f.write(": :\n")
      f.flush
      assert_raise(Sim::Config::Error) { Sim::Config.load(f.path) }
    end
    assert_raise(Sim::Config::Error) { Sim::Config.load('/nonexistent/sim.yml') }
  end
end
