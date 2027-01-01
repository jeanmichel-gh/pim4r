#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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
