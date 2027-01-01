#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'stringio'
require 'net/http'
require 'json'
require 'pim/sim/server'
require_relative 'sim_io'

# The program's options, and the program itself with its sockets faked
# and no route monitor: the API answers, a neighbor starts and stops.
class SimServer_Test < Test::Unit::TestCase
  include PIM

  def run_server(argv)
    out = StringIO.new
    err = StringIO.new
    [Sim::Server.new(out, err).start(argv), out.string, err.string]
  end

  def test_version_and_help
    assert_equal [0, "#{PIM::VERSION}\n"], run_server(%w[-v]).first(2)
    status, out, = run_server(%w[-h])
    assert_equal 0, status
    assert_match(/Usage: pim4r-sim/, out)
  end

  def test_bad_options
    status, _, err = run_server(%w[--colour])
    assert_equal 1, status
    assert_match(/Usage/, err)
    assert_equal 1, run_server(%w[-f]).first
  end

  def test_a_bad_file_or_api
    status, _, err = run_server(%w[-f /nonexistent/sim.yml])
    assert_equal 1, status
    assert_match(/pim4r-sim: .*No such file/, err)
    assert_match(/write it as HOST:PORT/, run_server(%w[--api x --log /dev/null])[2])
  end

  def test_it_serves_until_stopped_and_says_goodbye
    io = SimIo.new
    stop = Thread::Queue.new
    ready = Thread::Queue.new
    status = nil
    t = Thread.new do
      status = Sim::Server.new(StringIO.new, StringIO.new)
                          .start(%w[--api 127.0.0.1:0 --log /dev/null], stop: stop, on_start: ->(h) { ready.push(h.port) },
                                                                        make_io: ->(**) { io }, make_mrib: -> { Mrib.new },
                                                                        routes: false)
    end
    port = ready.pop
    post = Net::HTTP.post(URI("http://127.0.0.1:#{port}/api/neighbor"),
                          '{"interface":"e0","address":"10.1.0.9"}', 'X-PIM4R' => 'routescope')
    assert_equal ['200', '10.1.0.9'], [post.code, JSON.parse(post.body)['address']]
    get = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/api/status"))
    assert_equal 'e0', JSON.parse(get.body).dig('neighbor', 'interface')
    stop.push(true)
    t.join(5)
    assert_equal 0, status
    goodbye = io.sent.grep(Daemon::Core::Multicast).map(&:message).grep(Hello).last
    assert_equal 0, goodbye.to_hash[:options].find { _1[:type] == :holdtime }[:value], 'a Hello with Holdtime 0'
    assert io.closed
  end
end
