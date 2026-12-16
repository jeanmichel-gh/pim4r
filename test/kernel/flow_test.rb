#!/usr/bin/env ruby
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

require 'test/unit'
require 'json'
require 'open3'
require_relative '../support/netns'

# pim4r-flow between namespaces (pim/flow.rb; routescope
# docs/design/pim-views.md, "Delivery per receiver"). One segment, a
# bridge, with a sender and two hosts:
#
#   snd --sb--+-- br --+--b1-- one      listens to G, and to G2 on the same port
#                      +--b2-- two      listens to nothing
#
# - each datagram reaches the listener of G, once, in order, and none
#   reaches the listener of G2 on the same host and port: a listener
#   takes its own group alone;
# - a listener given --run counts that run alone;
# - --idle ends a listener once the flow stops, and TERM ends one with
#   its count, which is how routescope stops a listener after a step.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/flow_test.rb
class KernelFlow_Test < Test::Unit::TestCase
  G = '239.7.7.7'
  G2 = '239.7.7.8'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('fl')
    %i[snd one two br].each { @net.add(_1) }
    @net.run(:br, 'ip link add br0 type bridge mcast_snooping 0')
    @net.run(:br, 'ip link set br0 up')
    { snd: ['sb', '10.7.0.1'], one: ['b1', '10.7.0.2'], two: ['b2', '10.7.0.3'] }.each do |ns, (port, address)|
      system("ip link add eth0 netns #{@net.name(ns)} type veth peer name #{port} netns #{@net.name(:br)}") or raise 'veth'
      @net.run(ns, "ip addr add #{address}/24 dev eth0")
      @net.run(ns, 'ip link set eth0 up')
      @net.run(:br, "ip link set #{port} master br0")
      @net.run(:br, "ip link set #{port} up")
    end
  end

  def teardown = @net&.stop

  # A listener in ns, started and ready: its stdout and its wait thread.
  def listener(ns, *args)
    cmd = ['ip', 'netns', 'exec', @net.name(ns), RbConfig.ruby, '-I', Netns::ROOT, "#{Netns::ROOT}/exe/pim4r-flow",
           'listen', '-i', 'eth0', *args]
    stdin, out, wait = Open3.popen2(*cmd)
    stdin.close
    ready = JSON.parse(out.gets)
    assert_equal({ 'port' => 5000, 'interface' => 'eth0' }, ready['listen'].slice('port', 'interface'))
    [out, wait]
  end

  def got(out, wait)
    line = out.gets or flunk('the listener printed no count')
    wait.value
    JSON.parse(line).fetch('got')
  end

  def send_flow(*args)
    out = @net.run(:snd, "#{RbConfig.ruby} -I #{Netns::ROOT} #{Netns::ROOT}/exe/pim4r-flow send -g #{G} -i eth0 #{args.join(' ')}")
    out.lines.map { JSON.parse(_1) }
  end

  def test_the_joined_host_gets_each_datagram_once
    one = listener(:one, '-g', G, '--seconds', '10', '--idle', '1')
    two = listener(:one, '-g', G2, '--seconds', '3')
    lines = send_flow('-c', '20', '--interval', '0.01', '--run', 'ab12')
    assert_equal({ 'count' => 20 }, lines[1]['sent'].slice('count'))
    assert_equal 'ab12', lines[0]['send']['run']
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    a = got(*one)
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t, :<, 3, '--idle 1 ended it, not --seconds 10'
    assert_equal (1..20).to_a, a['seqs']
    assert_equal [20, []], a.values_at('count', 'duplicates')
    assert_operator a['last_at'], :>=, a['first_at']
    b = got(*two)
    assert_equal [], b['seqs'], 'the listener of G2 on the same host and port'
  end

  def test_a_run_counts_its_own
    one = listener(:one, '-g', G, '--run', 'cafe', '--seconds', '10', '--idle', '1')
    send_flow('-c', '5', '--interval', '0.01', '--run', 'beef')
    send_flow('-c', '3', '--interval', '0.01', '--run', 'cafe')
    assert_equal [1, 2, 3], got(*one)['seqs']
  end

  def test_term_ends_a_listener_with_its_count
    out, wait = listener(:one, '-g', G, '--seconds', '60')
    send_flow('-c', '4', '--interval', '0.01')
    sleep 0.3
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    Process.kill('TERM', wait.pid)
    a = got(out, wait)
    assert_equal [1, 2, 3, 4], a['seqs']
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t, :<, 2, 'within its 0.2 s poll'
  end
end
