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
require 'pim4r'
require 'pim/runtime/clock'
require 'pim/daemon/runner'

# The Runner's loop with a fake Core: a job that raises is logged and the
# loop goes on, a burst of route changes is one refresh, upcalls come
# before packets, and stop sends the Hellos with Holdtime 0 first.
class DaemonRunner_Test < Test::Unit::TestCase
  include PIM::Daemon

  class FakeCore
    attr_reader :clock, :calls

    def initialize
      @clock = PIM::Runtime::MonotonicClock.new
      @calls = Queue.new
    end

    def next_due = nil
    def tick = []
    def stop = (@calls << :stop) && [:bye]
    def routes_changed = (@calls << :routes) && [:refresh]

    def upcall(*args) = (@calls << [:upcall, *args]) && []

    def receive(interface, packet)
      raise ArgumentError, 'bad' if packet == 'bad'

      @calls << [interface, packet]
      [:sent]
    end
  end

  class Io
    attr_reader :acted

    def initialize = @acted = Queue.new
    def act(actions) = actions.each { @acted << _1 }
  end

  def setup
    @core = FakeCore.new
    @io = Io.new
    @logged = Queue.new
    @runner = Runner.new(core: @core, io: @io, logger: ->(l, m) { @logged << [l, m] }).start
  end

  def teardown = @runner.stop

  def test_on_loop_answers_or_raises
    assert_equal @core, @runner.on_loop { _1 }
    assert_raise(KeyError) { @runner.on_loop { raise KeyError, 'x' } }
    assert @runner.running?
  end

  def test_a_packet_is_received_and_answered
    @runner.push([:packet, 'eth1', 'ok'])
    assert_equal ['eth1', 'ok'], @core.calls.pop(timeout: 2)
    assert_equal :sent, @io.acted.pop(timeout: 2)
  end

  def test_a_job_that_raises_leaves_the_loop_running
    @runner.push([:packet, 'eth1', 'bad'])
    assert_equal [:error, 'a packet on eth1: ArgumentError: bad'], @logged.pop(timeout: 2)
    @runner.push([:packet, 'eth1', 'ok'])
    assert_equal ['eth1', 'ok'], @core.calls.pop(timeout: 2)
  end

  # Five route changes queued while the loop is busy are one refresh.
  def test_a_burst_of_route_changes_is_one_refresh
    @runner.on_loop { 5.times { @runner.push([:routes]) } }
    assert_equal :routes, @core.calls.pop(timeout: 2)
    assert_equal :refresh, @io.acted.pop(timeout: 2)
    @runner.on_loop { nil }
    assert @core.calls.empty?, 'one refresh only'
  end

  # The kernel's order: an upcall waiting is handled before a packet,
  # though it came to the queue after it. A Register before the native
  # packet it copies would be forwarded at the RP (docs/kernel.md).
  def test_an_upcall_waiting_comes_before_a_packet
    @runner.on_loop do
      @runner.push([:packet, 'eth1', 'register'])
      @runner.push([:upcall, :wrvifwhole, 'eth0', '10.1.0.2', '239.1.1.1', 'native'])
    end
    assert_equal [:upcall, :wrvifwhole, 'eth0', '10.1.0.2', '239.1.1.1', 'native'], @core.calls.pop(timeout: 2)
    assert_equal %w[eth1 register], @core.calls.pop(timeout: 2)
  end

  # Before a packet the kernel pushes the upcalls it holds, and they
  # come first.
  def test_the_kernel_is_drained_before_a_packet
    @runner.stop
    @core.calls.clear
    runner = nil
    drained = 0
    drain = lambda do
      drained += 1
      runner.push([:upcall, :wrvifwhole, 'eth0', '10.1.0.2', '239.1.1.1', 'native']) if drained == 1
    end
    runner = @runner = Runner.new(core: @core, io: @io, drain: drain).start
    runner.push([:packet, 'eth1', 'register'])
    assert_equal :upcall, @core.calls.pop(timeout: 2)&.first
    assert_equal %w[eth1 register], @core.calls.pop(timeout: 2)
    assert_equal 1, drained
  end

  def test_stop_sends_the_goodbye_first
    @runner.stop
    assert_equal [:stop, :bye], [@core.calls.pop(timeout: 2), @io.acted.pop(timeout: 2)]
    refute @runner.running?
  end
end
