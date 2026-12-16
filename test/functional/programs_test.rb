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
require 'json'
require 'socket'
require 'stringio'
require 'pim4r'
require 'pim/runtime/clock'
require 'pim/daemon/runner'
require 'pim/daemon/api'
require 'pim/daemon/client'
require 'pim/daemon/cli'

# pim4rd's API on its socket, with the Runner's thread started: calls
# over the socket, pim4r-cli, the event stream, and a bad line. No root:
# the sockets to neighbors are a fake.
class Programs_Test < Test::Unit::TestCase
  include PIM

  class Io
    attr_reader :acted

    def initialize = @acted = Queue.new
    def act(actions) = actions.each { @acted << _1 }
  end

  B = '10.0.12.2'

  def setup
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1' } })
    mrib = Mrib.new
    mrib.add('10.0.12.0/24', interface: 'eth1', pref: 0, metric: 0)
    @core = Daemon::Core.new(config: config, clock: Runtime::MonotonicClock.new, mrib: mrib, producers: Producers.new({}))
    @io = Io.new
    @runner = Daemon::Runner.new(core: @core, io: @io)
    @path = "\0pim4rd-functional-#{Process.pid}-#{rand(1 << 30)}"
    @api = Daemon::Api.new(@runner, path: @path, keepalive: 0.3).start
    @runner.on_loop(&:start)
    @runner.start
    @client = Daemon::Client.new(@path.sub("\0", '@'))
  end

  def teardown
    @client.close
    @api.stop
    @runner.stop
  end

  # B's Hello as it comes off the wire.
  def hello_from_b
    payload = Hello.new(options: [{ type: :holdtime, value: 105 }]).encode
    [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
      IPAddr.new(B).hton << IPAddr.new('224.0.0.13').hton << payload
  end

  def test_a_call_over_the_socket
    r = @client.call('api.info')
    assert_include r['methods'], 'show.mroutes'
    assert_equal '10.0.12.1', @client.call('show.configuration').dig('interfaces', 'eth1', 'address')
    assert_raise_message(/unknown method/) { @client.call('show.nothing') }
  end

  def test_pim4r_cli_on_the_socket
    out = StringIO.new
    status = Daemon::CLI.new(out, StringIO.new).start(['-s', @path.sub("\0", '@'), 'show.interfaces'])
    assert_equal 0, status
    assert_equal 'eth1', JSON.parse(out.string).first['name']
  end

  # The stream: what is kept since a sequence, then each new event, then
  # a keepalive when quiet.
  def test_the_event_stream
    seen = []
    @client.stream('events.subscribe', 'since' => 0) do |line|
      seen << line
      @runner.push([:packet, 'eth1', hello_from_b]) if seen.size == 1
      !(line.key?('keepalive') && seen.any? { _1.dig('event', 'kind') == 'neighbor' })
    end
    assert_equal({ 'replayed' => 0, 'kinds' => nil }, seen.first['result'].slice('replayed', 'kinds'))
    neighbor = seen.find { _1.dig('event', 'kind') == 'neighbor' }['event']
    assert_equal ['eth1: neighbor 10.0.12.2 up', B], neighbor.values_at('message', 'peer')
    assert seen.last.key?('keepalive')
    assert_equal [B], @client.call('show.neighbors').map { _1['address'] }
  end

  def test_a_bad_line_does_not_take_it_down
    s = UNIXSocket.new(@path)
    s.write("not json\n")
    assert_match(/bad JSON/, JSON.parse(s.gets)['error'])
    s.write("[1]\n")
    assert_match(/a request is a JSON object/, JSON.parse(s.gets)['error'])
    s.close
    assert @client.call('api.info')
  end
end
