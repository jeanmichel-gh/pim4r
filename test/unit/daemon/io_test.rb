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
require 'pim/daemon/io'

# Io with sockets that are fakes: what it sends where, a send that fails
# logged, and what its readers push. The real sockets are
# test/interop/daemon_test.rb's.
class DaemonIo_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  class FakeSocket
    attr_reader :sent

    def initialize(fail: nil)
      @sent = []
      @fail = fail
      @in = Queue.new
    end

    def send(data, flags, to)
      raise @fail if @fail

      @sent << [data, flags, Addrinfo.new(to).ip_address]
    end

    def sendmsg(data, flags, to, *controls)
      @sent << [data, flags, Addrinfo.new(to).ip_address, controls.map { _1.ip_pktinfo[0].ip_address }]
    end

    def put(data) = @in << data
    def recv(_n) = @in.pop || raise(IOError, 'closed')
    def close = @in.close
    def closed? = @in.closed?
  end

  def setup
    @pushed = Queue.new
    @logged = []
    @eth1 = FakeSocket.new
    @eth2 = FakeSocket.new(fail: Errno::ENETDOWN)
    @unicast = FakeSocket.new
    @io = Io.new(interfaces: { 'eth1' => '10.0.12.1', 'eth2' => '10.0.98.1' }, push: ->(x) { @pushed << x },
                 logger: ->(l, m) { @logged << [l, m] }, sockets: { 'eth1' => @eth1, 'eth2' => @eth2 },
                 unicast: @unicast).start
  end

  def teardown = @io.close

  def test_a_multicast_goes_on_its_interfaces_socket
    hello = Hello.new(options: [{ type: :holdtime, value: 105 }])
    @io.act([Core::Multicast.new('eth1', hello, '10.0.12.1')])
    assert_equal [[hello.encode, 0, '224.0.0.13']], @eth1.sent
  end

  # A Register-Stop from the RP's address: IP_PKTINFO names it.
  def test_a_unicast_goes_from_its_source
    stop = RegisterStop.new(group: '239.1.1.1', source: '10.0.99.50')
    @io.act([Tree::Unicast.new(stop, '10.0.12.2', '10.255.0.1')])
    assert_equal [[stop.encode, 0, '10.0.12.2', ['10.255.0.1']]], @unicast.sent
  end

  def test_a_send_that_fails_is_logged_and_the_next_goes
    hello = Hello.new(options: [{ type: :holdtime, value: 105 }])
    @io.act([Core::Multicast.new('eth2', hello, '10.0.98.1'), Core::Multicast.new('eth1', hello, '10.0.12.1'),
             Core::Multicast.new('eth9', hello, '10.0.9.1')])
    assert_equal 1, @eth1.sent.size
    assert_equal [:warn, :warn], @logged.map(&:first)
    assert_match(/send .* on eth2 .*: not sent: .*Network is down/, @logged[0][1])
    assert_match(/on eth9 .*: not sent/, @logged[1][1])
  end

  # What an interface's socket reads is pushed with its name; the
  # unicast socket's copies are not.
  def test_the_readers_push_what_came
    @unicast.put('copy')
    @eth1.put('packet')
    assert_equal [:packet, 'eth1', 'packet'], @pushed.pop(timeout: 2)
    assert @pushed.empty?
  end
end
