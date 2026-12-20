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
require 'tmpdir'
require 'socket'
require 'pim4r'
require 'pim/daemon/server'

# What pim4rd refuses before it reads a packet: no root needed. Starting
# for real is test/interop/daemon_test.rb.
class DaemonServer_Test < Test::Unit::TestCase
  include PIM::Daemon

  def run_server(argv, file: "interfaces: { eth1: { address: 10.0.12.1 } }\n")
    out = StringIO.new
    err = StringIO.new
    Dir.mktmpdir do |d|
      argv = argv.map { _1.sub('FILE', "#{d}/r.yml") }
      File.write("#{d}/r.yml", file)
      status = Server.new(out, err).start(argv, {}, stop: Queue.new.tap { _1 << :stop })
      return [status, out.string, err.string]
    end
  end

  # What the kernel's reader pushes before the Runner exists is kept,
  # and given to it in order once it does; then each item goes straight
  # on. Before, the reader's push called a nil runner and its thread
  # died, so pim4rd ran on without IGMP or upcalls.
  def test_the_handoff_keeps_what_comes_before_the_runner
    handoff = PIM::Daemon::Server::Handoff.new
    handoff.push([:igmp, 'eth2', 'a'])
    handoff.push([:upcall, :nocache])
    got = []
    runner = Object.new
    runner.define_singleton_method(:push) { |item| got << item }
    handoff.to(runner)
    handoff.push([:igmp, 'eth2', 'b'])
    assert_equal [[:igmp, 'eth2', 'a'], [:upcall, :nocache], [:igmp, 'eth2', 'b']], got
  end

  # IGMP's prefixes, from the kernel's addresses with their netmasks:
  # each IPv4 one of the interface, none for an interface without.
  def test_igmp_subnets_from_the_kernel
    a = Struct.new(:name, :addr, :netmask)
    ifaddrs = [a.new('eth2', Addrinfo.ip('10.0.98.1'), Addrinfo.ip('255.255.255.0')),
               a.new('eth2', Addrinfo.ip('10.0.97.130'), Addrinfo.ip('255.255.255.128')),
               a.new('eth2', Addrinfo.ip('fe80::1'), Addrinfo.ip('ffff:ffff:ffff:ffff::')),
               a.new('eth3', nil, nil)]
    assert_equal({ 'eth2' => ['10.0.98.0/24', '10.0.97.128/25'], 'eth3' => [] },
                 PIM::Daemon::Server.subnets(%w[eth2 eth3], ifaddrs))
  end

  def test_help_version_and_a_file_needed
    assert_equal 0, run_server(%w[-h])[0]
    assert_equal [0, "#{PIM::VERSION}\n"], run_server(%w[-v])[0, 2]
    status, _, err = run_server([])
    assert_equal 1, status
    assert_match(/Usage: pim4rd -f FILE/, err)
    assert_equal 1, run_server(%w[-f FILE --nothing])[0]
  end

  def test_a_bad_file
    status, _, err = run_server(%w[-f /nonexistent/r.yml])
    assert_equal 1, status
    assert_match(/pim4rd: No such file/, err)
    status, _, err = run_server(%w[-f FILE], file: "interfaces: { eth1: { address: 10.0.12.1, mtu: 1 } }\n")
    assert_equal [1, "pim4rd: unknown interface eth1 key mtu\n"], [status, err]
  end

  # One pim4rd per network namespace.
  def test_the_namespace_lock_held
    held = UNIXServer.new(Server::LOCK)
    status, _, err = run_server(%w[-f FILE])
    assert_equal 1, status
    assert_match(/another pim4rd runs in this network namespace/, err)
  ensure
    held&.close
  end

  # Without root the multicast routing socket, the first, is refused:
  # pim4rd says which, and lets go of the lock and the API's socket.
  def test_without_root_the_socket_is_refused
    omit 'as root the sockets open' if Process.uid.zero?
    status, _, err = run_server(%w[-f FILE -s @pim4rd-unit-server])
    assert_equal 1, status
    assert_match(/pim4rd: .*multicast routing: Operation not permitted/, err)
    assert_nothing_raised { UNIXServer.new(Server::LOCK).close }
    assert_nothing_raised { UNIXServer.new("\0pim4rd-unit-server").close }
  end

  # Lost route messages (ENOBUFS) mean the routes are read again; any
  # other error ends the watch with a log line, not silently.
  def test_the_route_watch_reads_again_after_lost_messages
    pushed = Queue.new
    runner = Object.new
    runner.define_singleton_method(:push) { pushed << _1 }
    logged = []
    answers = [-> { raise Errno::ENOBUFS }, -> { [:route] }, -> { [] }, -> { raise Errno::EBADF }]
    monitor = Object.new
    monitor.define_singleton_method(:read) { answers.shift.call }
    monitor.define_singleton_method(:io) { StringIO.new }
    Server.new(StringIO.new, StringIO.new).send(:watch_routes, runner, monitor, ->(l, m) { logged << [l, m] }).join(5)
    assert_equal [[:routes], [:routes]], [pushed.pop, pushed.pop]
    assert pushed.empty?, 'a message of no kind pim4rd reads asks for nothing'
    assert_equal %i[warn error], logged.map(&:first)
    assert_match(/ENOBUFS|No buffer space/, logged[0][1])
    assert_match(/route messages stopped/, logged[1][1])
  end
end
