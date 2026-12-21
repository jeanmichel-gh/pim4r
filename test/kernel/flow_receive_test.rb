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
require 'socket'
require 'tmpdir'
require_relative '../support/netns'

# pim4r-flow receive between namespaces (pim/flow/receive.rb; routescope
# docs/design/igmp-views.md, "One receiver per node"). Two segments, two
# bridges, a sender on each, and a host with the receiver on both:
#
#   snd --sb--+-- br0 --+--b1-- eth0 one      pim4r-flow receive
#   10.7.0.1 (S1), 10.7.0.4 (S2)  10.7.0.2
#   snd2 --sc--+-- br1 --+--b2-- eth1 one
#   10.8.0.1                       10.8.0.2
#
# - a membership counts its own interface's datagrams: one on eth1 gets
#   nothing of a flow sent on eth0, though both joined the same group
#   and port (Linux's IP_MULTICAST_ALL, off);
# - a report counts the datagrams already queued for its watch, when the
#   report and the datagrams are ready in the same select;
# - a watched run is counted, exactly, through the kernel's sockets;
# - an include filter takes S1's flow and not S2's, and an exclude
#   filter that blocks S2 the same: the kernel filters, not the receiver;
# - an idle receiver does not wake: its context switches stay put;
# - TERM ends it, and its socket goes with it.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/flow_receive_test.rb
class KernelFlowReceive_Test < Test::Unit::TestCase
  G = '239.7.7.9'
  S1 = '10.7.0.1'
  S2 = '10.7.0.4'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('fr')
    %i[snd snd2 one br].each { @net.add(_1) }
    %w[br0 br1].each do |br|
      @net.run(:br, "ip link add #{br} type bridge mcast_snooping 0")
      @net.run(:br, "ip link set #{br} up")
    end
    [[:snd, 'eth0', 'sb', 'br0', S1], [:one, 'eth0', 'b1', 'br0', '10.7.0.2'],
     [:snd2, 'eth0', 'sc', 'br1', '10.8.0.1'], [:one, 'eth1', 'b2', 'br1', '10.8.0.2']].each do |ns, ifname, port, br, address|
      system("ip link add #{ifname} netns #{@net.name(ns)} type veth peer name #{port} netns #{@net.name(:br)}") or raise 'veth'
      @net.run(ns, "ip addr add #{address}/24 dev #{ifname}")
      @net.run(ns, "ip link set #{ifname} up")
      @net.run(:br, "ip link set #{port} master #{br}")
      @net.run(:br, "ip link set #{port} up")
    end
    @net.run(:snd, "ip addr add #{S2}/24 dev eth0")
    @dir = Dir.mktmpdir('pim4r-flow-receive')
    @path = File.join(@dir, 'r.sock')
    start
  end

  def teardown
    @client&.close
    if @wait&.alive?
      Process.kill('TERM', @wait.pid)
      @wait.join(5)
    end
    @net&.stop
    FileUtils.remove_entry(@dir) if @dir
  end

  def start
    cmd = ['ip', 'netns', 'exec', @net.name(:one), RbConfig.ruby, '-I', Netns::ROOT, "#{Netns::ROOT}/exe/pim4r-flow",
           'receive', '--socket', @path]
    stdin, @out, @wait = Open3.popen2(*cmd)
    stdin.close
    ready = JSON.parse(@out.gets)
    assert_equal @path, ready.dig('receive', 'socket')
    @client = UNIXSocket.new(@path)
  end

  def ask(method, **params)
    @client.puts JSON.generate(id: 1, method: method, params: params)
    JSON.parse(@client.gets)
  end

  def result(method, **params)
    a = ask(method, **params)
    assert_nil a['error'], "#{method}: #{a['error']}"
    a['result']
  end

  def send_flow(source, run, count)
    @net.run(:snd, "#{RbConfig.ruby} -I #{Netns::ROOT} #{Netns::ROOT}/exe/pim4r-flow send -g #{G} -i eth0 -s #{source} " \
                   "-c #{count} --interval 0.005 --run #{run}")
  end

  # Waits for the kernel to deliver what was sent before reporting.
  def report(membership, run)
    sleep 0.3
    result('report', membership: membership, run: run)
  end

  def test_a_watched_run_is_counted_exactly
    m = result('join', interface: 'eth0', group: G)['membership']
    result('watch', membership: m, run: 'ab12', count: 30, deadline: 30)
    send_flow(S1, 'ab12', 30)
    send_flow(S1, 'cafe', 5)
    got = report(m, 'ab12').fetch('counted')
    assert_equal [30, '', []], got.values_at('received', 'lost', 'duplicates')
    assert_equal 5, result('list')['unwatched'], 'the run not watched'
  end

  def test_an_include_filter_takes_its_source_alone
    m = result('join', interface: 'eth0', group: G, mode: 'include', sources: [S1])['membership']
    result('watch', membership: m, run: 'a1', count: 10, deadline: 30)
    result('watch', membership: m, run: 'a2', count: 10, deadline: 30)
    send_flow(S1, 'a1', 10)
    send_flow(S2, 'a2', 10)
    assert_equal 10, report(m, 'a1').dig('counted', 'received'), 'from S1'
    assert_equal 0, report(m, 'a2').dig('counted', 'received'), 'from S2: the kernel dropped it'
  end

  def test_an_exclude_filter_blocks_its_source
    m = result('join', interface: 'eth0', group: G, mode: 'exclude', sources: [S2])['membership']
    result('watch', membership: m, run: 'b1', count: 10, deadline: 30)
    result('watch', membership: m, run: 'b2', count: 10, deadline: 30)
    send_flow(S1, 'b1', 10)
    send_flow(S2, 'b2', 10)
    assert_equal 10, report(m, 'b1').dig('counted', 'received'), 'from S1'
    assert_equal 0, report(m, 'b2').dig('counted', 'received'), 'from S2, blocked'
  end

  # Both interfaces joined to G on one port: a flow on eth0 reaches the
  # membership on eth0 alone.
  def test_a_membership_counts_its_own_interface
    m0 = result('join', interface: 'eth0', group: G)['membership']
    m1 = result('join', interface: 'eth1', group: G)['membership']
    result('watch', membership: m0, run: 'e0', count: 10, deadline: 30)
    result('watch', membership: m1, run: 'e0', count: 10, deadline: 30)
    send_flow(S1, 'e0', 10)
    assert_equal 10, report(m0, 'e0').dig('counted', 'received'), 'on eth0, where it was sent'
    assert_equal 0, report(m1, 'e0').dig('counted', 'received'), 'on eth1, where nothing was sent'
    assert_equal 0, result('list')['unwatched'], 'nor counted as another run on eth1'
  end

  # The receiver stopped while the flow is queued and the report written:
  # both are ready in its next select, and the report counts the queue.
  def test_a_report_counts_what_is_already_queued
    m = result('join', interface: 'eth0', group: G)['membership']
    result('watch', membership: m, run: 'a1f', count: 40, deadline: 30)
    Process.kill('STOP', receiver_pid)
    begin
      send_flow(S1, 'a1f', 40)
      sleep 0.3
      @client.puts JSON.generate(id: 7, method: 'report', params: { membership: m.to_s, run: 'a1f' })
    ensure
      Process.kill('CONT', receiver_pid)
    end
    a = JSON.parse(@client.gets)
    assert_equal 40, a.dig('result', 'counted', 'received'), a.inspect
  end

  # Three senders as fast as they can go, faster than the receiver reads:
  # it still answers a list and a report within 0.5 s, each drain
  # bounded, and the report counts every datagram of its run that came.
  def test_a_flood_does_not_hold_the_receiver
    m = result('join', interface: 'eth0', group: G)['membership']
    result('watch', membership: m, run: 'f1', count: 100_000, deadline: 60)
    floods = 3.times.map { |i| flood("f#{i + 1}", 4) }
    sleep 1
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_equal [m], result('list')['memberships'].map { _1['id'] }
    listed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
    got = result('report', membership: m, run: 'f1').fetch('counted')
    reported = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t
    assert_operator listed, :<, 0.5, 'a list during the flood'
    assert_operator reported, :<, 0.5, 'a report during the flood'
    assert_operator got['received'], :>, 0
  ensure
    Array(floods).each do |pid|
      Process.kill('TERM', pid)
    rescue Errno::ESRCH
      nil
    ensure
      Process.wait(pid)
    end
  end

  # A sender with no pause, for +seconds+: its pid.
  def flood(run, seconds)
    code = "require 'socket'; require 'ipaddr'; s = Socket.new(:INET, :DGRAM); " \
           "s.setsockopt(:IP, :MULTICAST_IF, IPAddr.new('#{S1}').hton); to = Socket.sockaddr_in(5000, '#{G}'); " \
           "t = Process.clock_gettime(Process::CLOCK_MONOTONIC) + #{seconds}; n = 0; " \
           "while Process.clock_gettime(Process::CLOCK_MONOTONIC) < t; n += 1; s.send(\"pim4r-flow #{run} \#{n}\", 0, to) rescue nil; end"
    Process.spawn('ip', 'netns', 'exec', @net.name(:snd), RbConfig.ruby, '-e', code)
  end

  # A change of filter answers a new ID; the old one's watch ends with it.
  def test_a_change_of_filter_ends_the_old_watch
    m1 = result('join', interface: 'eth0', group: G)['membership']
    result('watch', membership: m1, run: 'c1', count: 5, deadline: 30)
    m2 = result('join', interface: 'eth0', group: G, mode: 'include', sources: [S1])
    assert_equal [m1 + 1, m1], m2.values_at('membership', 'replaced')
    assert_equal 'the membership is gone: its filter changed', result('report', membership: m1, run: 'c1')['unavailable']
  end

  # One IO.select with no timeout: an idle receiver with a membership is
  # not woken by anything of its own.
  def test_an_idle_receiver_does_not_wake
    result('join', interface: 'eth0', group: G)
    sleep 0.5
    before = switches
    sleep 3
    assert_equal before, switches, 'context switches of an idle receiver over 3 s'
  end

  def test_term_ends_it_and_takes_its_socket
    Process.kill('TERM', @wait.pid)
    assert_equal({ 'exit' => 'signal' }, JSON.parse(@out.gets))
    @wait.join(5)
    assert_false File.exist?(@path)
  end

  def switches
    File.read("/proc/#{receiver_pid}/status")[/^voluntary_ctxt_switches:\s+(\d+)/, 1].to_i
  end

  # ip netns exec execs the program, so the process is the receiver.
  def receiver_pid = @wait.pid
end
