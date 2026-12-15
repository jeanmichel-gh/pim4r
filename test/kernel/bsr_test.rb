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
require 'tmpdir'
require_relative '../support/netns'
require 'pim4r'
require 'pim/daemon/client'

# pim4rd's BSR over real sockets and the kernel's forwarding (step 5b,
# docs/bsr.md, "In pim4rd"). No router has a static RP:
#
#   src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
#                 D ---------dl/ld------- L
#
# D is the candidate BSR, 10.8.8.8 on its loopback; R the candidate RP
# for 239.0.0.0/8, 10.9.9.9 on its loopback. L reaches D by dl, so D's
# Bootstraps come to L straight, and R by rl. Routes are static. rl
# delays 125 ms, as in forwarding_test.rb: so the RP tree's copy of a
# packet reaches L after L moved to the source tree. Without it, packet
# 2 came twice on ospflab, by both trees, during L's switch.
#
# - every router learns R from D's Bootstraps, L's (*,G) Join goes to
#   R, and a source's packets reach the receiver;
# - R stops: its C-RP-Adv with holdtime 0 makes D send a Bootstrap at
#   once, when BS_Min_Interval allows, and the mapping goes from D and L
#   in under 2 s, not after 150 s.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/bsr_test.rb
class KernelBsr_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'
  BSR = '10.8.8.8'
  RP = '10.9.9.9'
  RECEIVER = '10.4.0.2'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    unless system('command -v ethtool > /dev/null')
      flunk('needs ethtool') if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit('needs ethtool')
    end
    @dir = Dir.mktmpdir('pim4r-bsr')
    @daemons = {}
    @net = Netns.new('bs')
    @net.link(:src, 'sa', "#{S}/24", :d, 'da', '10.1.0.1/24')
    @net.link(:d, 'dr', '10.2.0.1/24', :r, 'rd', '10.2.0.2/24')
    @net.link(:r, 'rl', '10.3.0.1/24', :l, 'lr', '10.3.0.2/24')
    @net.link(:l, 'lb', '10.4.0.1/24', :rcv, 'ba', "#{RECEIVER}/24")
    @net.link(:d, 'dl', '10.5.0.1/24', :l, 'ld', '10.5.0.2/24')
    @net.run(:d, "ip addr add #{BSR}/32 dev lo")
    @net.run(:r, "ip addr add #{RP}/32 dev lo")
    @net.run(:r, 'tc qdisc add dev rl root netem delay 125ms')
    @net.run(:src, 'ethtool -K sa tx off')
    routes = {
      src: ['default via 10.1.0.1'],
      d: ["#{RP}/32 via 10.2.0.2", '10.3.0.0/24 via 10.2.0.2', '10.4.0.0/24 via 10.5.0.2'],
      r: ["#{BSR}/32 via 10.2.0.1", '10.1.0.0/24 via 10.2.0.1', '10.4.0.0/24 via 10.3.0.2', '10.5.0.0/24 via 10.2.0.1'],
      l: ["#{RP}/32 via 10.3.0.1", "#{BSR}/32 via 10.5.0.1", '10.1.0.0/24 via 10.5.0.1', '10.2.0.0/24 via 10.3.0.1'],
      rcv: ['default via 10.4.0.1']
    }
    routes.each { |ns, list| list.each { @net.run(ns, "ip route add #{_1} proto static") } }
    %i[d r l].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
  end

  def teardown
    @daemons.each_value { stop(_1) }
    @net&.stop
    if passed? || @dir.nil?
      FileUtils.rm_rf(@dir) if @dir
    else
      warn "pim4rd logs kept in #{@dir}"
    end
  end

  FILES = {
    d: { interfaces: { da: { address: '10.1.0.1' }, dr: { address: '10.2.0.1' }, dl: { address: '10.5.0.1' } },
         addresses: [BSR], candidate_bsr: { address: BSR } },
    r: { interfaces: { rd: { address: '10.2.0.2' }, rl: { address: '10.3.0.1' } }, addresses: [RP],
         candidate_rp: { address: RP, groups: ['239.0.0.0/8'] } },
    l: { interfaces: { lr: { address: '10.3.0.2' }, lb: { address: '10.4.0.1' }, ld: { address: '10.5.0.2' } },
         static_joins: [{ interface: 'lb', group: G }] }
  }.freeze

  def pim4rd(ns)
    yml = File.join(@dir, "#{ns}.yml")
    sock = File.join(@dir, "#{ns}.sock")
    File.write(yml, JSON.generate(JSON.parse(JSON.generate(FILES.fetch(ns)))))
    @daemons[ns] = Process.spawn('ip', 'netns', 'exec', @net.name(ns), RbConfig.ruby, '-I', Netns::ROOT,
                                 "#{Netns::ROOT}/exe/pim4rd", '-f', yml, '-s', sock, '--debug',
                                 %i[out err] => File.join(@dir, "#{ns}.log"))
    wait_for(10, "pim4rd in #{ns}") do
      raise "pim4rd in #{ns} exited: #{File.read(File.join(@dir, "#{ns}.log"))}" if Process.waitpid(@daemons[ns], Process::WNOHANG)

      File.socket?(sock)
    end
    PIM::Daemon::Client.new(sock)
  end

  def stop(pid)
    Process.kill('TERM', pid)
    Process.wait(pid)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  def wait_for(seconds, what)
    stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    until (got = yield)
      flunk("#{what}: not within #{seconds} s") if Process.clock_gettime(Process::CLOCK_MONOTONIC) > stop
      sleep 0.2
    end
    got
  end

  def neighbors(client) = client.call('show.neighbors').map { _1['address'] }.sort

  def bsr_rps(client) = client.call('show.rp').select { _1['origin'] == 'bsr' }.map { _1.values_at('group', 'rp') }

  # The three routers up, and the RP learned from the BSR by each: the
  # override (5 s), a backoff (up to 3 s) and BS_Min_Interval (10 s)
  # after the empty first Bootstrap.
  def routers
    d = pim4rd(:d)
    r = pim4rd(:r)
    l = pim4rd(:l)
    wait_for(15, 'neighbors') { neighbors(r) == %w[10.2.0.1 10.3.0.2] && neighbors(l) == %w[10.3.0.1 10.5.0.1] }
    [d, r, l].each { |c| wait_for(30, 'the RP from the BSR') { bsr_rps(c) == [['239.0.0.0/8', RP]] } }
    [d, r, l]
  end

  def test_the_rp_comes_from_the_bsr_and_packets_flow
    d, r, l = routers
    assert_equal [true, BSR], d.call('show.bsr').values_at('i_am_bsr', 'bsr')
    assert_equal ['accept_preferred', BSR], l.call('show.bsr').values_at('state', 'bsr')
    assert_equal [['239.0.0.0/8', RP]], d.call('show.bsr')['c_rp_set'].map { _1.values_at('group', 'rp') }
    wait_for(10, "L's (*,G) Join at R") do
      r.call('show.mroutes', 'group' => G).any? { _1['kind'] == 'star_g' && _1['downstream'] }
    end
    seqs = @net.receiving(:rcv, RECEIVER, G, 12) do
      sleep 0.5
      @net.send_data(:src, S, G, 30, 1, 0.25)
    end
    assert_equal (1..30).to_a, seqs.sort, "lost: #{(1..30).to_a - seqs}, doubled: #{seqs.tally.select { _2 > 1 }.keys}"
  end

  def test_a_graceful_stop_withdraws_the_rp_at_once
    d, _r, l = routers
    # BS_Min_Interval past D's last Bootstrap, which brought the RP, and
    # well before its next, BS_Period after it: so the withdrawal's
    # Bootstrap may go at once.
    sleep 10
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    stop(@daemons.delete(:r))
    wait_for(2, "the RP gone from D and L") { bsr_rps(d).empty? && bsr_rps(l).empty? }
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_equal [], d.call('show.bsr')['c_rp_set']
    assert_true d.call('show.bsr')['i_am_bsr'], 'the BSR stays'
    warn format('RP withdrawn from D and L in %.2f s', took)
  end
end
