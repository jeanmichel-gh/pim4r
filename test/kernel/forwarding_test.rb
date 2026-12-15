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

# pim4rd's forwarding through the kernel (docs/kernel.md, "What pim4rd
# forwards"), three of them in namespaces, root. The design's tests
# (routescope docs/design/pim-sm.md, "The daemon") and docs/kernel.md's
# requirements on the daemon:
# - section 3's phases: the DR registers, the RP forwards the Register's
#   packet down the RP tree, the last-hop router moves to the source
#   tree, and the receiver gets every packet once across both moves;
# - 4.4.2's checks hold for each Register: one to another address of
#   the RP, and a Null-Register, forward nothing, where Linux alone
#   forwards the first (test/kernel/register_test.rb);
# - while packets on a downstream LAN take every WRONGVIF window, the
#   switch waits and the RP tree delivers every packet.
#
#   src --sa/da-- D --dr/rd-- R --rl/lr-- L --lb/ba-- rcv
#                 D ---------dl/ld------- L
#
# R is the RP, 10.9.9.9 on its loopback. rl delays 125 ms (netem), so
# the RP tree's copy of a packet reaches L after the source tree's, and
# after L has moved its entry: L took 26 to 60 ms on ospflab. The source
# sends every 0.25 s, so the RP tree's copy of the packet before reaches
# L before the move. Routes are static.
#
# The source's veth computes its UDP checksums (ethtool -K sa tx off).
# With the offload on, a packet leaves a veth with its checksum still to
# be filled in: forwarded by the kernel it reaches the receiver whole,
# but the copy in an upcall, which pim4rd sends on as octets, reaches
# it with a wrong checksum and is dropped. A packet off a real wire
# has its checksum.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/forwarding_test.rb
class KernelForwarding_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'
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
    @dir = Dir.mktmpdir('pim4r-fwd')
    @daemons = {}
    @net = Netns.new('fw')
    @net.link(:src, 'sa', "#{S}/24", :d, 'da', '10.1.0.1/24')
    @net.link(:d, 'dr', '10.2.0.1/24', :r, 'rd', '10.2.0.2/24')
    @net.link(:r, 'rl', '10.3.0.1/24', :l, 'lr', '10.3.0.2/24')
    @net.link(:l, 'lb', '10.4.0.1/24', :rcv, 'ba', "#{RECEIVER}/24")
    @net.link(:d, 'dl', '10.5.0.1/24', :l, 'ld', '10.5.0.2/24')
    @net.run(:r, "ip addr add #{RP}/32 dev lo")
    @net.run(:r, 'tc qdisc add dev rl root netem delay 125ms')
    @net.run(:src, 'ethtool -K sa tx off')
    routes = {
      src: ['default via 10.1.0.1'],
      d: ["#{RP}/32 via 10.2.0.2", '10.3.0.0/24 via 10.2.0.2', '10.4.0.0/24 via 10.5.0.2'],
      r: ['10.1.0.0/24 via 10.2.0.1', '10.4.0.0/24 via 10.3.0.2', '10.5.0.0/24 via 10.2.0.1'],
      l: ["#{RP}/32 via 10.3.0.1", '10.1.0.0/24 via 10.5.0.1', '10.2.0.0/24 via 10.3.0.1'],
      rcv: ['default via 10.4.0.1']
    }
    routes.each { |ns, list| list.each { @net.run(ns, "ip route add #{_1} proto static") } }
    %i[d r l].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
  end

  def teardown
    @daemons.each_value do |pid|
      Process.kill('TERM', pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end
    @net&.stop
    if passed? || @dir.nil?
      FileUtils.rm_rf(@dir) if @dir
    else
      warn "pim4rd logs kept in #{@dir}"
    end
  end

  RPS = [{ group: '224.0.0.0/4', rp: RP }].freeze
  FILES = {
    d: { interfaces: { da: { address: '10.1.0.1' }, dr: { address: '10.2.0.1' }, dl: { address: '10.5.0.1' } },
         static_rps: RPS },
    r: { interfaces: { rd: { address: '10.2.0.2' }, rl: { address: '10.3.0.1' } }, addresses: [RP], static_rps: RPS },
    l: { interfaces: { lr: { address: '10.3.0.2' }, lb: { address: '10.4.0.1' }, ld: { address: '10.5.0.2' } },
         static_rps: RPS, static_joins: [{ interface: 'lb', group: G }] }
  }.freeze

  # pim4rd in namespace ns with its file; answers a Client once it
  # answers.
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

  def wait_for(seconds, what)
    stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    until (got = yield)
      flunk("#{what}: not within #{seconds} s") if Process.clock_gettime(Process::CLOCK_MONOTONIC) > stop
      sleep 0.2
    end
    got
  end

  def neighbors(client) = client.call('show.neighbors').map { _1['address'] }.sort

  # The three routers up, and L's (*,G) Join at R.
  def routers
    d = pim4rd(:d)
    r = pim4rd(:r)
    l = pim4rd(:l)
    wait_for(15, 'neighbors') { neighbors(r) == %w[10.2.0.1 10.3.0.2] && neighbors(l) == %w[10.3.0.1 10.5.0.1] }
    wait_for(10, "L's (*,G) Join at R") do
      r.call('show.mroutes', 'group' => G).any? { _1['kind'] == 'star_g' && _1['downstream'] }
    end
    [d, r, l]
  end

  def sg(client) = client.call('show.mroutes', 'group' => G).find { _1['kind'] == 'sg' && _1['source'] == S }

  # Every packet once, through the Register and the RP tree, then the
  # source tree; then the DR stops registering.
  def test_the_three_phases_lose_and_double_nothing
    d, r, l = routers
    seqs = @net.receiving(:rcv, RECEIVER, G, 21) do
      sleep 0.5
      @net.send_data(:src, S, G, 60, 1, 0.25)
    end
    assert_equal (1..60).to_a, seqs.sort, "lost: #{(1..60).to_a - seqs}, doubled: #{seqs.tally.select { _2 > 1 }.keys}, order: #{seqs.first(12)}"
    assert_equal seqs.uniq.size, seqs.size, "doubled: #{seqs.tally.select { _2 > 1 }.keys}"
    assert sg(l)['spt_bit'], 'L on the source tree'
    assert_equal 'prune', sg(d)['register']['state'], 'the DR stopped registering'
    [d, r, l].each do |c|
      c.call('show.mfc', 'group' => G).each { |m| assert m['same'], "#{m} at #{c.shown_path}" }
    end
  end
  # Registers sent by hand from D's side: to R's address on rd, which
  # is R's but not RP(G), and Null-Registers, then to RP(G). Only the
  # last reach the receiver. Linux alone forwards the first kind too
  # (test/kernel/register_test.rb).
  def test_only_a_register_4_4_2_accepts_is_forwarded
    _, r, = routers
    inner = '10.1.0.77'
    send = lambda do |dst, first, null = nil|
      @net.run(:d, "#{RbConfig.ruby} -I #{Netns::ROOT} #{Netns::ROOT}/test/kernel/register_send.rb " \
                   "#{dst} 10.2.0.1 #{inner} #{G} 3 0.1 #{first} #{null}")
    end
    seqs = @net.receiving(:rcv, RECEIVER, G, 5) do
      sleep 0.3
      send.call('10.2.0.2', 101)
      send.call(RP, 201, 'null')
      send.call(RP, 1)
    end
    assert_equal [1, 2, 3], seqs.sort
    mfc = r.call('show.mfc', 'group' => G).find { _1['source'] == inner }
    assert_equal({ 'iif' => 'pimreg', 'olist' => [] }, mfc['asked'])
    assert mfc['same'], mfc.inspect
  end

  # A host on L's receivers' LAN sends S's packets, 20,000 a second for
  # 15 s: each WRONGVIF window goes to one of them, so the native packet
  # on ld comes up for none, and the switch waits. The flood's first
  # packet set L's entry, so the RP tree's packets reach Tree through
  # the counters, COUNT_PERIOD later: then L joins S and D sends on dl.
  # The RP tree delivers every packet meanwhile; after the flood, the
  # switch comes.
  def test_while_the_switch_waits_the_rp_tree_delivers
    d, _, l = routers
    during = nil
    flood = nil
    seqs = @net.receiving(:rcv, RECEIVER, G, 27) do
      flooder = Thread.new { @net.run(:rcv, "#{RbConfig.ruby} -I #{Netns::ROOT} #{Netns::ROOT}/test/kernel/flood.rb ba #{S} #{G} 15") }
      sleep 0.5
      sender = Thread.new { @net.send_data(:src, S, G, 80, 1, 0.25) }
      sleep 13.5
      during = { l: sg(l), d: sg(d) }
      flood = flooder.value.to_i
      sender.join
    end
    assert_equal (1..80).to_a, seqs.sort, "lost: #{(1..80).to_a - seqs}, doubled: #{seqs.tally.select { _2 > 1 }.keys}"
    assert_equal 'joined', during[:l].dig('upstream', 'state'), 'L joined S during the flood'
    assert_include during[:d]['olist'], 'dl', 'D sent on dl during the flood'
    assert_equal false, during[:l]['spt_bit'], "the switch waited while #{flood} packets flooded lb"
    assert sg(l)['spt_bit'], 'the switch came after the flood'
  end
end
