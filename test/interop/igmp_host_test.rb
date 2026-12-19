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
require_relative 'pim4rds'

# IGMP's wire with Linux hosts (docs/igmp.md, "Tests", step 3): pim4rd
# on r reads what a Linux host's kernel sends in each version, and the
# host answers pim4rd's Queries. Root, no FRR.
#
#   r (pim4rd) lan 10.3.0.1 ------ lan 10.3.0.2 h (Linux)
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/igmp_host_test.rb
#
# Without root a case omits, unless PIM4R_REQUIRE_ROOT=1: then it fails.
class IgmpHost_Test < Test::Unit::TestCase
  include Pim4rds

  R = '10.3.0.1'
  H = '10.3.0.2'
  S = '10.1.0.2'
  SSM = '232.1.1.1'
  ASM = '239.1.1.1'

  def setup
    if (why = Netns.missing)
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1' || ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @net = Netns.new('ih')
    @net.link(:r, 'lan', "#{R}/24", :h, 'lan', "#{H}/24")
  end

  def teardown
    @host_in&.close
    stop_pim4rds
    @net&.stop
  end

  def diagnostics
    return '' unless @r

    "pim4rd's groups: #{@r.call('show.igmp_groups').inspect}\npim4rd's interface: " \
      "#{@r.call('show.igmp_interfaces').inspect}\npim4rd's counts: #{@r.call('show.igmp_stats').inspect}\n" \
      "the host's /proc/net/igmp:\n#{@net.run(:h, 'cat /proc/net/igmp')}"
  end

  def start(igmp = true)
    @r = pim4rd(:r, interfaces: { lan: { address: R, igmp: igmp } })
  end

  # The host's agent, test/interop/igmp_host.rb, kept for the test.
  def host(command)
    unless @host_in
      cmd = ['ip', 'netns', 'exec', @net.name(:h), RbConfig.ruby, File.join(Netns::ROOT, 'test/interop/igmp_host.rb')]
      @host_in, @host_out, @host_wait = Open3.popen2(*cmd)
    end
    @host_in.puts(JSON.generate(command))
    JSON.parse(@host_out.gets)
  end

  def join(group, source = nil) = host(do: 'join', group: group, source: source, address: H)
  def leave(group, source = nil) = host(do: 'leave', group: group, source: source)

  def group(address) = @r.call('show.igmp_groups', 'group' => address).first

  def gone(address, seconds) = wait_for(seconds, "#{address} gone") { group(address).nil? }

  # The host's version on lan, as its kernel shows it: V1, V2 or V3.
  def host_version = @net.run(:h, 'cat /proc/net/igmp')[/^\s*\d+\s+lan\s*:\s*\d+\s+(V\d)/, 1]

  # A v3 host: INCLUDE {S} for an SSM join, EXCLUDE {} for an ASM one,
  # its address the last reporter; a BLOCK that empties the group asks
  # Q(G,S) and the group goes after LMQT, 2 s.
  def test_a_v3_host
    start
    join(SSM, S)
    g = wait_for(10, "#{SSM} learned") { group(SSM) }
    assert_equal ['include', 3, H, [S], 'INCLUDE {10.1.0.2}'],
                 [g['mode'], g['compatibility'], g['last_reporter'], g['sources'].map { _1['address'] }, g['membership']]
    join(ASM)
    g = wait_for(10, "#{ASM} learned") { group(ASM) }
    assert_equal ['exclude', 3, [], 'EXCLUDE {} {}'], [g['mode'], g['compatibility'], g['sources'], g['membership']]
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    leave(SSM, S)
    gone(SSM, 6)
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_operator took, :>=, 1.5, 'after the Group-and-Source-Specific Queries'
    sent = @r.call('show.igmp_stats').first['sent']
    assert_operator sent.fetch('v3 group-and-source query', 0), :>=, 2, sent.inspect
    assert_empty @r.call('show.igmp_stats').first['findings']
  end

  # The host answers pim4rd's General Query: clear.igmp drops the group
  # and sends one, and the host's Current-State Report brings it back
  # within the Query Response Interval, 10 s.
  def test_the_host_answers_our_queries
    start
    join(ASM)
    wait_for(10, "#{ASM} learned") { group(ASM) }
    assert_equal 1, @r.call('clear.igmp', 'interface' => 'lan')['cleared']
    assert_nil group(ASM)
    wait_for(12, "#{ASM} back from the host's answer") { group(ASM) }
    assert_equal 'V3', host_version
  end

  # v2 and v1 hosts (force_igmp_version): their Reports are read, the
  # group's compatibility mode follows, and a v2 Leave takes the group
  # after the Group-Specific Queries.
  def test_v2_and_v1_hosts
    start
    @net.run(:h, 'sysctl -qw net.ipv4.conf.lan.force_igmp_version=2')
    join(ASM)
    g = wait_for(10, "#{ASM} learned") { group(ASM) }
    assert_equal ['exclude', 2, H], g.values_at('mode', 'compatibility', 'last_reporter')
    leave(ASM)
    gone(ASM, 6)
    assert_operator @r.call('show.igmp_stats').first['received'].fetch('leave', 0), :>=, 1
    @net.run(:h, 'sysctl -qw net.ipv4.conf.lan.force_igmp_version=1')
    join('239.1.1.2')
    g = wait_for(10, '239.1.1.2 learned') { group('239.1.1.2') }
    assert_equal ['exclude', 1], g.values_at('mode', 'compatibility')
    assert_operator @r.call('show.igmp_stats').first['received'].fetch('v1 report', 0), :>=, 1
  end

  # pim4rd as a v2 querier: the host hears a v2 Query, goes to v2, and
  # answers with v2 Reports.
  def test_the_host_hears_our_v2_query
    start(version: 2)
    wait_for(5, 'the host in v2') { host_version == 'V2' }
    join(ASM)
    g = wait_for(10, "#{ASM} learned") { group(ASM) }
    assert_equal 2, g['compatibility']
    assert_equal 2, @r.call('show.igmp_interfaces').first['version']
  end
end
