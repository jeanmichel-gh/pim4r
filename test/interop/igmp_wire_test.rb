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
require_relative 'frr_ns'
require_relative 'pim4rds'

# IGMP's wire between pim4rd and FRR's pimd (docs/igmp.md, "Tests",
# step 3): on one LAN with a Linux host, the lower address is querier on
# both, the other adopts its Robustness and Query Interval, and each, not
# querier, reads the other's specific Queries: a group the host leaves
# goes within a few seconds, where without them it would stay for the
# Group Membership Interval, 260 s. A non-querier ignores a Leave (RFC
# 2236 3), so only the querier's Query can take it.
#
#   f (FRR) lan --+-- lan r (pim4rd)
#                 |
#                 h (Linux) 10.3.0.2
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/igmp_wire_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class IgmpWire_Test < Test::Unit::TestCase
  include Pim4rds

  LOW = '10.3.0.1'
  HIGH = '10.3.0.5'
  H = '10.3.0.2'
  S = '10.1.0.2'
  SSM = '232.1.1.1'
  ASM = '239.1.1.1'

  def setup
    if (why = Lab.missing)
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @net = Netns.new('iw')
  end

  def teardown
    @host_in&.close
    stop_pim4rds
    @frr&.stop
    @net&.stop
  end

  def diagnostics
    return '' unless @frr

    "FRR's interface: #{@frr.text('show ip igmp interface')}\nFRR's groups: #{@frr.text('show ip igmp groups')}\n" \
      "FRR's sources: #{@frr.text('show ip igmp sources')}\n" \
      "pim4rd's interface: #{@r&.call('show.igmp_interfaces').inspect}\n" \
      "pim4rd's groups: #{@r&.call('show.igmp_groups').inspect}\npim4rd's counts: #{@r&.call('show.igmp_stats').inspect}\n" \
      "FRR's logs:\n#{@frr.logs[-3000..] || @frr.logs}"
  end

  # FRR at frr, with a Query Interval of 30 s, and pim4rd at ours, once
  # FRR's IGMP runs, so FRR hears pim4rd's first General Query.
  def lan(frr:, ours:)
    @frr = FrrNs.new(@net, :f, [], lan: ['ip pim', 'ip igmp', 'ip igmp version 3', 'ip igmp query-interval 30'])
    @net.bridge(:sw, 'blan')
    @net.port(:sw, 'blan', :f, 'lan', "#{frr}/24")
    @net.port(:sw, 'blan', :r, 'lan', "#{ours}/24")
    @net.port(:sw, 'blan', :h, 'lan', "#{H}/24")
    wait_for(20, "FRR's IGMP on lan") { frr_interface['querier'] }
    puts "\n#{@frr.version} (#{@frr.mode})"
    @r = pim4rd(:r, interfaces: { lan: { address: ours, igmp: true } })
  end

  def frr_interface = @frr.json('show ip igmp interface json').fetch('lan', {})

  def frr_groups = @frr.json('show ip igmp groups json').dig('lan', 'groups').to_a.map { _1['group'] }

  def frr_sources(group) = @frr.json('show ip igmp sources json').dig('lan', group, 'sources').to_a.map { _1['source'] }

  def ours(group) = @r.call('show.igmp_groups', 'group' => group).first

  def host(command)
    unless @host_in
      cmd = ['ip', 'netns', 'exec', @net.name(:h), RbConfig.ruby, File.join(Netns::ROOT, 'test/interop/igmp_host.rb')]
      @host_in, @host_out, = Open3.popen2(*cmd)
    end
    @host_in.puts(JSON.generate(command))
    JSON.parse(@host_out.gets)
  end

  def join(group, source = nil) = host(do: 'join', group: group, source: source, address: H)
  def leave(group, source = nil) = host(do: 'leave', group: group, source: source)

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # pim4rd the lower: FRR names it querier and stops querying; pim4rd's
  # Queries, general and specific, are read by FRR. A v3 querier asks a
  # v2 host's group with a v3 Query, which a v2 host reads by its first 8
  # octets (RFC 2236 2.5).
  def test_pim4rd_is_querier
    lan(frr: HIGH, ours: LOW)
    wait_for(10, 'FRR names pim4rd querier') { frr_interface['querierIp'] == LOW && !frr_interface['querier'] }
    assert_true @r.call('show.igmp_interfaces').first['i_am_querier']
    @net.run(:h, 'sysctl -qw net.ipv4.conf.lan.force_igmp_version=2')
    join(ASM)
    wait_for(10, "#{ASM} on both") { frr_groups.include?(ASM) && ours(ASM) }
    t0 = now
    leave(ASM)
    wait_for(8, "#{ASM} gone from FRR, from pim4rd's Group-Specific Queries") { !frr_groups.include?(ASM) }
    puts format('FRR dropped %s %.1f s after the Leave', ASM, now - t0)
    assert_nil ours(ASM)
    @net.run(:h, 'sysctl -qw net.ipv4.conf.lan.force_igmp_version=0')
    join(SSM, S)
    wait_for(10, "#{SSM} on both") { frr_sources(SSM).include?(S) && ours(SSM) }
    t0 = now
    leave(SSM, S)
    wait_for(8, "(#{S}, #{SSM}) gone from FRR, from pim4rd's Group-and-Source-Specific Queries") do
      !frr_sources(SSM).include?(S)
    end
    puts format('FRR dropped (%s, %s) %.1f s after the BLOCK', S, SSM, now - t0)
    sent = @r.call('show.igmp_stats').first['sent']
    assert_operator sent.fetch('v3 group query', 0), :>=, 2, sent.inspect
    assert_operator sent.fetch('v3 group-and-source query', 0), :>=, 2, sent.inspect
  end

  # FRR the lower: pim4rd names it querier, adopts its Query Interval, 30
  # s, and drops a group the host leaves on FRR's specific Queries.
  def test_frr_is_querier
    lan(frr: LOW, ours: HIGH)
    i = wait_for(10, 'pim4rd names FRR querier') do
      got = @r.call('show.igmp_interfaces').first
      got if got['querier'] == LOW
    end
    assert_equal [false, 30], i.values_at('i_am_querier', 'query_interval')
    assert_true frr_interface['querier']
    @net.run(:h, 'sysctl -qw net.ipv4.conf.lan.force_igmp_version=2')
    join(ASM)
    wait_for(10, "#{ASM} on both") { frr_groups.include?(ASM) && ours(ASM) }
    t0 = now
    leave(ASM)
    wait_for(8, "#{ASM} gone from pim4rd, from FRR's Group-Specific Queries") { ours(ASM).nil? }
    puts format('pim4rd dropped %s %.1f s after the Leave', ASM, now - t0)
    @net.run(:h, 'sysctl -qw net.ipv4.conf.lan.force_igmp_version=0')
    join(SSM, S)
    wait_for(10, "#{SSM} on both") { frr_sources(SSM).include?(S) && ours(SSM) }
    t0 = now
    leave(SSM, S)
    wait_for(8, "#{SSM} gone from pim4rd, from FRR's Group-and-Source-Specific Queries") { ours(SSM).nil? }
    puts format('pim4rd dropped (%s, %s) %.1f s after the BLOCK', S, SSM, now - t0)
    received = @r.call('show.igmp_stats').first['received']
    assert_operator received.fetch('v2 group query', 0) + received.fetch('v3 group query', 0), :>=, 1, received.inspect
    assert_empty @r.call('show.igmp_stats').first['findings']
  end
end
