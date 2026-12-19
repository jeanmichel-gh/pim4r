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

# Mixed-vendor forwarding on IGMP (docs/igmp.md, "Tests", step 3): a
# Linux receiver on a LAN with pim4rd and FRR's pimd, one the IGMP
# querier, the other the DR, which alone forwards (RFC 7761 4.1.5's
# pim_include). The receiver joins (S,G) with IGMPv3 and gets S's
# packets once, through the DR; it leaves, the querier asks, and the
# packets stop.
#
#   src 10.1.0.2
#    |  srcl, 10.1.0.0/24
#    D ------+------ F       pim4rd and FRR, S connected on both
#    |  lan, 10.3.0.0/24
#    +---- h 10.3.0.2        Linux
#
# - FRR the querier, the lower address on lan; pim4rd the DR, by its
#   priority: pim4rd forwards on IGMP it learnt beside FRR's querier, and
#   stops when FRR's Queries end the membership.
# - pim4rd the querier; FRR the DR: FRR forwards, and stops on pim4rd's
#   Queries.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/igmp_forwarding_test.rb
#
# Without root or FRR a case omits, unless PIM4R_REQUIRE_FRR=1: then it
# fails. CI sets it.
class IgmpForwarding_Test < Test::Unit::TestCase
  include Pim4rds

  S = '10.1.0.2'
  G = '232.1.1.1'
  H = '10.3.0.2'
  LOW = '10.3.0.1'
  HIGH = '10.3.0.5'
  COUNT = 40

  def setup
    why = Lab.missing || (system('command -v ethtool > /dev/null') ? nil : 'needs ethtool')
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_FRR'] == '1'
      omit(why)
    end
    @net = Netns.new('if')
  end

  def teardown
    @host_in&.close
    stop_pim4rds
    @frr&.stop
    @net&.stop
  end

  def diagnostics
    return '' unless @frr

    "FRR's mroutes:\n#{@frr.text('show ip mroute')}\nFRR's IGMP:\n#{@frr.text('show ip igmp interface')}" \
      "#{@frr.text('show ip igmp sources')}\nFRR's PIM interfaces:\n#{@frr.text('show ip pim interface')}\n" \
      "pim4rd's IGMP: #{@d&.call('show.igmp_interfaces').inspect}\n#{@d&.call('show.igmp_groups').inspect}\n" \
      "pim4rd's mroutes: #{@d&.call('show.mroutes').inspect}\npim4rd's mfc: #{@d&.call('show.mfc').inspect}\n" \
      "FRR's logs:\n#{@frr.logs[-3000..] || @frr.logs}"
  end

  # FRR at f on lan, pim4rd at d; the DR by priority, :ours or :frr.
  def topology(d:, f:, dr:)
    frr_lan = ['ip pim', 'ip igmp', 'ip igmp version 3']
    frr_lan << 'ip pim drpriority 10' if dr == :frr
    @frr = FrrNs.new(@net, :f, [], srcl: ['ip pim'], lan: frr_lan)
    @net.bridge(:sw, 'bsrc')
    @net.bridge(:sw, 'blan')
    @net.port(:sw, 'bsrc', :src, 'srcl', "#{S}/24")
    @net.port(:sw, 'bsrc', :d, 'srcl', '10.1.0.11/24')
    @net.port(:sw, 'bsrc', :f, 'srcl', '10.1.0.12/24')
    @net.port(:sw, 'blan', :d, 'lan', "#{d}/24")
    @net.port(:sw, 'blan', :f, 'lan', "#{f}/24")
    @net.port(:sw, 'blan', :h, 'lan', "#{H}/24")
    @net.run(:src, 'ethtool -K srcl tx off')
    %i[d f].each { @net.run(_1, 'sysctl -qw net.ipv4.ip_forward=1') }
    wait_for(20, "FRR's IGMP on lan") { @frr.json('show ip igmp interface json').dig('lan', 'querier') }
    puts "\n#{@frr.version} (#{@frr.mode})"
    lan = { address: d, igmp: true }
    lan[:dr_priority] = 10 if dr == :ours
    @d = pim4rd(:d, interfaces: { srcl: { address: '10.1.0.11' }, lan: lan })
    wait_for(20, 'neighbors') { neighbors(@d) == ['10.1.0.12', f].sort }
    dr_address = dr == :ours ? d : f
    wait_for(10, "the DR on lan, #{dr_address}") do
      @d.call('show.interfaces').find { _1['name'] == 'lan' }&.fetch('dr', nil) == dr_address
    end
    querier = [d, f].min_by { IPAddr.new(_1).to_i }
    wait_for(10, "the querier on lan, #{querier}") do
      @d.call('show.igmp_interfaces').first['querier'] == querier &&
        @frr.json('show ip igmp interface json').dig('lan', 'querierIp') == querier
    end
  end

  def host(command)
    unless @host_in
      cmd = ['ip', 'netns', 'exec', @net.name(:h), RbConfig.ruby, File.join(Netns::ROOT, 'test/interop/igmp_host.rb')]
      @host_in, @host_out, = Open3.popen2(*cmd)
    end
    @host_in.puts(JSON.generate(command))
    JSON.parse(@host_out.gets)
  end

  def frr_sources = @frr.json('show ip igmp sources json').dig('lan', G, 'sources').to_a.map { _1['source'] }

  def ours = @d.call('show.igmp_groups', 'group' => G).first

  # Whether each router's (S,G) forwards on lan: pim4rd's olist, FRR's
  # oil.
  def forwarders
    sg = @d.call('show.mroutes', 'group' => G).find { _1['kind'] == 'sg' && _1['source'] == S }
    frr = @frr.json('show ip mroute json').dig(G, S, 'oil') || {}
    { ours: sg.to_h.fetch('olist', []).include?('lan'), frr: frr.key?('lan') }
  end

  # S's packets numbered from first, and what the receiver got of them.
  def flow(first)
    host(do: 'seqs')
    @net.send_data(:src, S, G, COUNT, first)
    sleep 0.5
    host(do: 'seqs')['seqs']
  end

  # Joined: every packet but the first few, while the DR's entry is made
  # on the first one's upcall, and none twice; left: none.
  def join_then_leave(dr)
    host(do: 'join', group: G, source: S, address: H)
    wait_for(10, "(#{S}, #{G}) on both") { frr_sources.include?(S) && ours }
    got = flow(1)
    puts "joined: #{got.size} of #{COUNT}"
    assert_operator got.size, :>=, COUNT - 3, report(got, COUNT)
    assert_equal got.uniq, got, report(got, COUNT)
    assert_equal({ ours: dr == :ours, frr: dr == :frr }, forwarders)
    host(do: 'leave', group: G, source: S)
    wait_for(8, "(#{S}, #{G}) gone from both") { !frr_sources.include?(S) && ours.nil? }
    sleep 1
    got = flow(1001)
    puts "left: #{got.size} of #{COUNT}"
    assert_empty got
  end

  def test_frr_queries_pim4rd_forwards
    topology(d: HIGH, f: LOW, dr: :ours)
    join_then_leave(:ours)
  end

  def test_pim4rd_queries_frr_forwards
    topology(d: LOW, f: HIGH, dr: :frr)
    join_then_leave(:frr)
  end
end
