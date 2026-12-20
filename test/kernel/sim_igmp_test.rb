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
require 'open3'
require_relative '../support/netns'
require_relative '../interop/pim4rds'

# pim4r-sim's IGMP against pim4rd over real sockets (step 4b, docs/sim.md,
# "IGMP"): the sim's hosts, its packets sent whole, and what pim4rd makes
# of them. Each in a network namespace of its own, on one veth pair; the
# hosts' addresses are on the LAN's subnet but on no interface, as a
# lab's thousand receivers would be. Root, no FRR.
#
#   p veth0 10.1.0.5 (pim4rd, IGMP) -- veth0 10.1.0.9 s (pim4r-sim, hosts .20 up)
#
# pim4rd is .5, so a router script of the sim's at .2 is lower.
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/sim_igmp_test.rb
class KernelSimIgmp_Test < Test::Unit::TestCase
  include Pim4rds

  R = '10.1.0.5'
  LOWER = '10.1.0.2'
  ME = '10.1.0.9'
  H = '10.1.0.20'
  H2 = '10.1.0.21'
  G = '239.1.1.1'
  API = '127.0.0.1:18081'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('si')
    @net.link(:p, 'veth0', "#{R}/24", :s, 'veth0', "#{ME}/24")
    @client = pim4rd(:p, interfaces: { veth0: { address: R, igmp: { query_response_interval: 2 } } })
    @sim_log = File.join(@pim4rd_dir, 'sim.log')
    @sim = Process.spawn('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-I', Netns::ROOT,
                         "#{Netns::ROOT}/exe/pim4r-sim", '--api', API, '--debug', %i[out err] => @sim_log)
    wait_for(30, 'pim4r-sim') { sim('/api/status') rescue nil }
    sim('/api/igmp/hosts', interface: 'veth0', address: H, count: 2)
  end

  def teardown
    if @sim
      Process.kill('TERM', @sim)
      Process.wait(@sim)
    end
    @client&.close
    stop_pim4rds
    @net&.stop
  end

  def diagnostics
    "pim4rd's groups: #{@client.call('show.igmp_groups').inspect}\npim4rd's counts: " \
      "#{@client.call('show.igmp_stats').inspect}\npim4r-sim's hosts: #{sim('/api/igmp/hosts').inspect}\n" \
      "pim4r-sim:\n#{File.read(@sim_log)}"
  end

  # GET path, or POST body to it with the header, from inside the sim's
  # namespace; the JSON answer, or a failure with its error.
  def sim(path, body = nil)
    script = <<~RUBY
      u = URI("http://#{API}\#{ARGV[0]}")
      r = ARGV[1].empty? ? Net::HTTP.get_response(u) : Net::HTTP.post(u, ARGV[1], 'X-PIM4R' => 'routescope')
      print r.code, ' ', r.body
    RUBY
    out, err, st = Open3.capture3('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-rnet/http', '-e', script, path,
                                  body ? JSON.generate(body) : '')
    raise "pim4r-sim #{path}: #{err}" unless st.success?

    code, answer = out.split(' ', 2)
    answer = JSON.parse(answer)
    raise "pim4r-sim #{path}: #{code} #{answer['error']}" unless code == '200'

    answer
  end

  def group(address) = @client.call('show.igmp_groups', 'group' => address).first
  def interface = @client.call('show.igmp_interfaces', 'interface' => 'veth0').first
  def stats = @client.call('show.igmp_stats').first

  # Two hosts join; one leaves, and pim4rd's Group-Specific Query is
  # answered by the other, so the group stays: the sim's hosts hear a
  # Query to a group without joining it. Then the last leaves, and the
  # group goes after the Last Member Query Time, 2 s.
  def test_hosts_join_answer_and_leave
    sim('/api/igmp/join', group: G)
    g = wait_for(5, "#{G} learned") { group(G) }
    assert_equal ['exclude', 3], g.values_at('mode', 'compatibility')
    assert_include [H, H2], g['last_reporter']

    sim('/api/igmp/join', group: G, leave: true, hosts: [H])
    wait_for(5, "pim4rd's Group-Specific Query") { stats['sent'].fetch('v3 group query', 0) >= 1 }
    sleep 3
    g = group(G)
    assert_not_nil g, "#{H2} answered, so #{G} stays\n#{diagnostics}"
    assert_equal H2, g['last_reporter']

    sim('/api/igmp/join', group: G, leave: true, hosts: [H2])
    wait_for(6, "#{G} gone") { group(G).nil? }
    assert_equal({}, stats['findings'])
  end

  # pim4rd's clear.igmp drops its state and sends a General Query: the
  # hosts answer within its Max Resp Time, 2 s, and the group is back.
  def test_hosts_answer_a_general_query
    sim('/api/igmp/join', group: G, sources: ['10.9.9.9'])
    wait_for(5, "#{G} learned") { group(G) }
    @client.call('clear.igmp', 'interface' => 'veth0')
    assert_nil group(G)
    g = wait_for(6, "#{G} back") { group(G) }
    assert_equal ['include', ['10.9.9.9']], [g['mode'], g['sources'].map { _1['address'] }]
    assert_operator sim('/api/igmp/hosts')['received'].fetch('v3 query', 0), :>=, 1
  end

  # Faults as the catalog builds them, whole on the wire: a source of
  # 0.0.0.0 and a Report without the Router Alert reach pim4rd as
  # written; a bad checksum is dropped.
  def test_faults
    %w[zero_source no_router_alert bad_checksum].each do |name|
      sim('/api/igmp/fault', case: name, interface: 'veth0', from: H)
    end
    s = wait_for(5, "pim4rd's three findings") { (s = stats)['findings'].size == 3 && s }
    assert_equal({ 'zero_source' => 1, 'no_router_alert' => 1, 'bad_checksum' => 1 }, s['findings'])
    assert_equal 1, s['dropped']
  end

  # A packet as given, its TTL and Router Alert too: a v2 Report with
  # TTL 1 and no Router Alert; pim4rd takes it, a v2 member.
  def test_send
    sim('/api/igmp/send', interface: 'veth0', from: H, router_alert: false,
                          message: { type: 'report', version: 2, group: G })
    g = wait_for(5, "#{G} learned") { group(G) }
    assert_equal [2, H], g.values_at('compatibility', 'last_reporter')
    assert_equal({ 'no_router_alert' => 1 }, stats['findings'])
  end

  # Stopping the hosts: each leaves at once, and pim4rd drops the group.
  def test_stop
    sim('/api/igmp/join', group: G)
    wait_for(5, "#{G} learned") { group(G) }
    assert_equal({ 'stopped' => { 'igmp' => 2 } }, sim('/api/stop', igmp: true))
    wait_for(6, "#{G} gone") { group(G).nil? }
  end

  # ---- behaviours (step 4d, docs/sim.md, "igmp/behave")

  # lower_querier: the sim's router at .2 queries; pim4rd hears it and
  # is querier no more. Stopped, the router's Queries end; pim4rd waits
  # out its Other Querier Present Interval, which this test does not.
  def test_behave_lower_querier
    wait_for(5, 'pim4rd querier') { interface['i_am_querier'] }
    sim('/api/igmp/behave', name: 'lower_querier', interface: 'veth0', address: LOWER)
    i = wait_for(5, "#{LOWER} querier") { (i = interface)['querier'] == LOWER && i }
    assert_false i['i_am_querier']
    assert_operator i['other_querier_expires_in'], :>, 200
    sim('/api/igmp/join', group: G)
    wait_for(5, "#{G} learned while not querier") { group(G) }
    # The lower, it stays querier; it heard the sim's hosts, and the
    # kernel of pim4rd's namespace answer its Query with the link-local
    # groups pim4rd joined, which an IGMP::Router keeps (pim4rd leaves
    # 224.0.0.0/24 out of PIM, not out of IGMP).
    b = sim('/api/igmp/hosts')['behaviours'].first
    assert_equal ['lower_querier', true], b.values_at('name', 'querier')
    assert_include b['groups'], G
    assert_equal({ 'stopped' => 'lower_querier' }, sim('/api/igmp/behave', name: 'lower_querier', stop: true))
  end

  # old_host: the sim's hosts speak v2; pim4rd's group goes to v2 mode.
  # Stopped, they speak v3 again.
  def test_behave_old_host
    sim('/api/igmp/behave', name: 'old_host')
    sim('/api/igmp/join', group: G)
    g = wait_for(5, "#{G} learned") { group(G) }
    assert_equal 2, g['compatibility']
    sim('/api/igmp/behave', name: 'old_host', stop: true)
    assert_equal [3, 3], sim('/api/igmp/hosts')['hosts'].map { _1['compatibility'] }
  end

  # ssm_v2: a v2 Report for an SSM group, which pim4rd ignores (RFC 4604
  # 3.5).
  def test_behave_ssm_v2
    sim('/api/igmp/behave', name: 'ssm_v2', group: '232.1.1.1', hosts: [H])
    wait_for(5, "pim4rd's v2 Report") { stats['received'].fetch('v2 report', 0) >= 1 }
    sleep 0.5
    assert_nil group('232.1.1.1'), diagnostics
  end

end
