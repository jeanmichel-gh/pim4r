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

# exe/pim4r-sim against exe/pim4rd over real sockets (step 7a, docs/sim.md):
# each in a network namespace of its own, on one veth pair, pim4rd the
# RP of every group. The sim's API is driven over HTTP inside its
# namespace, as routescope drives it in a lab. Root, no FRR.
#
#   p veth0 10.1.0.1 (pim4rd, RP) -- veth0 10.1.0.9 s (pim4r-sim)
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/sim_test.rb
class KernelSim_Test < Test::Unit::TestCase
  include Pim4rds

  R = '10.1.0.1'
  ME = '10.1.0.9'
  G = '239.1.1.1'
  S = '10.9.9.9'
  API = '127.0.0.1:18079'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('sm')
    @net.link(:p, 'veth0', "#{R}/24", :s, 'veth0', "#{ME}/24")
    @client = pim4rd(:p, interfaces: { veth0: { address: R, hello_period: 1, holdtime: 60 } }, addresses: [R],
                         static_rps: [{ group: '224.0.0.0/4', rp: R }])
    @sim_log = File.join(@pim4rd_dir, 'sim.log')
    @sim = Process.spawn('ip', 'netns', 'exec', @net.name(:s), RbConfig.ruby, '-I', Netns::ROOT,
                         "#{Netns::ROOT}/exe/pim4r-sim", '--api', API, '--debug', %i[out err] => @sim_log)
    wait_for(30, 'pim4r-sim') { sim('/api/status') rescue nil }
    sim('/api/neighbor', interface: 'veth0', address: ME, hello_period: 1, holdtime: 60,
                         static_rps: [{ group: '224.0.0.0/4', rp: R }])
    wait_for(15, 'each the neighbor of the other') do
      neighbors(@client) == [ME] && sim('/api/status').dig('neighbor', 'neighbors').map { _1['address'] } == [R]
    end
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

  def diagnostics = "pim4r-sim:\n#{File.read(@sim_log)}\npim4rd:\n#{File.read(File.join(@pim4rd_dir, 'p.log'))}"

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

  def downstream(kind)
    @client.call('show.mroutes', 'group' => G).find { _1['kind'] == kind }&.dig('downstream')
  end

  # Registers first: with nobody joined, the RP's inherited_olist(S,G)
  # is empty, so it stops each one (7761 4.4.2). After a Join(*,G) it
  # would forward them instead, and stop them only once on the SPT.
  def test_registers_a_kept_join_and_a_fault
    sim('/api/register', source: S, group: G, rp: R, count: 2, interval: 0.5)
    stops = wait_for(5, 'two Register-Stops') do
      s = sim('/api/received')['register_stops']
      s.size >= 2 && s
    end
    assert_equal [{ 'from' => R, 'source' => S, 'group' => G }] * 2, stops.first(2)

    sim('/api/join', group: G, upstream: R, keep: true)
    wait_for(5, "pim4rd's (*,G) Join state on veth0") { downstream('star_g')&.map { _1['state'] } == ['join'] }

    assert_equal 'keep_first', sim('/api/fault', case: 'too_many_prunes', to: R)['action']
    wait_for(5, "pim4rd's finding") { File.read(File.join(@pim4rd_dir, 'p.log')).include?('too_many_prunes') }
  end

  def test_stop_ends_the_neighbor_at_once
    assert_equal({ 'stopped' => 'neighbor', 'address' => ME }, sim('/api/stop', {}))
    wait_for(2, "pim4rd forgets the sim, Holdtime 0, not 60 s") { neighbors(@client).empty? }
  end
end
