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
require 'tmpdir'
require 'json'
require 'pim4r'
require 'pim/runtime/clock'
require 'pim/daemon/runner'
require 'pim/daemon/api'

# The API's methods on a Runner that is not started, so each call runs
# inline on the manual clock. The socket and the stream are in
# test/functional/programs_test.rb.
class DaemonApi_Test < Test::Unit::TestCase
  include PIM

  class Io
    def act(_actions) = nil
  end

  def setup
    @clock = Runtime::ManualClock.new(100)
    config = Daemon::Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1' } },
                                'static_rps' => [{ 'group' => '239.0.0.0/8', 'rp' => '10.255.0.1' }],
                                'static_joins' => [{ 'interface' => 'eth1', 'group' => '239.1.1.1' }])
    mrib = Mrib.new
    mrib.add('10.255.0.0/24', interface: 'eth1', next_hop: '10.0.12.2', pref: 110, metric: 20)
    @core = Daemon::Core.new(config: config, clock: @clock, mrib: mrib, producers: Producers.new({}))
    @core.start
    @runner = Daemon::Runner.new(core: @core, io: Io.new)
    @api = Daemon::Api.new(@runner, path: "\0pim4rd-unit")
  end

  def call(method, params = {})
    JSON.parse(JSON.generate(@api.handle({ 'id' => 1, 'method' => method, 'params' => params })))
  end

  # routescope docs/design/api-contract.md: the version, methods and
  # event kinds.
  def test_api_info_for_routescopes_contract
    r = call('api.info')['result']
    assert_equal PIM::VERSION, r['version']
    assert_equal %w[api.info clear.igmp events.subscribe events.unsubscribe policy.spt_switch show.bsr
                    show.configuration show.igmp_groups show.igmp_interfaces show.igmp_stats show.interfaces
                    show.mfc show.mroutes show.neighbors show.policy show.rp show.rpf], r['methods']
    assert_equal %w[neighbor dr join_prune mroute register assert mrib_unavailable finding mfc spt rpf_missing bsr rp
                    igmp policy overflow], r['event_kinds']
  end

  # policy.spt_switch and show.policy (routescope
  # docs/design/multicast-sources.md, topic 0): the policy in use, the
  # file's beside it, and back again.
  def test_the_spt_policy_changed_and_shown
    assert_equal({ 'spt_switch' => 'first_packet', 'file' => { 'spt_switch' => 'first_packet' }, 'changed' => false },
                 call('show.policy')['result'])
    assert_equal({ 'spt_switch' => 'never', 'was' => 'first_packet', 'file' => 'first_packet' },
                 call('policy.spt_switch', 'value' => 'never')['result'])
    assert_equal :never, @core.tree.spt_switch
    assert_equal({ 'spt_switch' => 'never', 'file' => { 'spt_switch' => 'first_packet' }, 'changed' => true },
                 call('show.policy')['result'])
    assert_equal 'first_packet', call('show.configuration')['result']['spt_switch'], 'the file stays the file'
    call('policy.spt_switch', 'value' => 'first_packet')
    assert_false call('show.policy')['result']['changed']
  end

  def test_a_bad_spt_policy_is_refused_and_changes_nothing
    assert_match(/needs value: first_packet or never/, call('policy.spt_switch')['error'])
    assert_match(/value is first_packet or never, not "later"/, call('policy.spt_switch', 'value' => 'later')['error'])
    assert_equal :first_packet, @core.tree.spt_switch
  end

  def test_the_shows
    assert_equal [], call('show.neighbors')['result']
    assert_equal 'eth1', call('show.interfaces')['result'].first['name']
    assert_equal [{ 'group' => '239.0.0.0/8', 'rp' => '10.255.0.1', 'priority' => 0, 'origin' => 'static',
                    'i_am_rp' => false }], call('show.rp')['result']
    assert_equal ['10.255.0.1'], call('show.rpf')['result'].map { _1['address'] }
    assert_equal 'eth1', call('show.rpf', 'address' => '10.255.0.1')['result'].first['interface']
    assert_equal [['star_g', '239.1.1.1']], call('show.mroutes')['result'].map { _1.values_at('kind', 'group') }
    assert_equal [], call('show.mroutes', 'group' => '239.9.9.9')['result']
    assert_equal '10.0.12.1', call('show.configuration')['result'].dig('interfaces', 'eth1', 'address')
    assert_equal({ 'state' => 'accept_any', 'bsr' => nil, 'priority' => nil, 'i_am_bsr' => false, 'bootstrap_timer' => nil,
                   'candidate_bsr' => nil, 'candidate_rp' => nil, 'c_rp_set' => [], 'fragments' => 0, 'dropped' => {} },
                 call('show.bsr')['result'])
  end

  # show.mfc, one group's entries or all of them.
  def test_show_mfc_by_group
    @core.upcall(:nocache, 'eth1', '10.255.0.5', '239.1.1.1')
    assert_equal [%w[10.255.0.5 239.1.1.1]], call('show.mfc')['result'].map { _1.values_at('source', 'group') }
    assert_equal 1, call('show.mfc', 'group' => '239.1.1.1')['result'].size
    assert_equal [], call('show.mfc', 'group' => '239.9.9.9')['result']
  end

  def test_show_neighbors_of_one_interface
    hello = Hello.new(options: [{ type: :holdtime, value: 105 }]).encode
    packet = [0x45, 0, 20 + hello.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
             IPAddr.new('10.0.12.2').hton << IPAddr.new('224.0.0.13').hton << hello
    @core.receive('eth1', packet)
    assert_equal ['10.0.12.2'], call('show.neighbors', 'interface' => 'eth1')['result'].map { _1['address'] }
    assert_equal [], call('show.neighbors', 'interface' => 'eth9')['result']
  end

  def test_a_bad_request_is_answered
    assert_match(/unknown method "show.foo"/, call('show.foo')['error'])
    assert_match(/is a stream/, call('events.subscribe')['error'])
    assert_match(/not an IPv4 address|invalid address/, call('show.rpf', 'address' => 'x')['error'])
  end

  # A pathname socket: an Api that could not bind it does not delete the
  # one another pim4rd answers on.
  def test_a_failed_bind_leaves_the_others_socket
    Dir.mktmpdir do |d|
      path = File.join(d, 'pim4rd.sock')
      first = Daemon::Api.new(@runner, path: path).start
      second = Daemon::Api.new(@runner, path: path)
      assert_raise(Daemon::Api::InUse) { second.start }
      second.stop
      assert File.socket?(path), 'the first one still answers there'
      first.stop
      refute File.exist?(path), 'its own goes when it stops'
    end
  end
end
