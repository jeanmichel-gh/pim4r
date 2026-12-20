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
require 'pim4r'
require 'pim/daemon/config'

# pim4rd's file: what it takes, its defaults, and each refusal by name.
class DaemonConfig_Test < Test::Unit::TestCase
  Config = PIM::Daemon::Config

  def config(more = {}) = Config.new({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1' } } }.merge(more))

  def refused(more, message)
    e = assert_raise(Config::Error) { config(more) }
    assert_match(message, e.message)
  end

  def test_only_interfaces_is_needed
    c = config
    i = c.interfaces['eth1']
    assert_equal ['10.0.12.1', 1, 30, 105, 0.5, 2.5, false, []],
                 [i.address, i.dr_priority, i.hello_period, i.holdtime, i.propagation_delay, i.override_interval,
                  i.point_to_point, i.secondary]
    assert_equal ['@pim4rd', [], [], nil, []], [c.socket, c.addresses, c.static_rps, c.ssm, c.static_joins]
    assert_equal({ policy: :rfc, period: 60, addresses: [], keepalive_period: 210, register_suppression_time: 60,
                   register_probe_time: 5, spt_switch: :first_packet, assert_time: 180, assert_override_interval: 3 },
                 c.tree_options)
    assert_raise_message('interfaces is needed') { Config.new({}) }
  end

  def test_a_whole_file
    Dir.mktmpdir do |d|
      File.write("#{d}/r.yml", <<~YAML)
        socket: /run/pim4rd.sock
        interfaces:
          eth1: { address: 10.0.12.1, dr_priority: 7, hello_period: 10, point_to_point: true, secondary: [10.0.12.5] }
          eth2: { address: 10.0.98.1 }
        addresses: [10.255.0.1]
        static_rps:
          - { group: 239.0.0.0/8, rp: 10.255.0.1, priority: 2 }
        ssm: [232.0.0.0/8]
        static_joins:
          - { interface: eth2, group: 232.1.1.1, source: 10.0.99.50 }
          - { interface: eth2, group: 239.1.1.1 }
        spt_switch: never
        policy: strict
        preferences: { 89: 120 }
        producers:
          89: { kind: ospfd, socket: /run/ospfd.sock }
      YAML
      c = Config.load("#{d}/r.yml")
      assert_equal [7, 10, 35, true, ['10.0.12.5']],
                   c.interfaces['eth1'].to_h.values_at(:dr_priority, :hello_period, :holdtime, :point_to_point, :secondary)
      assert_equal [{ group: '239.0.0.0/8', rp: '10.255.0.1', priority: 2 }], c.static_rps
      assert_equal [{ interface: 'eth2', group: '232.1.1.1', source: '10.0.99.50' }, { interface: 'eth2', group: '239.1.1.1' }],
                   c.static_joins
      assert_equal [['232.0.0.0/8'], :never, :strict, { 89 => 120 }, { 89 => [:ospfd, '/run/ospfd.sock'] }],
                   [c.ssm, c.spt_switch, c.policy, c.preferences, c.producers]
      assert_equal({ kind: :ospfd, socket: '/run/ospfd.sock' }, c.to_hash[:producers][89])
      assert_equal '/run/pim4rd.sock', Config.socket_path(c.socket)
    end
  end

  def test_the_socket_path
    assert_equal "\0pim4rd", Config.socket_path('@pim4rd')
  end

  def test_unknown_keys_are_refused_by_name
    refused({ 'hello' => 1 }, /unknown key hello/)
    refused({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'mtu' => 1 } } }, /unknown eth1 key mtu|unknown .*mtu/)
    refused({ 'static_rps' => [{ 'group' => '224.0.0.0/4', 'rp' => '10.0.0.1', 'bidir' => true }] }, /bidir/)
    refused({ 'producers' => { 89 => { 'kind' => 'ospfd', 'socket' => '/x', 'port' => 1 } } }, /port/)
  end

  def test_values_are_checked
    refused({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.0/24' } } }, /not an IPv4 address/)
    refused({ 'interfaces' => { 'eth1' => {} } }, /address/)
    refused({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'dr_priority' => -1 } } }, /dr_priority/)
    refused({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'point_to_point' => 'yes' } } }, /true or false/)
    refused({ 'interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'hello_period' => 20_000 } } }, /hello_period 20000 is not a whole number from 1 to 18000/)
    refused({ 'static_rps' => [{ 'group' => '10.0.0.0/8', 'rp' => '10.0.0.1' }] }, /not multicast/)
    refused({ 'static_joins' => [{ 'interface' => 'eth1', 'group' => '232.0.0.0/8' }] }, /a range, not a group/)
    refused({ 'static_joins' => [{ 'interface' => 'eth9', 'group' => '232.1.1.1' }] }, /eth9 is not among the interfaces/)
    refused({ 'spt_switch' => 'later' }, /spt_switch is first_packet or never/)
    refused({ 'policy' => 'loose' }, /policy is/)
    refused({ 'assert_override_interval' => 180 }, /under assert_time/)
    refused({ 'register_probe_time' => 30 }, /under half the register_suppression_time/)
    refused({ 'preferences' => { 300 => 1 } }, /rtm_protocol/)
    refused({ 'producers' => { 89 => { 'kind' => 'bird', 'socket' => '/x' } } }, /kind is ospfd or isisd/)
    refused({ 'producers' => { 89 => { 'kind' => 'ospfd' } } }, /socket is needed/)
  end

  # RFC 5059's defaults: a C-BSR at priority 64 with a hash mask length
  # of 30; a C-RP for 224.0.0.0/4 at priority 192, holdtime 150.
  def test_candidates_and_their_defaults
    c = config('addresses' => ['10.255.0.1'], 'candidate_bsr' => { 'address' => '10.255.0.1' },
               'candidate_rp' => { 'address' => '10.0.12.1' })
    assert_equal({ address: '10.255.0.1', priority: 64, hash_mask_len: 30 }, c.candidate_bsr)
    assert_equal({ address: '10.0.12.1', groups: ['224.0.0.0/4'], priority: 192, holdtime: 150 }, c.candidate_rp)
    assert_equal c.candidate_rp, c.to_hash[:candidate_rp]
    assert_nil config.candidate_bsr
    assert_nil config.candidate_rp
  end

  def test_candidates_are_checked
    refused({ 'candidate_bsr' => { 'address' => '10.9.9.9' } }, "candidate_bsr: 10.9.9.9 is not one of this router's addresses")
    refused({ 'candidate_rp' => { 'address' => '10.9.9.9' } }, "candidate_rp: 10.9.9.9 is not one of this router's addresses")
    refused({ 'candidate_bsr' => { 'priority' => 1 } }, /address is needed/)
    refused({ 'candidate_bsr' => { 'address' => '10.0.12.1', 'hash_mask_len' => 33 } }, /hash_mask_len 33/)
    refused({ 'candidate_bsr' => { 'address' => '10.0.12.1', 'zone' => 1 } }, /zone/)
    refused({ 'candidate_rp' => { 'address' => '10.0.12.1', 'groups' => ['10.0.0.0/8'] } }, /not multicast/)
    refused({ 'candidate_rp' => { 'address' => '10.0.12.1', 'groups' => [] } }, 'candidate_rp: groups is empty')
    refused({ 'candidate_rp' => { 'address' => '10.0.12.1', 'holdtime' => 0 } }, /holdtime 0/)
    refused({ 'candidate_rp' => { 'address' => '10.0.12.1', 'priority' => 256 } }, /priority 256/)
  end

  def test_a_file_that_is_not_yaml_or_not_there
    assert_raise(Config::Error) { Config.load('/nonexistent/r.yml') }
    Dir.mktmpdir do |d|
      File.write("#{d}/r.yml", "interfaces: [\n")
      assert_raise(Config::Error) { Config.load("#{d}/r.yml") }
      File.write("#{d}/r.yml", "- 1\n")
      assert_raise_message('the file is not a YAML mapping') { Config.load("#{d}/r.yml") }
    end
  end

  # IGMP on an interface (docs/igmp.md): off unless given; true for the
  # defaults; each value checked, with RFC 9776 section 8's rules.
  def test_igmp
    c = Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1' } })
    assert_nil c.interfaces['eth1'].igmp
    c = Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'igmp' => true } })
    assert_equal({ version: 3, older_hosts: true, policy: :rfc, max_groups: 0,
                   timers: { robustness: 2, query_interval: 125, query_response_interval: 10.0,
                             last_member_query_interval: 1.0 } }, c.interfaces['eth1'].igmp)
    c = Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'igmp' => {
                     'version' => 2, 'older_hosts' => false, 'robustness' => 3, 'query_interval' => 60,
                     'query_response_interval' => 5, 'last_member_query_interval' => 0.5,
                     'last_member_query_count' => 4, 'startup_query_interval' => 15, 'startup_query_count' => 3,
                     'policy' => 'strict', 'max_groups' => 100 } } })
    i = c.interfaces['eth1'].igmp
    assert_equal [2, false, :strict, 100], [i[:version], i[:older_hosts], i[:policy], i[:max_groups]]
    assert_equal({ robustness: 3, query_interval: 60, query_response_interval: 5.0, last_member_query_interval: 0.5,
                   last_member_query_count: 4, startup_query_interval: 15.0, startup_query_count: 3 }, i[:timers])
    assert_equal i, c.to_hash[:interfaces]['eth1'][:igmp]
  end

  def test_igmp_is_checked
    bad = lambda do |igmp, message|
      e = assert_raise(Config::Error) { Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'igmp' => igmp } }) }
      assert_match message, e.message
    end
    bad.call({ 'version' => 1 }, /interface eth1 igmp: version 1 is not a whole number from 2 to 3/)
    bad.call({ 'querier' => true }, /unknown interface eth1 igmp key querier/)
    bad.call({ 'robustness' => 0 }, /robustness 0/)
    bad.call({ 'query_interval' => 10, 'query_response_interval' => 10 }, /query_response_interval 10.0 is not below query_interval 10 \(8.3\)/)
    bad.call({ 'query_response_interval' => 4000 }, /is not seconds from 0.1 to 3174.4/)
    bad.call({ 'policy' => 'loose' }, /policy is rfc or strict or lenient/)
    bad.call('yes', /is not a mapping/)
  end

  # A time no Query can carry is refused, at the version that sends it:
  # v3's QQIC and Max Resp Code have steps past 12.7 s and 128 s (RFC
  # 9776 4.1.1, 4.1.7); v2's Max Resp Time is tenths to 25.5 s and it
  # sends no Query Interval (RFC 2236 2.2).
  def test_igmp_times_a_query_can_carry
    file = ->(igmp) { Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.12.1', 'igmp' => igmp } }) }
    bad = lambda do |igmp, message|
      e = assert_raise(Config::Error) { file.call(igmp) }
      assert_match message, e.message
    end
    bad.call({ 'query_interval' => 129 }, /interface eth1 igmp: query_interval 129 s: no QQIC gives it \(RFC 9776 4.1.7\)/)
    bad.call({ 'last_member_query_interval' => 13.3 }, /interface eth1 igmp: last_member_query_interval 13.3 s: no v3 Max Resp Code/)
    bad.call({ 'version' => 2, 'query_response_interval' => 25.6 }, /query_response_interval 25.6 s: no v2 Max Resp Code/)
    assert_equal 128, file.call({ 'query_interval' => 128 }).interfaces['eth1'].igmp[:timers][:query_interval]
    assert_equal 129, file.call({ 'version' => 2, 'query_interval' => 129 }).interfaces['eth1'].igmp[:timers][:query_interval]
    assert_equal 25.6, file.call({ 'query_response_interval' => 25.6 }).interfaces['eth1'].igmp[:timers][:query_response_interval]
    assert_equal 13.3, file.call({ 'version' => 2, 'last_member_query_interval' => 13.3 })
                           .interfaces['eth1'].igmp[:timers][:last_member_query_interval]
  end
end
