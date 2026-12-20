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
require 'net/http'
require 'pim/sim/http'
require 'pim/runtime/clock'
require_relative 'sim_io'

class SimHttp_Test < Test::Unit::TestCase
  include PIM

  POST = { 'x-pim4r' => 'routescope' }.freeze
  NEIGHBOR = '{"interface":"e0","address":"10.1.0.9","static_rps":[{"group":"224.0.0.0/4","rp":"10.1.0.1"}]}'

  def setup
    @io = SimIo.new
    sim = Sim::Injector.new(clock: Runtime::ManualClock.new(100), make_io: ->(**) { @io }, make_mrib: -> { Mrib.new })
    @calls = 0
    @http = Sim::Http.new(sim, on_loop: lambda { |&b|
      @calls += 1
      b.call
    })
  end

  def test_index
    s, a = @http.handle('GET', '/')
    assert_equal 200, s
    assert_equal 'X-PIM4R: routescope', a[:post_header]
    assert_equal %w[/api/behave /api/bsr /api/fault /api/igmp/behave /api/igmp/fault /api/igmp/hosts /api/igmp/join
                    /api/igmp/send /api/join /api/neighbor /api/register /api/send /api/stop],
                 a[:actions].keys
    assert_equal %w[case to], a[:actions]['/api/fault'], 'each with the keys it takes'
    assert_equal %w[case interface from], a[:actions]['/api/igmp/fault']
    assert_equal %w[/api/catalog /api/events /api/igmp/hosts /api/info /api/received /api/sent /api/status], a[:reads]
  end

  # routescope docs/design/pim-views.md, question 1: api.info's shape,
  # each path as a method, so routescope's driver checks its contract
  # as for pim4rd.
  def test_info
    s, a = @http.handle('GET', '/api/info')
    assert_equal 200, s
    assert_equal [PIM::VERSION, 1, 0], a.values_at(:version, :api, :event_seq)
    assert_equal ['GET /api/catalog', 'GET /api/events', 'GET /api/igmp/hosts', 'GET /api/info', 'GET /api/received',
                  'GET /api/sent', 'GET /api/status', 'POST /api/behave', 'POST /api/bsr', 'POST /api/fault',
                  'POST /api/igmp/behave', 'POST /api/igmp/fault', 'POST /api/igmp/hosts', 'POST /api/igmp/join', 'POST /api/igmp/send',
                  'POST /api/join', 'POST /api/neighbor', 'POST /api/register', 'POST /api/send', 'POST /api/stop'],
                 a[:methods]
    assert_equal Sim::Injector::EVENT_KINDS.map(&:to_s), a[:event_kinds]
    assert_equal 1, @calls, 'on the loop'
    @http.handle('POST', '/api/neighbor', POST, NEIGHBOR)
    assert_operator @http.handle('GET', '/api/info')[1][:event_seq], :>, 0, 'the sequence of its last event'
    assert_equal 405, @http.handle('POST', '/api/info', POST)[0]
  end

  # /api/igmp/hosts is both: a GET reads the hosts, a POST starts some,
  # with the header like any POST.
  def test_a_path_both_read_and_posted
    s, a = @http.handle('GET', '/api/igmp/hosts')
    assert_equal [200, []], [s, a[:hosts]]
    assert_equal 403, @http.handle('POST', '/api/igmp/hosts', {}, '{}')[0]
    s, a = @http.handle('POST', '/api/igmp/hosts', POST, '{"interface": "eth1"}')
    assert_equal [400, 'address is required'], [s, a[:error]]
    s, a = @http.handle('DELETE', '/api/igmp/hosts')
    assert_equal [405, '/api/igmp/hosts is a GET or a POST'], [s, a[:error]]
    assert_equal [405, '/api/igmp/join is a POST'], @http.handle('GET', '/api/igmp/join').then { [_1[0], _1[1][:error]] }
  end

  def test_reads_run_on_the_loop
    %w[/api/status /api/sent /api/received /api/catalog /api/events?since=0 /api/info].each do |path|
      assert_equal 200, @http.handle('GET', path)[0], path
    end
    assert_equal 6, @calls
  end

  # routescope docs/design/pim-sm.md, "The injector": without the
  # header, 403.
  def test_a_post_needs_the_header
    s, a = @http.handle('POST', '/api/neighbor', {}, NEIGHBOR)
    assert_equal 403, s
    assert_match(/X-PIM4R: routescope/, a[:error])
    assert_equal 403, @http.handle('POST', '/api/neighbor', { 'x-pim4r' => 'other' }, NEIGHBOR)[0]
    assert_equal 0, @calls
    assert_empty @io.sent
  end

  def test_actions
    s, a = @http.handle('POST', '/api/neighbor', POST, NEIGHBOR)
    assert_equal [200, '10.1.0.9'], [s, a[:address]]
    assert_equal 409, @http.handle('POST', '/api/neighbor', POST, NEIGHBOR)[0]
    assert_equal 200, @http.handle('POST', '/api/fault', POST, '{"case":"bad_version","to":"10.1.0.1"}')[0]
    assert_equal 200, @http.handle('POST', '/api/join', POST, '{"group":"239.1.1.1","upstream":"10.1.0.1"}')[0]
    assert_equal 200, @http.handle('POST', '/api/register', POST, '{"source":"10.9.9.9","group":"239.1.1.1","rp":"10.1.0.1"}')[0]
    assert_equal 200, @http.handle('POST', '/api/behave', POST, '{"name":"silent"}')[0]
    assert_equal 409, @http.handle('POST', '/api/bsr', POST, '{}')[0], 'a script runs'
    assert_equal 200, @http.handle('POST', '/api/stop', POST, '{"script":true}')[0]
    assert_equal 200, @http.handle('POST', '/api/bsr', POST, '{"candidate_rp":{"address":"10.1.0.9"}}')[0]
    assert_equal 200, @http.handle('POST', '/api/stop', POST, '')[0]
  end

  def test_wrong_method_path_and_body
    assert_equal 405, @http.handle('POST', '/api/status', POST)[0]
    assert_equal 405, @http.handle('GET', '/api/send')[0]
    assert_equal 404, @http.handle('GET', '/api/nope')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, 'not json')[0]
    assert_equal 400, @http.handle('POST', '/api/send', POST, '[1]')[0]
    assert_equal 400, @http.handle('POST', '/api/neighbor', POST, '{"interface":"e0","address":"x"}')[0]
    assert_equal 400, @http.handle('POST', '/api/neighbor', POST, '{"interface":"e0","address":"10.1.0.9","colour":1}')[0]
    assert_equal 400, @http.handle('POST', '/api/fault', POST, '{"case":"bad_version","to":"10.1.0.1"}')[0], 'no neighbor'
    assert_equal 400, @http.handle('GET', '/api/events?since=x')[0]
  end

  # An action only from the loopback: on another bind, reads answer any
  # address and actions are refused, so no one on the segment drives the
  # lab's injector.
  def test_actions_only_from_the_loopback
    s, a = @http.handle('POST', '/api/neighbor', POST, NEIGHBOR, peer: '10.0.0.5')
    assert_equal [403, 'an action is taken from the loopback only, not from 10.0.0.5: reach pim4r-sim with docker exec'],
                 [s, a[:error]]
    assert_equal 403, @http.handle('POST', '/api/igmp/send', POST, '{}', peer: 'fe80::1')[0]
    assert_equal 200, @http.handle('GET', '/api/status', {}, '', peer: '10.0.0.5')[0]
    %w[127.0.0.1 127.0.0.2 ::1 ::ffff:127.0.0.1].each do |peer|
      assert_equal 200, @http.handle('POST', '/api/stop', POST, '', peer: peer)[0], peer
    end
    assert_equal 'loopback', @http.index[1][:actions_from]
  end

  # On a bind of every address, a request from this machine's own
  # address on the segment arrives from it, not from the loopback.
  def test_a_socket_from_another_address
    addr = Socket.ip_address_list.find { _1.ipv4? && !_1.ipv4_loopback? }&.ip_address
    omit 'no IPv4 address but the loopback' unless addr
    http = Sim::Http.new(@http.injector, bind: '0.0.0.0', port: 0).start
    ask = lambda do |host, method, path|
      Net::HTTP.start(host, http.port) { |h| h.send_request(method, path, method == 'POST' ? '{}' : nil, 'X-PIM4R' => 'routescope') }
    end
    assert_equal '403', ask.call(addr, 'POST', '/api/stop').code
    assert_equal '200', ask.call(addr, 'GET', '/api/status').code
    assert_equal '200', ask.call('127.0.0.1', 'POST', '/api/stop').code
  ensure
    http&.stop
  end

  def test_address
    assert_equal({ bind: '127.0.0.1', port: 8080 }, Sim::Http.address('8080'))
    assert_equal({ bind: '0.0.0.0', port: 1 }, Sim::Http.address('0.0.0.0:1'))
    assert_equal({ bind: '::1', port: 2 }, Sim::Http.address('[::1]:2'))
    assert_raise(ArgumentError) { Sim::Http.address('x') }
  end
end
