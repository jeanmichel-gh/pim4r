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

require 'json'
require 'socket'
require 'test/unit'
require 'pim/kernel_mrib'
require 'pim/producers'

# PIM::Producers: the metric from ospfd's and isis4rd's own answers,
# held to the preference and metric FRR's pimd asserts with for the same
# routes (test/fixtures/producers, recorded by its record.sh), and how it
# asks: once until a change, again after a failure, nil when it cannot.
class Producers_Test < Test::Unit::TestCase
  include PIM

  DIR = File.expand_path('../fixtures/producers', __dir__)
  OSPFD = JSON.parse(File.read("#{DIR}/ospfd-routes.json"))
  ISISD = JSON.parse(File.read("#{DIR}/isisd-routes.json"))

  # A connection whose answer is already written: the request it gets is
  # kept, to be read with #request.
  class Answering
    attr_reader :opened

    def initialize(answers) = (@answers = answers) && (@opened = Hash.new(0)) && (@peers = [])

    def call(path)
      @opened[path] += 1
      a = @answers.fetch(path)
      raise a if a.is_a?(Class)

      ours, theirs = UNIXSocket.pair
      theirs.write("#{a.is_a?(String) ? a : JSON.generate(a)}\n") if a
      @peers << theirs
      ours
    end

    def request = JSON.parse(@peers.last.gets)

    # Whether Producers closed its end: the peer then reads EOF.
    def closed?
      peer = @peers.last
      peer.gets if peer.wait_readable(0.5)
      peer.wait_readable(0.5) && peer.read_nonblock(1, exception: false).nil?
    end
  end

  def producers(answers, **opts)
    connect = Answering.new(answers)
    [Producers.new({ 89 => [:ospfd, 'o'], 187 => [:isisd, 'i'] }, connect: connect, **opts), connect]
  end

  def route(prefix, protocol) = Netlink::Route.new(IPAddr.new(prefix), protocol, 254, 1, nil, [[2, '10.0.60.1']])

  # The kernel's selected route per prefix in P, from `ip -N route`:
  # the lowest priority, 0 when none is printed.
  def kernel
    File.readlines("#{DIR}/kernel-routes.txt").map(&:split).group_by(&:first).transform_values do |lines|
      line = lines.min_by { |l| (i = l.index('metric')) ? l[i + 1].to_i : 0 }
      prefix = line[0].include?('/') ? line[0] : "#{line[0]}/32"
      route(prefix, line[line.index('proto') + 1].to_i)
    end
  end

  # FRR's `show ip pim assert-metric` on F1: source => [pref, metric].
  def frr
    File.readlines("#{DIR}/frr-assert-metric.txt").drop(1).to_h do |l|
      f = l.split
      [f[2], [f[5].to_i, f[6].to_i]]
    end
  end

  # What P's link at cost 1 adds to F1's metric: nothing for the E2 route
  # (F2.conf redistributes 10.0.98.0/24 as type 2, whose metric is its
  # type-2 cost at every router), 1 for every other route.
  ONE_HOP = Hash.new(1).merge('10.0.98.50' => 0).freeze

  # P is F1's neighbor at cost 1 in OSPF and IS-IS: for each source, P's
  # preference is FRR's, and its metric FRR's with the link's cost added.
  def test_the_producers_metrics_are_frrs_assert_metrics
    pr, = producers({ 'o' => { id: 1, result: OSPFD }, 'i' => { id: 1, result: ISISD } })
    nl = Struct.new(:routes) do
      def route(a) = routes.values.select { _1.prefix.include?(IPAddr.new(a)) }.max_by { _1.prefix.prefix }
      def links = { 2 => 'wo' }
    end.new(kernel)
    mrib = KernelMrib.new(netlink: nl, metric: pr)
    assert_equal 4, frr.size
    frr.each do |source, (pref, metric)|
      r = mrib.lookup(source)
      assert_equal [pref, metric + ONE_HOP[source]], [r.pref, r.metric], source
    end
    assert_equal [89, 89, 89, 187], %w[10.0.99.50 10.0.98.50 10.0.96.50 10.0.95.50].map { mrib.lookup(_1).protocol }
  end

  def test_an_ext2_route_is_its_type2_cost
    row = OSPFD['routes'].find { _1['prefix'] == '10.0.98.0/24' }
    assert_equal ['ext2', 18, 50], row.values_at('path_type', 'cost', 'type2_cost')
    assert_equal 50, Producers.ospfd(OSPFD, '10.0.98.0/24')
    assert_equal 48, Producers.ospfd(OSPFD, '10.0.96.0/24'), 'ext1: its cost'
    assert_equal 18, Producers.ospfd(OSPFD, '10.0.99.0/24')
    assert_nil Producers.ospfd(OSPFD, '192.0.2.0/24')
  end

  def test_isis_takes_level_1_before_level_2
    rows = [{ 'level' => 2, 'prefix' => '10.9.0.0/24', 'metric' => 5 },
            { 'level' => 1, 'prefix' => '10.9.0.0/24', 'metric' => 30 }]
    assert_equal 30, Producers.isisd(rows, '10.9.0.0/24')
    assert_equal 5, Producers.isisd(rows.first(1), '10.9.0.0/24')
    assert_equal 15, Producers.isisd(ISISD, '10.0.95.0/24')
    assert_nil Producers.isisd(ISISD, '192.0.2.0/24')
  end

  def test_it_asks_show_routes_once_until_a_change
    pr, c = producers({ 'o' => { id: 1, result: OSPFD } })
    assert_equal 18, pr.call(route('10.0.99.0/24', 89))
    assert_equal({ 'id' => 1, 'method' => 'show.routes', 'params' => {} }, c.request)
    assert_equal 50, pr.call(route('10.0.98.0/24', 89))
    assert_equal 1, c.opened['o']
    pr.changed
    pr.call(route('10.0.99.0/24', 89))
    assert_equal 2, c.opened['o']
  end

  # ospfv2's ospfd writes protocol 89 and answers on its default socket;
  # isis's isisd 187 on its own.
  def test_the_default_producers
    assert_equal({ 89 => [:ospfd, '/run/ospfv2/ospfd.sock'], 187 => [:isisd, '/run/isis4r/isisd.sock'] },
                 Producers::DEFAULT)
    assert_equal [110, 115], Producers::DEFAULT.keys.map { KernelMrib::PREFERENCES.fetch(_1) }
  end

  def test_each_connection_is_closed
    pr, c = producers({ 'o' => { id: 1, result: OSPFD } })
    pr.call(route('10.0.99.0/24', 89))
    assert c.closed?
  end

  def test_another_producer_is_not_asked
    pr, c = producers({})
    assert_nil pr.call(route('10.0.99.0/24', 188))
    assert_equal({}, c.opened)
  end

  def test_a_producer_that_cannot_answer_is_unavailable_and_asked_again
    pr, c = producers({ 'o' => Errno::ENOENT })
    assert_nil pr.call(route('10.0.99.0/24', 89))
    assert_match(/\Ao: .*No such file/, pr.errors[89])
    assert_nil pr.call(route('10.0.99.0/24', 89))
    assert_equal 2, c.opened['o'], 'a failure is not kept'
  end

  def test_an_error_a_bad_line_and_silence_are_unavailable
    { { id: 1, error: 'unknown method show.routes' } => /unknown method/, 'not json' => /unexpected/,
      nil => /no answer/ }.each do |answer, why|
      pr, = producers({ 'o' => answer }, timeout: 0.05)
      assert_nil pr.call(route('10.0.99.0/24', 89)), answer.inspect
      assert_match why, pr.errors[89]
    end
  end

  def test_an_answer_clears_the_last_error
    pr, = producers({ 'o' => Errno::ECONNREFUSED })
    pr.call(route('10.0.99.0/24', 89))
    assert pr.errors.key?(89)
    pr.instance_variable_get(:@connect).instance_variable_get(:@answers)['o'] = { id: 1, result: OSPFD }
    assert_equal 18, pr.call(route('10.0.99.0/24', 89))
    assert_equal({}, pr.errors)
  end
end
