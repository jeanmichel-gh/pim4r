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
require 'pim4r'
require_relative '../support/net'
require_relative '../support/routes'

# The property of routescope docs/design/pim-sm.md, "Tests", on random
# topologies: once quiet, every receiver gets each packet once, and
# none goes where nobody joined.
#
# Each seed makes a network on Net: four to seven routers joined by a
# random tree of links, one to three more links, so the source tree and
# the RP tree can part, and a LAN of three routers, two one time in two
# from six routers, so an Assert can happen. Each router has a host
# LAN of its own. One router's loopback is the RP for 224/4. One or two
# sources send to an ASM group, one of them to an SSM group too; some
# routers have receivers, of the ASM group, of the SSM group, or of the
# ASM group but one source. Each router switches to the SPT on the
# first packet, or never. The unicast routes come from Routes, each
# router ranking its equal-cost next hops at random, so routers on one
# LAN may choose different upstreams and assert.
#
# Every source sends one packet a second for PACKETS seconds. The
# packets of the last QUIET seconds are checked:
#
# - each receiver LAN gets each packet it wants once, and no other;
# - a router forwards a packet onto a LAN only when a receiver there
#   wants it or a router there forwards it on;
# - no router forwards one packet twice;
# - when the RP switches to the SPT, nothing is registered or
#   decapsulated: once quiet, the RP has either joined the source or
#   sent a Register-Stop.
#
# An RP that never switches is left out of the last: RFC 7761 4.4.2
# sends a Register-Stop only when SPTbit(S,G) is set, or when
# SwitchToSptDesired(S,G) holds and inherited_olist(S,G) is empty. With
# neither, the source's DR registers for as long as it sends, even when
# the RP has nobody to give the packets to (seed 4).
#
# PIM4R_PROPERTY_SEEDS=N runs N seeds from 1; PIM4R_PROPERTY_SEED=S runs
# seed S alone, to see one that failed.
class Property_Test < Test::Unit::TestCase
  G = '239.1.1.1'
  SSM_G = '232.1.1.1'
  PACKETS = 240
  QUIET = 120
  SEEDS = Integer(ENV.fetch('PIM4R_PROPERTY_SEEDS', '10'))

  Topology = Struct.new(:routers, :weights, :rp, :sources, :receivers, :spt, :rank, :via, keyword_init: true) do
    def to_s
      lines = routers.map do |name, r|
        ports = r[:interfaces].map { |i, (a, lan)| "#{i} #{a} #{lan}(#{weights[lan]})" }.join(', ')
        "  #{name} #{spt[name]}: #{ports}"
      end
      [*lines, "  RP #{rp}", "  sources #{sources.inspect}", "  receivers #{receivers.inspect}",
       *via.map { "  #{_1} reaches the sources through #{_2}" }].join("\n")
    end
  end

  # A random topology from seed.
  def topology(seed)
    rng = Random.new(seed)
    n = rng.rand(4..7)
    names = (0...n).map { "R#{_1}" }
    links = (1...n).map { [names[rng.rand(_1)], names[_1]] }
    rng.rand(1..3).times do
      a, b = names.sample(2, random: rng)
      links << [a, b].sort unless links.any? { _1.sort == [a, b].sort }
    end
    lans = links.map.with_index { |(a, b), k| [:"l#{k}", [a, b]] }
    lans << [:lan, names.sample(rng.rand(3..4), random: rng).sort]
    lans << [:lan2, names.sample(rng.rand(3..4), random: rng).sort] if n >= 6 && rng.rand(2).zero?
    # Section 3.6's LAN, one seed in two: two more routers on lan, each
    # with a receiver, each reaching the sources through a different
    # router there, so both of those forward onto lan and assert.
    ups = rng.rand(2).zero? ? lans.assoc(:lan)[1].sample(2, random: rng) : []
    via = ups.each_with_index.to_h { |up, k| ["R#{n + k}", up] }
    base = names.dup
    names += via.keys
    lans.assoc(:lan)[1].concat(via.keys)
    routers = names.each_with_index.to_h do |name, i|
      interfaces = { 'h' => ["10.100.#{i}.1/24", :"h#{i}"] }
      lans.each_with_index do |(lan, members), k|
        interfaces[lan.to_s] = ["10.10.#{k}.#{i + 1}/24", lan] if members.include?(name)
      end
      [name, { interfaces: interfaces, addresses: ["10.255.0.#{i + 1}"] }]
    end
    uniform = rng.rand(2).zero?
    weights = lans.to_h { |lan, _| [lan, uniform ? 10 : 10 * rng.rand(1..3)] }
    sources = base.sample(rng.rand(1..2), random: rng).map do |name|
      i = names.index(name)
      { router: name, lan: :"h#{i}", address: "10.100.#{i}.50" }
    end
    receivers = base.select { rng.rand(3) < 2 }.map do |name|
      i = names.index(name)
      r = { router: name, lan: :"h#{i}" }
      case rng.rand(4)
      when 0 then r.merge(group: SSM_G, source: sources.first[:address])
      when 1 then r.merge(group: G, except: [sources.last[:address]])
      else r.merge(group: G)
      end
    end
    receivers << { router: base.last, lan: :"h#{n - 1}", group: G } if receivers.empty?
    via.each_key { receivers << { router: _1, lan: :"h#{names.index(_1)}", group: G } }
    Topology.new(routers: routers, weights: weights, rp: routers[base.sample(random: rng)][:addresses][0], via: via,
                 sources: sources, receivers: receivers,
                 spt: names.to_h { [_1, rng.rand(3).zero? ? :never : :first_packet] },
                 rank: Hash.new { |h, k| h[k] = rng.rand })
  end

  def build(topology, seed)
    rps = PIM::RpSet.new
    rps.add(group: '224.0.0.0/4', rp: topology.rp)
    net = Net.new(rps, random: Random.new(seed))
    routes = Routes.compute(topology.routers, weights: topology.weights,
                                              rank: ->(router, hop) { topology.rank[[router, hop]] })
    topology.via.each do |router, up|
      address = topology.routers[up][:interfaces]['lan'][0].split('/')[0]
      topology.sources.each do |s|
        prefix = topology.routers[s[:router]][:interfaces]['h'][0].sub(/\.1\/24$/, '.0/24')
        cost = up == s[:router] ? 0 : routes[up][prefix][3]
        routes[router][prefix] = ['lan', address, Routes::PREFERENCE, cost + topology.weights[:lan]]
      end
    end
    topology.routers.each do |name, r|
      net.router(name, r[:interfaces], routes: routes[name], addresses: r[:addresses], spt_switch: topology.spt[name])
    end
    net.run(10)
    topology.receivers.each do |r|
      net.receiver(r[:lan], r[:router], 'h', r[:group], r[:source], except: Array(r[:except]))
    end
    net
  end

  # Which packet numbers each source sent, and to which group.
  def send_all(net, topology)
    sent = []
    PACKETS.times do
      net.run(net.now.floor + 1)
      topology.sources.each_with_index do |s, k|
        sent << [net.send_data(s[:lan], s[:address], G), s[:address], G, net.now]
        sent << [net.send_data(s[:lan], s[:address], SSM_G), s[:address], SSM_G, net.now] if k.zero?
      end
    end
    net.run(net.now + 1)
    sent
  end

  def wants?(receivers, lan, source, group)
    receivers.any? do |r|
      r[:lan] == lan && r[:group] == group && (r[:source].nil? || r[:source] == source) &&
        !Array(r[:except]).include?(source)
    end
  end

  # What went wrong with seed's network, one line each.
  def violations(topology, net, sent)
    from = net.now - QUIET
    quiet = sent.select { _1[3] >= from }
    seqs = quiet.to_h { [_1[0], _1] }
    wrong = []
    lans = topology.routers.flat_map { |name, r| r[:interfaces].map { |i, (_, lan)| [[name, i], lan] } }.to_h

    lans.values.uniq.each do |lan|
      want = quiet.select { |seq, s, g, _| wants?(topology.receivers, lan, s, g) }.map(&:first)
      got = net.delivered[lan].select { seqs.key?(_1) }
      wrong << "#{lan} got #{got.size} packets of #{want.size}: #{(got.tally.select { _2 > 1 }.keys + (want - got) + (got - want)).first(5).inspect}" unless got.sort == want.sort
    end

    forwards = net.log.select { _1[0] >= from && _1[3].start_with?('forwards ') }.filter_map do |_, router, iif, text|
      seq, olist = text.match(/^forwards (\d+) on ?(.*)$/).captures
      seqs.key?(seq.to_i) ? [router, iif, seq.to_i, olist.split] : nil
    end
    forwards.group_by { _1[0, 3].values_at(0, 2) }.each do |(router, seq), all|
      wrong << "#{router} forwards #{seq} #{all.size} times" if all.size > 1
    end
    onward = forwards.to_h { [[lans[[_1[0], _1[1]]], _1[2]], true] }
    rp = topology.routers.find { |_, r| r[:addresses].include?(topology.rp) }[0]
    switches = topology.spt[rp] == :first_packet
    forwards.each do |router, _, seq, olist|
      _, source, group, = seqs[seq]
      olist.each do |i|
        if i == PIM::Tree::REGISTER_VIF
          wrong << "#{router} registers #{seq}" if switches
          next
        end
        lan = lans[[router, i]]
        next if wants?(topology.receivers, lan, source, group) || onward[[lan, seq]]

        wrong << "#{router} forwards #{seq} (#{source},#{group}) onto #{lan}, where nobody wants it"
      end
    end
    net.log.each do |t, router, _, text|
      wrong << "#{router} #{text}" if switches && t >= from && text.start_with?('decapsulates')
    end
    wrong.uniq
  end

  # Seeds whose networks loop as RFC 7761 has them, each with where it
  # is described. Such a seed must still lose nothing and send nothing
  # where nobody joined; only its duplicates are allowed, and Registers,
  # since the RP leaves and joins the source tree with each turn.
  LOOPS = { 38 => 'docs/functional.md, "Seed 38"' }.freeze

  def check(seed)
    topology = topology(seed)
    net = build(topology, seed)
    sent = send_all(net, topology)
    wrong = violations(topology, net, sent)
    return assert_equal([], wrong.first(10), "seed #{seed}:\n#{topology}") unless LOOPS.key?(seed)

    other = wrong.reject { duplicate?(_1) || _1.match?(/ (registers \d+|decapsulates .*)\z/) }
    assert_equal [], other.first(10), "seed #{seed}, beyond the loop of #{LOOPS[seed]}:\n#{topology}"
    assert_not_empty wrong, "seed #{seed} no longer loops: take it out of LOOPS and #{LOOPS[seed]}"
    notify("seed #{seed} loops, as #{LOOPS[seed]} says")
  end

  def duplicate?(text)
    got = text.match(/ got (\d+) packets of (\d+):/)
    got ? got[1].to_i > got[2].to_i : text.match?(/ forwards \d+ \d+ times\z/)
  end

  if ENV['PIM4R_PROPERTY_SEED']
    define_method(:test_one_seed) { check(Integer(ENV['PIM4R_PROPERTY_SEED'])) }
  else
    (1..SEEDS).each { |seed| define_method(:"test_seed_#{seed}") { check(seed) } }
  end
end
