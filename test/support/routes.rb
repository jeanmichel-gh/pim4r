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

require 'ipaddr'

# The unicast routes of a network of routers, as a link-state protocol
# would compute them, for the functional tier's two harnesses (Net and
# CoreNet). Each LAN and each router is a node; leaving a router onto a
# LAN costs that LAN's weight, arriving from it costs nothing. Of equal
# paths, each router keeps the one whose first hop has the lowest
# address, so the answer is the same on every run; or, with rank, the
# one whose first hop it ranks lowest, as routers differ in their
# equal-cost choice.
#
#   routers = { 'A' => { interfaces: { 'eth1' => ['10.1.0.1/24', :ab] }, addresses: ['10.255.0.1'] }, ... }
#   Routes.compute(routers, weights: { ab: 10 })
#   Routes.compute(routers, rank: ->(router, next_hop) { ... })
#   # => { 'A' => { '10.255.0.2/32' => ['eth1', '10.1.0.2', 110, 10], ... }, ... }
#
# Each router gets a route to every LAN it is not on and to every other
# router's addresses, as [interface, next hop, 110, cost]: the form
# Net#router and CoreNet#router take.
module Routes
  PREFERENCE = 110

  module_function

  def compute(routers, weights: {}, rank: nil)
    lans = Hash.new { |h, k| h[k] = [] }
    routers.each do |name, r|
      r[:interfaces].each { |i, (a, lan)| lans[lan] << [name, i, a.split('/')[0]] }
    end
    prefixes = lans.to_h { |lan, ports| [lan, network(routers, *ports.first)] }
    routers.to_h do |name, r|
      order = rank ? ->(address) { rank.call(name, address) } : ->(address) { ip(address) }
      found = paths(name, routers, lans, weights, order)
      own = r[:interfaces].values.map { _1[1] }
      routes = {}
      lans.each_key do |lan|
        next if own.include?(lan) || !found.key?([:lan, lan])

        cost, hop = found[[:lan, lan]]
        routes[prefixes[lan]] = [*hop, PREFERENCE, cost]
      end
      routers.each do |other, o|
        next if other == name || !found.key?([:router, other])

        cost, hop = found[[:router, other]]
        Array(o[:addresses]).each { routes["#{_1}/32"] = [*hop, PREFERENCE, cost] }
      end
      [name, routes]
    end
  end

  def network(routers, name, interface, _address)
    a = routers[name][:interfaces][interface][0]
    "#{IPAddr.new(a)}/#{a.split('/')[1]}"
  end

  # Dijkstra from one router: node => [cost, [interface, next hop]].
  # Nodes are taken in order of cost, LANs before routers at one cost,
  # so a router's first hop is chosen among all its shortest paths.
  def paths(from, routers, lans, weights, order)
    best = { [:router, from] => [0, nil] }
    done = {}
    loop do
      node, (cost, hop) = best.reject { done[_1] }.min_by { |n, (c, h)| [c, n[0] == :lan ? 0 : 1, h.to_a.map(&:to_s)] }
      break unless node

      done[node] = true
      if node[0] == :router
        routers[node[1]][:interfaces].each do |i, (_, lan)|
          offer(best, done, [:lan, lan], cost + weights.fetch(lan, 10), node[1] == from ? [i, nil] : hop, order)
        end
      else
        lans[node[1]].each do |name, _, address|
          next if name == from

          offer(best, done, [:router, name], cost, hop[1] ? hop : [hop[0], address], order)
        end
      end
    end
    best.reject { |n, _| n == [:router, from] }
  end

  def offer(best, done, node, cost, hop, order)
    return if done[node]

    old = best[node]
    better = old.nil? || cost < old[0] || (cost == old[0] && (hop[1].nil? || (old[1][1] && order.(hop[1]) < order.(old[1][1]))))
    best[node] = [cost, hop] if better
  end

  def ip(address) = IPAddr.new(address).to_i
end
