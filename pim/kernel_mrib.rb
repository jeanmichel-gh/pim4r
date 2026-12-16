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
require 'pim/netlink'

module PIM
  # The MRIB from the kernel's unicast routes: what PIM::Tree asks of
  # PIM::Mrib, answered for any address from the route forwarding would
  # use (routescope docs/design/pim-sm.md, "The MRIB adapter").
  #
  # - The route, its interfaces and next hops are the kernel's, read
  #   with PIM::Netlink.
  # - Preference is the producer's, from the route's netlink protocol
  #   through a table: FRR 10.7.1's administrative distances by default.
  # - Metric is the producer's own, for the route the kernel selected,
  #   from +metric+: a callable given the Netlink::Route, which answers
  #   an Integer or nil. The kernel's connected routes and static routes
  #   have metric 0, as FRR gives them. The kernel's priority is never a
  #   metric.
  # - A field the table or the producer cannot give is nil:
  #   unavailable, and Tree must then send no Assert for it.
  # - Equal-cost next hops: RFC 7761 does not choose. This takes the
  #   highest address that is a PIM neighbor, as +neighbor+ says, else
  #   the highest address. The choice does not follow the kernel's
  #   order, and it moves when a neighbor comes or goes.
  #
  #   mrib = KernelMrib.new(metric: ->(r) { ospfd_cost(r.prefix) },
  #                         neighbor: ->(ifname, address) { tree_knows?(ifname, address) })
  #   mrib.lookup('10.0.99.50')  # => Route(interface: "x1", next_hop: "10.0.12.2", pref: 110, metric: 17, ...)
  #   mrib.changed               # after a Netlink::Monitor read
  class KernelMrib
    # rtm_protocol to FRR 10.7.1's distance, read from its `show ip
    # route json` (test/fixtures/frr-routes/routes.json): kernel
    # (connected) 0, static 1, IS-IS 115, OSPF 110. OSPF is two ids: FRR's
    # ospfd writes 188, and ospfv2's ospfd 89 by default (its KERNEL
    # setting, OSPF's IP protocol number). isis4rd writes 187, as FRR's
    # isisd. BGP (186) is left out: netlink's protocol does not tell eBGP
    # from iBGP.
    PREFERENCES = { 2 => 0, 4 => 1, 89 => 110, 187 => 115, 188 => 110 }.freeze

    # The producers whose metric is 0 in FRR's table: kernel and static.
    ZERO_METRIC = [2, 4].freeze

    # The route Tree reads, and where it came from: the producer's
    # protocol and every next hop, [interface, gateway].
    Route = Data.define(:prefix, :interface, :next_hop, :pref, :metric, :protocol, :next_hops) do
      def connected? = next_hop.nil?

      def to_s
        "#{prefix}/#{prefix.prefix} #{next_hop ? "via #{next_hop}" : 'connected'} on #{interface}" \
          " proto #{protocol} pref #{pref.inspect} metric #{metric.inspect}"
      end
    end

    attr_accessor :neighbor

    def initialize(netlink: Netlink.new, preferences: PREFERENCES, metric: ->(_route) {},
                   neighbor: ->(_interface, _address) { false })
      @netlink = netlink
      @preferences = preferences
      @metric = metric
      @neighbor = neighbor
      @routes = {}
      @links = nil
    end

    # The route to address, or nil when the kernel has none.
    def lookup(address)
      key = IPAddr.new(address.to_s).to_s
      r = @routes.fetch(key) { @routes[key] = @netlink.route(key) }
      return nil unless r

      # A hop on an interface gone since the route was read is left out.
      hops = r.hops.map { |i, g| [name(i), g] }.reject { _1[0].nil? }
      return nil if hops.empty?

      interface, next_hop = choose(hops)
      Route.new(r.prefix, interface, next_hop, @preferences[r.protocol], metric(r), r.protocol, hops)
    end

    # A route, nexthop or link changed: ask the kernel again.
    def changed
      @routes.clear
      @links = nil
      self
    end

    private

    # A connected hop if there is one; else the highest address that is
    # a PIM neighbor; else the highest address.
    def choose(hops)
      connected = hops.find { _1[1].nil? }
      return connected if connected

      known = hops.select { |i, g| @neighbor.call(i, g) }
      (known.empty? ? hops : known).max_by { IPAddr.new(_1[1]).to_i }
    end

    def metric(route)
      return 0 if ZERO_METRIC.include?(route.protocol)

      @metric.call(route)
    end

    def name(ifindex)
      @links ||= @netlink.links
      @links.fetch(ifindex) { (@links = @netlink.links)[ifindex] }
    end
  end
end
