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

module PIM
  # The MRIB of RFC 7761 (sections 2 and 4.1.5): for any address, the
  # route that covers it with the longest prefix, with its interface,
  # its next hop (nil when the prefix is directly connected), and its
  # preference and metric for the assert metric of 4.6.3 (nil when not
  # known: PIM::Tree then sends no Assert on that route, and yields).
  #
  # PIM reads unicast routing; it does not make it. This table is
  # static, for PIM::Tree and its tests. pim4rd's netlink adapter, step
  # 4, answers the same lookup from the kernel.
  #
  #   mrib = Mrib.new
  #   mrib.add('10.0.0.0/8', interface: 'eth0', next_hop: '10.0.12.2', pref: 110, metric: 20)
  #   mrib.add('10.0.12.0/24', interface: 'eth0')       # connected
  #   mrib.lookup('10.1.2.3').next_hop                  # => "10.0.12.2"
  class Mrib
    Route = Data.define(:prefix, :interface, :next_hop, :pref, :metric) do
      def connected? = next_hop.nil?

      def to_s
        "#{prefix}/#{prefix.prefix} #{next_hop ? "via #{next_hop}" : 'connected'} on #{interface}" \
          "#{" pref #{pref} metric #{metric}" if pref}"
      end
    end

    def initialize
      @routes = {}
    end

    def add(prefix, interface:, next_hop: nil, pref: nil, metric: nil)
      p = IPAddr.new(prefix.to_s)
      @routes[[p.family, p.to_i, p.prefix]] = Route.new(p, interface, next_hop && IPAddr.new(next_hop.to_s).to_s, pref, metric)
      self
    end

    def remove(prefix)
      p = IPAddr.new(prefix.to_s)
      @routes.delete([p.family, p.to_i, p.prefix])
      self
    end

    def routes
      @routes.values
    end

    # The route to address with the longest prefix, or nil.
    def lookup(address)
      a = IPAddr.new(address.to_s)
      @routes.each_value.select { _1.prefix.family == a.family && _1.prefix.include?(a) }.max_by { _1.prefix.prefix }
    end
  end
end
