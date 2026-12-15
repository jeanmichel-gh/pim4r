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
require 'io/wait'
require 'pim4r'

# The kernel MRIB tests' agent: PIM::Netlink and PIM::KernelMrib in
# this namespace, driven by JSON lines on stdin, one answer per line.
# A test tool, so it reads the clock.
#
#   {"do":"route","address":A}         Netlink#route, interfaces named
#   {"do":"lookup","address":A,"neighbors":[["x1","10.0.12.2"]]}
#                                      KernelMrib#lookup; OSPF's metric 17
#   {"do":"watch"}                     a Netlink::Monitor
#   {"do":"events","seconds":1}        the kinds it read in that time
#   {"do":"changed"}                   KernelMrib#changed
$stdout.sync = true
nl = PIM::Netlink.new
neighbors = []
mrib = PIM::KernelMrib.new(metric: ->(r) { r.protocol == 188 ? 17 : nil },
                           neighbor: ->(i, a) { neighbors.include?([i, a]) })
monitor = nil

answer = lambda do |c|
  case c['do']
  when 'route'
    r = nl.route(c['address'])
    names = nl.links
    r && { prefix: "#{r.prefix}/#{r.prefix.prefix}", protocol: r.protocol, type: r.type,
           hops: r.hops.map { |i, g| [names[i], g] } }
  when 'lookup'
    neighbors = c.fetch('neighbors', [])
    r = mrib.lookup(c['address'])
    r && { prefix: "#{r.prefix}/#{r.prefix.prefix}", interface: r.interface, next_hop: r.next_hop,
           pref: r.pref, metric: r.metric, protocol: r.protocol, next_hops: r.next_hops }
  when 'watch'
    monitor = PIM::Netlink::Monitor.new
    {}
  when 'events'
    kinds = []
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + c.fetch('seconds', 1)
    loop do
      left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      break if left <= 0
      next unless monitor.io.wait_readable(left)

      kinds |= monitor.read
    end
    kinds
  when 'changed'
    mrib.changed
    {}
  end
end

$stdin.each_line do |line|
  puts JSON.generate({ ok: answer.call(JSON.parse(line)) })
rescue StandardError => e
  puts JSON.generate({ error: "#{e.class}: #{e.message}" })
end
