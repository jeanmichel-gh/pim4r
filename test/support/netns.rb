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
require 'open3'
require 'rbconfig'

# Network namespaces for the kernel tier (test/kernel), root: a chain
# of namespaces joined by veth pairs, and Ruby run inside one of them.
#
#   net = Netns.new('mr')                 # names begin with mr
#   net.link(:src, 'sa', '10.1.0.2/24', :r, 'ra', '10.1.0.1/24')
#   net.run(:r, 'ip mroute show')
#   net.ruby(:r, 'test/kernel/mroute_agent.rb') { |io| ... }
#   net.stop
class Netns
  ROOT = File.expand_path('../..', __dir__)

  def self.missing
    return 'needs root' unless Process.uid.zero?
    return 'needs ip(8)' unless system('command -v ip > /dev/null')

    nil
  end

  def initialize(prefix)
    @prefix = "#{prefix}#{rand(10_000)}"
    @made = []
  end

  def name(ns) = "#{@prefix}-#{ns}"

  def add(ns)
    return if @made.include?(ns)

    sh "ip netns add #{name(ns)}"
    @made << ns
    run(ns, 'ip link set lo up')
    # A new namespace takes the host's IPv4 settings (Ubuntu's runner
    # has rp_filter 2), and a host with no route back to a source
    # would drop its multicast. The tests route nothing by RPF here.
    run(ns, 'sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0')
  end

  # A veth pair: ifa with address a in namespace na, ifb with b in nb.
  def link(na, ifa, a, nb, ifb, b)
    add(na)
    add(nb)
    sh "ip link add #{ifa} netns #{name(na)} type veth peer name #{ifb} netns #{name(nb)}"
    [[na, ifa, a], [nb, ifb, b]].each do |ns, i, address|
      run(ns, "ip addr add #{address} dev #{i}")
      run(ns, "ip link set #{i} up")
    end
  end

  def run(ns, cmd)
    out, status = Open3.capture2e("ip netns exec #{name(ns)} #{cmd}")
    raise "#{cmd} in #{ns}: #{out}" unless status.success?

    out
  end

  def ifindex(ns, ifname) = run(ns, "cat /sys/class/net/#{ifname}/ifindex").to_i

  # A Ruby program of the repository in namespace ns, with stdin and
  # stdout to talk to it; killed after the block.
  def ruby(ns, file, *args)
    cmd = ['ip', 'netns', 'exec', name(ns), RbConfig.ruby, '-I', ROOT, File.join(ROOT, file), *args]
    Open3.popen2(*cmd) do |stdin, stdout, wait|
      yield stdin, stdout
    ensure
      stdin.close unless stdin.closed?
      Process.kill('TERM', wait.pid) rescue nil # rubocop:disable Style/RescueModifier
    end
  end

  def stop
    @made.each { system("ip netns del #{name(_1)} 2>/dev/null") }
    @made.clear
  end

  private

  def sh(cmd)
    out, status = Open3.capture2e(cmd)
    raise "#{cmd}: #{out}" unless status.success?
  end
end
