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
    # A new namespace takes the host's IPv4 settings. GitHub's Ubuntu
    # runner has rp_filter 2, loose reverse-path filtering, which drops
    # a packet whose source has no route back on any interface: these
    # namespaces' multicast from a source they cannot reach. The tests
    # route nothing by RPF here.
    run(ns, 'sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0')
  end

  # Namespace ns is the network namespace of process pid, a container's
  # (test/interop/frr_ns.rb): named as add names one, and deleted by
  # stop, which removes only the name.
  def adopt(ns, pid)
    sh "ip netns attach #{name(ns)} #{pid}"
    @made << ns
    run(ns, 'ip link set lo up')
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

  # A bridge br in namespace ns, with multicast snooping off: a LAN.
  def bridge(ns, br)
    add(ns)
    run(ns, "ip link add #{br} type bridge mcast_snooping 0")
    run(ns, "ip link set #{br} up")
  end

  # Interface ifname with address in namespace ns, a port of bridge br
  # in namespace bns.
  def port(bns, br, ns, ifname, address)
    add(ns)
    peer = "#{br}-#{ns}"[0, 15]
    sh "ip link add #{ifname} netns #{name(ns)} type veth peer name #{peer} netns #{name(bns)}"
    run(bns, "ip link set #{peer} master #{br}")
    run(bns, "ip link set #{peer} up")
    run(ns, "ip addr add #{address} dev #{ifname}")
    run(ns, "ip link set #{ifname} up")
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

  # An agent in namespace ns, test/kernel/mroute_agent.rb unless file
  # says another: yields a lambda that sends it a command and answers
  # its reply.
  def agent(ns, file = 'test/kernel/mroute_agent.rb')
    ruby(ns, file) do |stdin, stdout|
      yield(lambda do |**c|
        stdin.puts(JSON.generate(c))
        JSON.parse(stdout.gets)
      end)
    end
  end

  # count UDP packets from source to group, sent in namespace ns, every
  # interval seconds, numbered from first; waits for the last.
  def send_data(ns, source, group, count, first, interval = 0.05)
    run(ns, "#{RbConfig.ruby} #{ROOT}/test/kernel/send.rb #{source} #{group} #{count} #{interval} #{first}")
  end

  # A receiver of group on address in namespace ns for seconds, while
  # the block runs; answers the numbers it got.
  def receiving(ns, address, group, seconds)
    ruby(ns, 'test/kernel/receive.rb', address, group, seconds.to_s) do |_in, out|
      JSON.parse(out.gets)
      yield
      return JSON.parse(out.gets)['seqs']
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
