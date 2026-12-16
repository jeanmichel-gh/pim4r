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

require 'pim4r'
require 'pim/runtime/clock'
require 'pim/daemon/core'
require_relative 'routes'

# pim4rd's Cores in one process, on one manual clock, joined by LANs in
# memory: the functional tier's network for what Net's Trees do not
# have, the BSR first (routescope docs/design/pim-sm.md, "Tests").
#
#   net = CoreNet.new
#   net.router('A', { 'ab' => ['10.1.0.1/24', :ab] }, addresses: ['10.255.0.1'],
#              'candidate_bsr' => { 'address' => '10.255.0.1', 'priority' => 20 })
#   net.router('B', { 'ab' => ['10.1.0.2/24', :ab] })
#   net.start
#   net.run(net.now + 60)
#   net.core('B').bsr_view[:bsr]   # => "10.255.0.1"
#
# The unicast routes come from Routes, computed when the network
# starts. Each message is an IPv4 packet that the receiving Core parses
# again, so the codec and Validation are in the loop, and it arrives
# HOP later. A multicast reaches every other router on its LAN; a
# unicast, a C-RP-Adv or a Register, reaches the router that owns its
# destination, at once: the unicast path is not modelled. A router
# crashed is taken off the network without a word; one stopped says
# what pim4rd says when it stops. The kernel's entries are not
# modelled either: log holds what Cores send, as [time, router,
# interface, text], interface nil for a unicast.
class CoreNet
  include PIM
  include PIM::Daemon

  HOP = 0.001
  ALL = Core::ALL_PIM_ROUTERS

  attr_reader :clock, :log

  def initialize(start: 100, random: Random.new(1))
    @clock = Runtime::ManualClock.new(start)
    @random = random
    @spec = {}
    @cores = {}
    @live = {}
    @queue = []
    @seq = 0
    @log = []
  end

  def now = @clock.now

  # interfaces, name => [address/prefix, LAN]; addresses, loopbacks;
  # file, the rest of pim4rd's file (candidate_bsr, candidate_rp,
  # static_joins, ...).
  def router(name, interfaces, addresses: [], **file)
    @spec[name] = { interfaces: interfaces, addresses: addresses, file: file.transform_keys(&:to_s) }
    self
  end

  def core(name) = @cores.fetch(name)
  def names = @spec.keys
  def live?(name) = @live[name]

  # Every router, or those named, made and started; a router started
  # again after a crash or a stop is a new pim4rd, with a new GenID.
  def start(*which, weights: {})
    @routes ||= Routes.compute(@spec, weights: weights)
    (which.empty? ? names : which).each do |name|
      @cores[name] = make(name)
      @live[name] = true
      deliver(name, core(name).start)
    end
    self
  end

  # pim4rd stopping: its C-RP's withdrawal, an elected BSR's last
  # Bootstrap, its Hellos with Holdtime 0; then it is gone.
  def stop(name)
    deliver(name, core(name).stop)
    @live[name] = false
  end

  # Gone at once, saying nothing, as a power cut.
  def crash(name)
    @live[name] = false
  end

  # Every message and timer due, in time order, until time t.
  def run(t)
    loop do
      queued = @queue.min_by { _1[0..1] }
      dues = @live.select { _2 }.keys.filter_map { |n| (d = core(n).next_due) && [d, n] }
      at = [queued&.first, *dues.map(&:first)].compact.min
      break if at.nil? || at > t

      @clock.set(at) if at > now
      if queued && queued[0] <= at
        @queue.delete(queued)
        queued[2].call
      else
        dues.each { |d, n| deliver(n, core(n).tick) if d <= at && live?(n) }
      end
    end
    @clock.set(t) if t > now
    self
  end

  # A message in a few words, as Net.brief, with the BSR's two:
  # "Bootstrap(BSR prio N: 224.0.0.0/4 RP, ...)" and "C-RP-Adv(RP: ranges)".
  def self.brief(m)
    case m
    when Bootstrap
      ranges = m.ranges.map { |r| "#{r.group.prefix}#{r.rps.map { " #{_1.address.address} hold #{_1.holdtime}" }.join(',')}" }
      "Bootstrap(#{m.bsr.address} prio #{m.bsr_priority}#{": #{ranges.join(', ')}" unless ranges.empty?})"
    when CandidateRpAdv
      h = m.to_hash
      "C-RP-Adv(#{h[:rp]} hold #{h[:holdtime]}: #{Array(h[:groups]).map { _1.is_a?(Hash) ? _1[:group] : _1 }.join(' ')})"
    else
      require_relative 'net'
      Net.brief(m)
    end
  end

  # What was sent, as "router interface text", from time from on.
  def sends(from = 0, match: /./)
    @log.select { _1[0] >= from && _1[3].match?(match) }.map { |_, r, i, text| [r, i, text].compact.join(' ') }
  end

  private

  def make(name)
    s = @spec.fetch(name)
    file = { 'interfaces' => s[:interfaces].transform_values { |(a, _)| { 'address' => a.split('/')[0] } },
             'addresses' => s[:addresses] }.merge(s[:file])
    mrib = Mrib.new
    s[:interfaces].each { |i, (a, _)| mrib.add("#{IPAddr.new(a)}/#{a.split('/')[1]}", interface: i, pref: 0, metric: 0) }
    @routes.fetch(name).each { |prefix, (i, hop, pref, metric)| mrib.add(prefix, interface: i, next_hop: hop, pref: pref, metric: metric) }
    Core.new(config: Config.new(file), clock: @clock, mrib: mrib, producers: Producers.new({}),
             random: Random.new(@random.rand(1 << 30)))
  end

  def lan_of(name, interface) = @spec.fetch(name)[:interfaces].fetch(interface)[1]

  def owner(address)
    names.find do |n|
      live?(n) && (@spec[n][:addresses].include?(address) || @spec[n][:interfaces].values.any? { _1[0].split('/')[0] == address })
    end
  end

  def deliver(name, actions)
    actions.each do |a|
      case a
      when Core::Multicast
        bytes = a.message.encode(src: a.src, dst: ALL)
        @log << [now, name, a.interface, "sends #{CoreNet.brief(Message.new(bytes))}"] unless a.message.is_a?(Hello)
        lan = lan_of(name, a.interface)
        packet = ip(bytes, src: a.src.to_s, dst: ALL)
        names.each do |other|
          next if other == name

          @spec[other][:interfaces].each do |i, (_, l)|
            later { deliver(other, core(other).receive(i, packet)) if live?(other) } if l == lan
          end
        end
      when Tree::Unicast
        bytes = a.message.encode(src: a.src, dst: a.dst)
        @log << [now, name, nil, "sends #{CoreNet.brief(Message.new(bytes))} to #{a.dst}"]
        to = owner(a.dst.to_s) or next
        packet = ip(bytes, src: a.src.to_s, dst: a.dst.to_s)
        later { deliver(to, core(to).receive(@spec[to][:interfaces].keys.first, packet)) if live?(to) }
      end
    end
  end

  def later(&block)
    @queue << [now + HOP, @seq += 1, block]
  end

  def ip(payload, src:, dst:)
    [0x45, 0, 20 + payload.bytesize, 0, 0, 1, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
      IPAddr.new(src).hton << IPAddr.new(dst).hton << payload
  end
end
