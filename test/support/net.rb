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

require 'pim/tree'
require 'igmp'
require 'pim/daemon/core'

# Routers in one process, on a manual clock: each a Tree with one
# Neighbors per interface, joined by LANs in memory. Every PIM message
# is encoded and parsed again on its way, so the codec is in the loop.
# Data packets are numbered, so a receiver's count shows a loss or a
# copy. Unicast, a Register or a Register-Stop, goes straight to the
# router that owns its destination: the unicast path is not modelled. The functional tier's network (routescope docs/design/pim-sm.md,
# "Tests").
#
#   net = Net.new(rp_set)
#   net.router('A', { 'lan0' => ['10.1.0.1/24', :s], ... },
#              routes: { '10.9.9.9/32' => ['a-r', '10.2.0.2'] })
#   net.receiver(:r, 'C', 'lan0', group)
#   net.send_data(:s, source, group)
#   net.run(30)
#
# A router's connected subnets are routes of its own. log holds, in
# order, each message as [time, router, interface, text], to read a
# scenario message by message.
#
# IGMP too (routescope docs/design/igmp.md, "Tests"): igmp puts an
# IGMP::Router on a router's interface, host an IGMP::Host on a LAN.
# Their messages reach the others on the LAN, encoded and parsed again;
# each membership change reaches the router's Tree as pim4rd gives it,
# through Core.local_membership. A packet onto a LAN counts as delivered
# when a receiver or a host there wants it.
#
#   net.igmp('C', 'r')
#   h = net.host(:r, '10.6.0.20')
#   net.listen(h, group, :exclude, [])
class Net
  include PIM

  HOP = 0.001
  ALL_PIM_ROUTERS = '224.0.0.13'

  Port = Struct.new(:router, :interface, :address)
  Packet = Struct.new(:source, :group, :seq)

  class Router
    attr_reader :name, :tree, :neighbors, :ports

    def initialize(name, tree, loopbacks)
      @name = name
      @tree = tree
      @loopbacks = loopbacks
      @neighbors = {}
      @ports = {}
    end

    def addresses = @ports.values.map(&:address) + @loopbacks
  end

  attr_reader :now, :log, :delivered, :routers

  # random, for every Neighbors and Tree; Half-like stubs keep the
  # timers where a test expects them.
  def initialize(rp_set, random: Random.new(1))
    @rp_set = rp_set
    @random = random
    @now = 0.0
    @routers = {}
    @lans = Hash.new { |h, k| h[k] = [] }
    @queue = []
    @seq = 0
    @log = []
    @receivers = Hash.new { |h, k| h[k] = [] }
    @delivered = Hash.new { |h, k| h[k] = [] }
    @igmp = []
    @hosts = Hash.new { |h, k| h[k] = [] }
    @packets = 0
  end

  # interfaces, name => [address/prefix, LAN]; routes, prefix =>
  # [interface, next hop, preference, metric], the last two optional;
  # addresses, a loopback's, as an RP's.
  def router(name, interfaces, routes: {}, addresses: [], **opts)
    mrib = Mrib.new
    # A connected route has preference 0 and metric 0, as KernelMrib
    # gives pim4rd one, and FRR: so the source's own DR can assert.
    interfaces.each { |i, (a, _)| mrib.add(IPAddr.new(a).to_s + "/#{a.split('/')[1]}", interface: i, pref: 0, metric: 0) }
    routes.each do |prefix, (i, hop, pref, metric)|
      mrib.add(prefix, interface: i, next_hop: hop, pref: pref, metric: metric)
    end
    tree = Tree.new(rp_set: @rp_set, mrib: mrib, random: @random, addresses: addresses, **opts)
    r = @routers[name] = Router.new(name, tree, addresses)
    interfaces.each do |i, (a, lan)|
      address = a.split('/')[0]
      n = Neighbors.new(interface: i, address: address, random: @random)
      r.neighbors[i] = n
      r.ports[i] = Port.new(r, i, address)
      @lans[lan] << r.ports[i]
      tree.add_interface(n)
      n.start(@now)
    end
    r
  end

  # A host on lan that wants group from source, or from any source but
  # those of except: the DR of its LAN learns it as IGMP would tell it
  # (4.1.2).
  def receiver(lan, router, interface, group, source = nil, except: [])
    @receivers[lan] << [group, source, except]
    r = @routers.fetch(router)
    r.tree.local_include(interface, group, *source)
    except.each { r.tree.local_exclude(interface, group, _1) }
    act(r, interface, r.tree.refresh(@now))
  end

  def leave(lan, router, interface, group, source = nil)
    @receivers[lan].reject! { _1[0, 2] == [group, source] }
    r = @routers.fetch(router)
    r.tree.local_clear(interface, group, *source)
    act(r, interface, r.tree.refresh(@now))
  end

  # An IGMP::Router on router's interface, started; opts as Router's.
  def igmp(router, interface, **opts)
    r = @routers.fetch(router)
    port = r.ports.fetch(interface)
    ir = IGMP::Router.new(address: port.address, **opts)
    @igmp << [port, ir]
    igmp_act(port, ir, ir.start(@now))
    ir
  end

  # The IGMP::Router on router's interface.
  def igmp_router(router, interface) = @igmp.find { |p, _| p.router.name == router && p.interface == interface }&.last

  # An IGMP::Host at address on lan; opts as Host's.
  def host(lan, address, **opts)
    h = IGMP::Host.new(address: address, random: Random.new(@random.rand(1 << 30)), **opts)
    @hosts[lan] << h
    h
  end

  # host's IPMulticastListen (RFC 9776 3.1), its Reports sent.
  def listen(host, group, mode, sources)
    host_act(host, host.listen(group, mode, sources, now: @now))
  end

  # A packet from source, a host on lan, to group; answers its number.
  def send_data(lan, source, group)
    p = Packet.new(source, group, @packets += 1)
    onto(lan, p, nil)
    p.seq
  end

  # Runs every message, packet and timer due until time t.
  def run(t)
    loop do
      at = [@queue.min_by { _1[0..1] }&.first, *@routers.values.flat_map { due(_1) }, *igmp_due].compact.min
      break if at.nil? || at > t

      @now = at
      if (e = @queue.min_by { _1[0..1] }) && e[0] <= @now
        @queue.delete(e)
        e[2].call
      else
        @routers.each_value { tick(_1) }
        igmp_tick
      end
    end
    @now = t
  end

  # A message in a word or a few: "Join(*,G) to U", "Prune(S,G,rpt)
  # to U", "Register(S,G)", "Register-Stop(S,G)", "Assert(S,G)",
  # "AssertCancel(*,G)".
  def self.brief(m)
    case m
    when JoinPrune
      h = m.to_hash
      sets = h[:groups].flat_map do |set|
        g = set[:group].sub(%r{/\d+$}, '')
        %i[joins prunes].flat_map do |k|
          Array(set[k]).map do |e|
            e = { source: e } if e.is_a?(String)
            word = k == :joins ? 'Join' : 'Prune'
            e[:wildcard] ? "#{word}(*,#{g})" : "#{word}(#{e[:source]},#{g}#{',rpt' if e[:rpt]})"
          end
        end
      end
      "#{sets.join(' ')} to #{h[:upstream]}"
    when PIM::Register then "#{'Null-' if m.null?}Register(#{m.inner_source},#{m.inner_group})"
    when RegisterStop
      h = m.to_hash
      "Register-Stop(#{h[:source]},#{h[:group].sub(%r{/\d+$}, '')})"
    when PIM::Assert
      h = m.to_hash
      s = IPAddr.new(h[:source]).to_i.zero? ? '*' : h[:source]
      name = h[:preference] == PIM::Assert::INFINITE_PREFERENCE ? 'AssertCancel' : 'Assert'
      "#{name}(#{s},#{h[:group].sub(%r{/\d+$}, '')})"
    else m.to_s
    end
  end

  private

  def igmp_due = [*@igmp.map { _1[1].next_due }, *@hosts.values.flatten.map(&:next_due)].compact

  def igmp_tick
    @igmp.each { |port, ir| igmp_act(port, ir, ir.tick(@now)) if ir.next_due && ir.next_due <= @now }
    @hosts.values.flatten.each { |h| host_act(h, h.tick(@now)) if h.next_due && h.next_due <= @now }
  end

  def lan_of(port) = @lans.find { |_, ports| ports.include?(port) }.first
  def host_lan(host) = @hosts.find { |_, hs| hs.include?(host) }.first

  # What an IGMP::Router answered: its Sends onto the LAN; a membership
  # change to its router's Tree, which then runs.
  def igmp_act(port, ir, actions)
    actions.each do |a|
      case a
      when IGMP::Send then igmp_send(lan_of(port), port.address, a)
      when IGMP::Group::MembershipChange
        @log << [@now, port.router.name, port.interface, "igmp #{a}"]
        r = port.router
        PIM::Daemon::Core.local_membership(r.tree, port.interface, a.group, a.to)
        act(r, port.interface, r.tree.refresh(@now))
      end
    end
  end

  def host_act(host, actions)
    actions.grep(IGMP::Send).each { igmp_send(host_lan(host), host.address, _1) }
  end

  # An IGMP message on lan from src: every other IGMP router there takes
  # it; every other host a Query or a v1 or v2 Report.
  def igmp_send(lan, src, send)
    bytes = send.message.encode
    @log << [@now, src, lan, "igmp sends #{IGMP::Message.new(bytes)}"]
    @igmp.each do |port, ir|
      next if port.address == src || lan_of(port) != lan

      later { igmp_act(port, ir, ir.receive(IGMP::Message.new(bytes), src: src, now: @now)) }
    end
    @hosts[lan].each do |h|
      m = IGMP::Message.new(bytes)
      next if h.address == src || !(m.is_a?(IGMP::Query) || m.is_a?(IGMP::Report))

      later { host_act(h, h.receive(m, src: src, now: @now)) }
    end
  end

  # Whether a host on lan wants packet: its interface record forwards
  # the source (RFC 9776 3.2).
  def host_wants?(lan, packet)
    @hosts[lan].any? do |h|
      rec = h.record(packet.group) or next false
      rec.mode == :include ? rec.sources.include?(packet.source) : !rec.sources.include?(packet.source)
    end
  end

  def due(r)
    [*r.neighbors.values.map(&:next_due), r.tree.next_due].compact
  end

  def later(&block)
    @queue << [@now + HOP, @seq += 1, block]
  end

  def tick(r)
    r.neighbors.each { |i, n| hello(r, i, n.tick(@now)) if n.next_due && n.next_due <= @now }
    act(r, nil, r.tree.tick(@now)) if r.tree.next_due && r.tree.next_due <= @now
  end

  # What a Neighbors answered: its Hellos go out, its news to the Tree.
  def hello(r, interface, actions)
    actions.grep(Neighbors::Send).each { multicast(r, interface, _1.message, _1.src) }
    news = actions.reject { _1.is_a?(Neighbors::Send) }
    act(r, interface, r.tree.neighbors_changed(interface, news, now: @now)) unless news.empty?
  end

  def act(r, interface, actions, packet = nil)
    actions.each do |a|
      case a
      when Tree::Send then multicast(r, a.interface, a.message, a.src)
      when Tree::Unicast then unicast(r, a.message, a.src, a.dst)
      when Tree::Forward
        @log << [@now, r.name, a.iif, "forwards #{packet.seq} on #{a.olist.join(' ')}"]
        forward(r, a.olist, packet)
      when Tree::Decapsulate
        @log << [@now, r.name, nil, "decapsulates #{packet&.seq} on #{a.olist.join(' ')}"]
        forward(r, a.olist, Packet.new(a.source, a.group, packet&.seq))
      else @log << [@now, r.name, interface, a.to_s]
      end
    end
  end

  def multicast(r, interface, message, src)
    bytes = message.encode(src: src, dst: ALL_PIM_ROUTERS)
    @log << [@now, r.name, interface, "sends #{Net.brief(PIM::Message.new(bytes))}"] unless message.is_a?(Hello)
    lan = @lans.find { |_, ports| ports.any? { _1.router == r && _1.interface == interface } }&.first
    @lans[lan].each do |p|
      next if p.router == r

      later { hear(p, PIM::Message.new(bytes), src) }
    end
  end

  def hear(port, message, src)
    r = port.router
    i = port.interface
    case message
    when Hello then hello(r, i, r.neighbors[i].receive(message, src: src, now: @now))
    when JoinPrune then act(r, i, r.tree.receive_join_prune(message, interface: i, src: src, now: @now, dst: ALL_PIM_ROUTERS))
    when PIM::Assert then act(r, i, r.tree.receive_assert(message, interface: i, src: src, now: @now, dst: ALL_PIM_ROUTERS))
    end
  end

  def unicast(r, message, src, dst)
    bytes = message.encode(src: src, dst: dst)
    @log << [@now, r.name, nil, "sends #{Net.brief(PIM::Message.new(bytes))} to #{dst}"]
    to = @routers.values.find { _1.addresses.include?(dst) } or return
    seq = @carrying
    later do
      m = PIM::Message.new(bytes)
      case m
      when PIM::Register
        act(to, nil, to.tree.receive_register(m, src: src, dst: dst, now: @now), Packet.new(m.inner_source, m.inner_group, seq))
      when PIM::RegisterStop
        act(to, nil, to.tree.receive_register_stop(m, src: src, dst: dst, now: @now))
      end
    end
  end

  # A packet out of r on each interface of olist: onto that LAN, or,
  # for the register tunnel, inside a Register to the RP (4.4.1).
  def forward(r, olist, packet)
    olist.each do |i|
      if i == Tree::REGISTER_VIF
        u = r.tree.encapsulate(ip(packet)) or next
        @carrying = packet.seq
        act(r, nil, [u])
        @carrying = nil
      else
        lan = @lans.find { |_, ports| ports.any? { _1.router == r && _1.interface == i } }.first
        onto(lan, packet, r)
      end
    end
  end

  # The packet on lan from from (nil for its source host): each receiver
  # there that wants it counts it, and each other router hears it.
  def onto(lan, packet, from)
    later do
      wants = @receivers[lan].any? do |(g, s, except)|
        g == packet.group && (s.nil? || s == packet.source) && !except.include?(packet.source)
      end
      @delivered[lan] << packet.seq if wants || host_wants?(lan, packet)
      @lans[lan].each do |p|
        next if p.router == from

        r = p.router
        act(r, p.interface, r.tree.receive_data(source: packet.source, group: packet.group, interface: p.interface,
                                                now: @now), packet)
      end
    end
  end

  # An IPv4 UDP packet from the source to the group, as a DR
  # encapsulates it.
  def ip(packet)
    head = [0x45, 0, 32, 0, 0, 63, 17, 0].pack('CCnnnCCn').b << IPAddr.new(packet.source).hton <<
           IPAddr.new(packet.group).hton
    head[10, 2] = [Codec.checksum(head)].pack('n')
    head << [5000, 5000, 12, 0].pack('nnnn') << 'data'
  end
end
