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

# Our side of the wire checks: PIM::Neighbors on a raw IP socket,
# protocol 103, on the real clock, in a network namespace; with "rp",
# a PIM::Tree too, with that RP for 224.0.0.0/4, given each Join/Prune
# received. Run by test/interop/lab.rb, as root:
#
#   ip netns exec NS ruby -I. test/interop/hello_peer.rb '{"address":"10.0.12.1", ...}'
#
# It runs for "seconds", then stops PIM on the interface (a goodbye,
# Holdtime 0) and listens "after" seconds more. It writes one JSON line
# per thing: each PIM packet received, with what our codec read and
# what Validation found; each action of Neighbors and Tree; and at the
# end the neighbors, the DR and Tree's downstream state. The real clock
# is read here, in a test, never in pim/.

require 'json'
require 'socket'
require 'pim4r'

conf = JSON.parse(ARGV.fetch(0))
ifname = conf.fetch('interface', 'veth0')
address = conf.fetch('address')
group = '224.0.0.13'

$stdout.sync = true
def out(h) = puts(JSON.generate(h))
def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

sock = Socket.new(:INET, :RAW, PIM::Codec::PROTOCOL)
sock.setsockopt(:SOCKET, :BINDTODEVICE, ifname)
sock.setsockopt(:IP, :MULTICAST_IF, IPAddr.new(address).hton)
sock.setsockopt(:IP, :MULTICAST_TTL, [1].pack('i'))
sock.setsockopt(:IP, :MULTICAST_LOOP, [0].pack('i'))
sock.setsockopt(:IP, :ADD_MEMBERSHIP, IPAddr.new(group).hton + IPAddr.new(address).hton)
dst = Socket.sockaddr_in(0, group)

n = PIM::Neighbors.new(
  interface: ifname, address: address, random: Random.new(conf.fetch('seed', 1)),
  dr_priority: conf.fetch('dr_priority', 1), hello_period: conf.fetch('hello_period', 1),
  holdtime: conf['holdtime'], secondary: conf.fetch('secondary', [])
)

tree = nil
if conf['rp']
  rps = PIM::RpSet.new
  rps.add(group: '224.0.0.0/4', rp: conf['rp'])
  tree = PIM::Tree.new(rp_set: rps)
  tree.add_interface(n)
end

act = lambda do |actions|
  actions.each do |a|
    if a.is_a?(PIM::Neighbors::Send) || a.is_a?(PIM::Tree::Send)
      sock.send(a.message.encode(src: a.src, dst: group), 0, dst)
      out(sent: a.message.to_shex, src: a.src)
    else
      out(event: a.class.name.split('::').last, text: a.to_s)
    end
  end
end

# Reads until deadline, answering tick on time.
run = lambda do |deadline|
  loop do
    t = now
    break if t >= deadline

    act.call(n.tick(t)) if n.next_due && n.next_due <= t
    act.call(tree.tick(t)) if tree&.next_due && tree.next_due <= t
    wait = [deadline, n.next_due, tree&.next_due].compact.min - now
    next unless IO.select([sock], nil, nil, [wait, 0].max)

    data, = sock.recvfrom(65_535)
    ihl = (data.getbyte(0) & 0x0f) * 4
    src = IPAddr.ntop(data.byteslice(12, 4))
    to = IPAddr.ntop(data.byteslice(16, 4))
    payload = data.byteslice(ihl..)
    m = PIM::Message.new(payload)
    findings = PIM::Validation.check(m, src: src, dst: to, neighbor: n.neighbor?(src))
    out(received: PIM::Codec.hex(payload), src: src, dst: to, ttl: data.getbyte(8),
        message: m.to_s, hash: m.to_hash, round_trip: m.encode == payload,
        checksum_ok: m.checksum_ok?(src: src, dst: to), findings: findings.map(&:to_s))
    act.call(n.receive(m, src: src, now: now)) if m.is_a?(PIM::Hello) && !PIM::Validation.discard?(findings)
    act.call(tree.receive_join_prune(m, interface: ifname, src: src, dst: to, now: now)) if tree && m.is_a?(PIM::JoinPrune)
  end
end

act.call(n.start(now))
run.call(now + conf.fetch('seconds', 6))
state = { dr: n.dr, i_am_dr: n.i_am_dr?, genid: n.genid,
          neighbors: n.neighbors.map { _1.to_h.except(:since, :expires) },
          downstream: tree&.downstream&.map { _1.except(:expiry, :prune_pending) } }
out(state: state)
act.call(n.stop(now))
run.call(now + conf.fetch('after', 0))
