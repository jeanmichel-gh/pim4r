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
require 'pim/hello'

module PIM
  # One interface's PIM neighbors and its own Hellos (RFC 7761 4.3):
  # the Hello Timer, the triggered Hello, the Neighbor Liveness Timers,
  # GenIDs, the DR election, the LAN Prune Delay and the secondary
  # address lists.
  #
  # It has no socket, thread or clock of its own. It is told the time,
  # in seconds on a monotonic clock, with each call, and answers with
  # actions: Hellos to send, and what changed. The owner (pim4rd, or a
  # test on a manual clock) calls tick at next_due, and receive with
  # each Hello that arrived on the interface.
  #
  #   n = Neighbors.new(interface: 'eth0', address: '10.0.0.1', random: Random.new(1))
  #   n.start(now)                 # => []: the first Hello at rand(0, 5) s
  #   n.tick(n.next_due)           # => [Send(Hello)]
  #   n.receive(hello, src: '10.0.0.2', now: now)
  #                                # => [NeighborUp(10.0.0.2), DrChange(...)]
  #   n.dr                         # => '10.0.0.2'
  #
  # Building a Hello is never checked here; what was received is
  # checked by PIM::Validation before it is given to receive.
  class Neighbors
    # RFC 7761 4.11.
    HELLO_PERIOD = 30
    TRIGGERED_HELLO_DELAY = 5.0
    PROPAGATION_DELAY_DEFAULT = 0.5
    T_OVERRIDE_DEFAULT = 2.5
    # A Holdtime of 0xffff never times out (4.9.2).
    FOREVER = 0xffff
    DEFAULT_PRIORITY = 1

    # A Hello to send on the interface, from src, to ALL-PIM-ROUTERS
    # (4.3.1). src is the interface's address when the Hello was made:
    # a goodbye before an address change goes from the old one.
    Send = Data.define(:message, :src) do
      def to_s = "send #{message} from #{src}"
    end

    # A neighbor heard for the first time.
    NeighborUp = Data.define(:address) do
      def to_s = "neighbor #{address} up"
    end

    # A neighbor removed: :expired, its Neighbor Liveness Timer ran out;
    # :goodbye, it sent Holdtime 0 (4.9.2); :stopped, PIM stopped here.
    NeighborDown = Data.define(:address, :reason) do
      def to_s = "neighbor #{address} down, #{reason}"
    end

    # A neighbor's Hello with a new GenID (4.3.1): its old Hello
    # information was dropped. Figures 5, 6 and 7 act on it.
    NeighborRestart = Data.define(:address, :old_genid, :genid) do
      def to_s = "neighbor #{address} restarted, GenID #{hex(old_genid)} -> #{hex(genid)}"
      def hex(genid) = genid ? format('0x%08x', genid) : 'none'
    end

    # The DR changed (4.3.2). from or to may be this router's address.
    DrChange = Data.define(:from, :to) do
      def to_s = "DR #{from} -> #{to}"
    end

    # A secondary address moved from one neighbor to another (4.3.4):
    # only the newer mapping is kept, and the RFC asks for a log.
    AddressConflict = Data.define(:address, :from, :to) do
      def to_s = "secondary address #{address} moved from #{from} to #{to}"
    end

    # What was recorded from a neighbor's last Hello (4.3.2, 4.3.3,
    # 4.3.4). Durations are in seconds. dr_priority is nil when the
    # option was absent; propagation_delay, override_interval and
    # tracking are nil when the LAN Prune Delay option was absent.
    # expires is nil for a Holdtime of 0xffff.
    Neighbor = Data.define(:address, :genid, :dr_priority, :holdtime, :propagation_delay,
                           :override_interval, :tracking, :secondary, :since, :expires) do
      def dr_priority_present? = !dr_priority.nil?
      def lan_prune_delay_present? = !propagation_delay.nil?
    end

    attr_reader :interface, :address, :genid, :dr_priority, :hello_period, :holdtime,
                :propagation_delay, :override_interval, :tracking, :secondary, :lan_prune_delay

    # Clock times, in seconds: the periodic Hello, the triggered Hello.
    # nil when none is due.
    attr_reader :hello_at, :triggered_at

    # interface           the interface's name, for the owner
    # address             its primary address, the source of its Hellos
    # dr_priority         sent in every Hello (4.3.1); default 1
    # genid               the first start's GenID; random when not given,
    #                     and new at every later start (4.3.1)
    # hello_period        seconds between Hellos (4.11)
    # holdtime            sent in every Hello; 3.5 times hello_period
    #                     when not given (4.11)
    # lan_prune_delay     whether to send the LAN Prune Delay option,
    #                     which 4.3.1 asks for on multi-access LANs
    # propagation_delay   Propagation_Delay(I), seconds; default 0.5
    # override_interval   Override_Interval(I), seconds; default 2.5
    # tracking            the T bit: we can disable Join suppression
    # secondary           secondary addresses, sent in the Address List
    # random              a Random, for GenIDs and the Hello delays
    def initialize(interface:, address:, dr_priority: DEFAULT_PRIORITY, genid: nil, hello_period: HELLO_PERIOD,
                   holdtime: nil, lan_prune_delay: true, propagation_delay: PROPAGATION_DELAY_DEFAULT,
                   override_interval: T_OVERRIDE_DEFAULT, tracking: false, secondary: [], random: Random.new)
      @interface = interface
      @address = address.to_s
      @dr_priority = dr_priority
      @first_genid = genid
      @hello_period = hello_period
      @holdtime = holdtime || (3.5 * hello_period).round
      # A Holdtime that does not fit 16 bits cannot be sent as given.
      raise ArgumentError, "holdtime #{@holdtime} is above 65535" if @holdtime > Codec::U16

      @lan_prune_delay = lan_prune_delay
      @propagation_delay = propagation_delay
      @override_interval = override_interval
      @tracking = tracking
      @secondary = secondary.map(&:to_s)
      @random = random
      @neighbors = {}
      @started = false
      @dr = @address
    end

    def started?
      @started
    end

    # The neighbors, by primary address, as recorded from their Hellos.
    def neighbors
      @neighbors.values
    end

    def neighbor(address)
      @neighbors[address.to_s]
    end

    # True when a Hello was heard from address: the test 4.3.1 asks of
    # a Join/Prune or an Assert before it is accepted.
    def neighbor?(address)
      @neighbors.key?(address.to_s)
    end

    # NBR(I, A) of 4.1.6 (4.3.4): the primary address of the neighbor
    # whose primary or secondary address is A, or nil.
    def nbr(address)
      a = address.to_s
      return a if @neighbors.key?(a)

      @neighbors.each_value.find { _1.secondary.include?(a) }&.address
    end

    # PIM starts on the interface: a new GenID, and the first Hello at a
    # random time between 0 and Triggered_Hello_Delay (4.3.1).
    def start(now)
      return [] if @started

      @started = true
      @genid = @first_genid || @random.rand(Codec::U32 + 1)
      @first_genid = nil
      @announced = nil
      @hello_at = now + @random.rand * TRIGGERED_HELLO_DELAY
      @triggered_at = nil
      []
    end

    # PIM stops on the interface: a Hello with Holdtime 0 at once
    # (4.3.1), and every neighbor forgotten.
    def stop(now)
      return [] unless @started

      out = [Send.new(build(holdtime: 0), @address)]
      out.concat(@neighbors.keys.map { NeighborDown.new(_1, :stopped) })
      @neighbors.clear
      @started = false
      @hello_at = @triggered_at = nil
      out.concat(elect)
      out
    end

    # The earliest time tick has something to do, or nil.
    def next_due
      return nil unless @started

      [@hello_at, @triggered_at, *@neighbors.each_value.map(&:expires)].compact.min
    end

    # What is due at now: neighbors whose Neighbor Liveness Timer ran
    # out (4.3.2), then a triggered or periodic Hello (4.3.1).
    def tick(now)
      return [] unless @started

      out = expire(now)
      if @hello_at <= now
        # After the initial random interval, every Hello_Period; the
        # Hello Timer is reset only when it expires (4.3.1).
        @hello_at = now + @hello_period
        out << hello
      elsif @triggered_at && @triggered_at <= now
        out << hello
      end
      out
    end

    # Hellos due before a Join/Prune or an Assert goes out on this
    # interface: one at once when this address has sent none yet, or
    # when a triggered Hello to a new or restarted neighbor is still
    # waiting (4.3.1). The periodic Hello keeps its time.
    def hello_first(now)
      return [] unless @started
      return [] if @announced == @address && @triggered_at.nil?

      [hello]
    end

    # A Hello received on the interface from src, its IP source (4.3.2).
    # Our own Hello looped back is ignored.
    def receive(message, src:, now:)
      return [] unless @started

      src = src.to_s
      return [] if src == @address

      # A Hello after the neighbor's timer ran out, before tick saw it,
      # finds the neighbor gone and comes back as a new one.
      out = expire(now)
      old = @neighbors[src]
      holdtime = message.holdtime
      if holdtime&.zero?
        # A goodbye: the neighbor is timed out at once (4.9.2).
        return out unless old

        @neighbors.delete(src)
        return out + [NeighborDown.new(src, :goodbye)] + elect
      end

      fresh = record(message, src, holdtime || (3.5 * HELLO_PERIOD).round, now, old)
      if old.nil?
        out << NeighborUp.new(src)
        trigger(now)
      elsif fresh.genid && fresh.genid != old.genid
        # A new GenID: the old Hello information is superseded (4.3.1).
        out << NeighborRestart.new(src, old.genid, fresh.genid)
        trigger(now)
      end
      @neighbors[src] = fresh
      out.concat(claim(fresh))
      out.concat(elect)
      out
    end

    # Changes to this router's own settings. A new DR priority may move
    # the DR (4.3.2). A new secondary address list is sent at once, in a
    # Hello with a nonzero Holdtime (4.3.1).
    def set(now, dr_priority: nil, secondary: nil)
      out = []
      unless dr_priority.nil?
        @dr_priority = dr_priority
        out.concat(elect)
      end
      unless secondary.nil?
        @secondary = secondary.map(&:to_s)
        out << hello if @started
      end
      out
    end

    # The interface's primary address changes: a goodbye from the old
    # address at once, then a Hello from the new one (4.3.1).
    def readdress(now, address)
      address = address.to_s
      return [] if address == @address

      out = []
      out << Send.new(build(holdtime: 0), @address) if @started
      @address = address
      out << hello if @started
      out.concat(elect)
    end

    # DR(I) (4.3.2): this router's address or a neighbor's.
    attr_reader :dr

    # I_am_DR(I) (4.3.2).
    def i_am_dr?
      @dr == @address
    end

    # lan_delay_enabled(I) (4.3.3): every neighbor sent a LAN Prune
    # Delay option.
    def lan_delay_enabled?
      @neighbors.each_value.all?(&:lan_prune_delay_present?)
    end

    # Effective_Propagation_Delay(I), seconds (4.3.3).
    def effective_propagation_delay
      return PROPAGATION_DELAY_DEFAULT unless lan_delay_enabled?

      [@propagation_delay, *@neighbors.each_value.map(&:propagation_delay)].max
    end

    # Effective_Override_Interval(I), seconds (4.3.3).
    def effective_override_interval
      return T_OVERRIDE_DEFAULT unless lan_delay_enabled?

      [@override_interval, *@neighbors.each_value.map(&:override_interval)].max
    end

    # Suppression_Enabled(I) (4.3.3). As the RFC's function, it looks at
    # the neighbors' T bits only.
    def suppression_enabled?
      return true unless lan_delay_enabled?

      @neighbors.each_value.any? { !_1.tracking }
    end

    # The Hello this router sends now (4.3.1): Holdtime, the LAN Prune
    # Delay when configured, the DR Priority and the GenID always, and
    # the Address List when there are secondary addresses.
    def build(holdtime: @holdtime)
      options = [{ type: :holdtime, value: holdtime }]
      if @lan_prune_delay
        options << { type: :lan_prune_delay, t: @tracking,
                     propagation_delay: (@propagation_delay * 1000).round,
                     override_interval: (@override_interval * 1000).round }
      end
      options << { type: :dr_priority, value: @dr_priority }
      options << { type: :genid, value: @genid || 0 }
      options << { type: :address_list, addresses: @secondary } unless @secondary.empty?
      Hello.new(options: options)
    end

    private

    # Neighbors whose Neighbor Liveness Timer ran out by now (4.3.2),
    # removed, and the DR elected again.
    def expire(now)
      gone = @neighbors.each_value.select { _1.expires && _1.expires <= now }
      gone.each { @neighbors.delete(_1.address) }
      out = gone.map { NeighborDown.new(_1.address, :expired) }
      out.concat(elect) unless gone.empty?
      out
    end

    def hello
      @announced = @address
      @triggered_at = nil
      Send.new(build, @address)
    end

    # A Hello to a new or restarted neighbor within rand(0,
    # Triggered_Hello_Delay), unless one is already waiting (4.3.1).
    def trigger(now)
      at = now + @random.rand * TRIGGERED_HELLO_DELAY
      @triggered_at = [@triggered_at, at].compact.min
    end

    def record(message, src, holdtime, now, old)
      lan = message.option(:lan_prune_delay)
      lan = nil unless lan.is_a?(Option::LanPruneDelay)
      priority = message.option(:dr_priority)
      genid = message.option(:genid)
      list = message.option(:address_list)
      Neighbor.new(
        address: src,
        genid: genid.is_a?(Option::GenerationId) ? genid.value : nil,
        dr_priority: priority.is_a?(Option::DrPriority) ? priority.value : nil,
        holdtime: holdtime,
        propagation_delay: lan && lan.propagation_delay / 1000.0,
        override_interval: lan && lan.override_interval / 1000.0,
        tracking: lan&.t?,
        secondary: secondary_of(list, src),
        since: old && !restarted?(old, genid) ? old.since : now,
        expires: holdtime == FOREVER ? nil : now + holdtime
      )
    end

    def restarted?(old, genid)
      genid.is_a?(Option::GenerationId) && genid.value != old.genid
    end

    # The Address List replaces the neighbor's secondary addresses, and
    # its absence deletes them; the primary address is left out (4.3.4).
    # Only addresses of the primary's family are kept: FRR 10.7.1's IPv4
    # Hello lists its IPv6 addresses too (test/fixtures/frr-pim.pcap).
    def secondary_of(list, src)
      return [] unless list.is_a?(Option::AddressList)

      v6 = src.include?(':')
      list.addresses.select { _1.readable? && _1.ipv6? == v6 }.map(&:address).uniq - [src]
    end

    # A secondary address another neighbor had moves to this one; only
    # the most recent mapping is kept (4.3.4).
    def claim(fresh)
      out = []
      fresh.secondary.each do |a|
        @neighbors.each_value.select { _1.address != fresh.address && _1.secondary.include?(a) }.each do |other|
          @neighbors[other.address] = other.with(secondary: other.secondary - [a])
          out << AddressConflict.new(a, other.address, fresh.address)
        end
      end
      out
    end

    # DR(I) and dr_is_better (4.3.2), with this router as the first
    # candidate. A DrChange when the result moved.
    def elect
      by_address = @neighbors.each_value.any? { !_1.dr_priority_present? }
      best = [@address, @dr_priority]
      @neighbors.each_value do |n|
        best = [n.address, n.dr_priority] if better?([n.address, n.dr_priority], best, by_address)
      end
      return [] if best[0] == @dr

      change = DrChange.new(@dr, best[0])
      @dr = best[0]
      [change]
    end

    def better?(a, b, by_address)
      return number(a[0]) > number(b[0]) if by_address

      a[1] > b[1] || (a[1] == b[1] && number(a[0]) > number(b[0]))
    end

    def number(text)
      IPAddr.new(text).to_i
    end
  end
end
