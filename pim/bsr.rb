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
require 'socket'
require 'pim/message'
require 'pim/bootstrap'
require 'pim/candidate_rp_adv'
require 'pim/rp_set'

module PIM
  # RFC 5059's Bootstrap Router mechanism, for the global zone: the
  # election (3.1), the C-RP's advertisements (3.2), the RP-Set at the
  # BSR (3.3), forwarding (3.4), a new neighbor primed (3.5) and the
  # RP-Set stored at every router (3.6). Scoped zones (1.3) come later:
  # a scoped Bootstrap is dropped, and said so.
  #
  #   bsr = Bsr.new(rp_set: rps, candidate: { address: '10.9.9.9', priority: 64 },
  #                 c_rp: { address: '10.9.9.9', groups: ['224.0.0.0/4'] },
  #                 neighbor: ->(interface, address) { ... }, rpf_neighbor: ->(address) { ... })
  #   bsr.start(now)
  #   bsr.receive(bootstrap, src:, dst:, interface:, now:)    # => actions
  #   bsr.receive_c_rp_adv(adv, now:)                          # => actions
  #   bsr.tick(now)                                            # => actions
  #
  # Like Tree it knows no socket and reads no clock: each call gives the
  # time, and the answer is what to send and what changed in the RP-Set,
  # which Bsr keeps in rp_set as mappings of origin :bsr.
  #
  # neighbor answers whether interface has Hello state for address, so a
  # directly connected neighbor (3.1.3); rpf_neighbor answers
  # RPF_neighbor(address), the neighbor's address toward it (the address
  # itself when directly connected), or nil.
  class Bsr
    BS_PERIOD = 60
    BS_TIMEOUT = 130
    BS_MIN_INTERVAL = 10
    C_RP_ADV_PERIOD = 60
    C_RP_ADV_BACKOFF = 3
    # A C-RP's holdtime, 2.5 times C_RP_Adv_Period (4.2), and priority
    # (3.2).
    C_RP_HOLDTIME = 150
    C_RP_PRIORITY = 192
    # The least RP-Holdtime a BSR sends: more than 2.5 times BS_Period
    # SHOULD, more than BS_Period MUST (3.3). Shorter ones are raised to
    # it; 0, a withdrawal, is kept.
    RP_HOLDTIME_FLOOR = 150
    BSR_PRIORITY = 64
    HASH_MASK_LEN = { Socket::AF_INET => 30, Socket::AF_INET6 => 126 }.freeze
    # The most octets of a Bootstrap fragment, header included: a
    # range and its RPs stay in one fragment when they fit (4.1.1).
    MAX_SIZE = 1400

    # A candidate's states (3.1.1) and a non-candidate's (3.1.2).
    CANDIDATE = :candidate
    PENDING = :pending
    ELECTED = :elected
    ACCEPT_ANY = :accept_any
    ACCEPT_PREFERRED = :accept_preferred

    # Send bootstrap to ALL-PIM-ROUTERS on every interface with PIM
    # neighbors, the one it came on included (3.4); or on interface
    # alone, to prime a new neighbor (3.5).
    Flood = Data.define(:bootstrap, :interface) do
      def initialize(bootstrap:, interface: nil)
        super
      end

      def to_s = "bootstrap from #{bootstrap.bsr} on #{interface || 'every interface with neighbors'}"
    end

    # Send message by unicast to to: a C-RP-Adv to the BSR.
    Unicast = Data.define(:message, :to) do
      def to_s = "#{message.type_name} to #{to}"
    end

    # The machine moved, or the BSR it follows changed.
    Change = Data.define(:before, :after, :bsr, :priority) do
      def to_s = "#{before} -> #{after}, BSR #{bsr || 'none'}#{priority ? " priority #{priority}" : ''}"
    end

    # A mapping of the RP-Set came, changed or went: what is :added,
    # :changed, :removed (the BSR no longer lists it, or gave holdtime 0)
    # or :expired (its GET ran out).
    RpChange = Data.define(:what, :group, :rp, :priority, :holdtime) do
      def to_s = "#{group} RP #{rp} #{what}#{what == :added || what == :changed ? " priority #{priority} holdtime #{holdtime}" : ''}"
    end

    # A message not taken, and why: :not_neighbor, :not_rpf (3.1.3),
    # :no_forward_late, :unicast_late, :destination, :scoped, :family,
    # :hash_mask_len (longer than an address), :non_preferred, :not_bsr
    # (3.3).
    Dropped = Data.define(:message, :reason, :from) do
      def to_s = "#{message} from #{from} dropped: #{reason}"
    end

    attr_reader :state, :bsr, :bsr_priority, :family

    # candidate: { address:, priority: 64, hash_mask_len: } makes this
    # router a C-BSR; c_rp: { address:, groups: ['224.0.0.0/4'],
    # priority: 192, holdtime: 150 } a C-RP. addresses are this router's,
    # for a unicast Bootstrap.
    def initialize(rp_set:, family: Socket::AF_INET, candidate: nil, c_rp: nil, random: Random.new,
                   neighbor: ->(_interface, _address) { false }, rpf_neighbor: ->(_address) {},
                   addresses: [], max_size: MAX_SIZE)
      @rp_set = rp_set
      @family = family
      @candidate = candidate && candidate(candidate)
      @c_rp = c_rp && c_rp(c_rp)
      @random = random
      @neighbor = neighbor
      @rpf_neighbor = rpf_neighbor
      @addresses = addresses.map { IPAddr.new(_1.to_s).to_s }
      @max_size = max_size
      @state = nil
      @bsr = nil                # the current BSR's address, and its priority
      @bsr_priority = nil
      @bst = nil                # the Bootstrap Timer's clock time
      @stored = []              # the last BSM's fragments, as received or sent
      @accepted = false         # any BSM accepted for the zone (3.1.3)
      @gets = {}                # [range, rp] => GET's clock time (3.6)
      @partial = {}             # range => [RP Count, { rp => Rp }], of fragment tag @tag (4.1.1)
      @tag = nil
      @crp_set = {}             # at the BSR: [range, rp] => { priority:, expires:, bidir: } (3.3)
      @withdrawn = {}           # at the BSR: [range, rp] => until when it is sent with holdtime 0
      @last_sent = nil
      @crpt = nil               # the C-RP Advertisement Timer, and the backoffs left (3.2)
      @crp_left = 0
    end

    # The machines' first state: Pending-BSR with the Bootstrap Timer at
    # BS_Rand_Override for a C-BSR (3.1.1), Accept Any for others
    # (3.1.2). now is the startup time of 3.1.3's rules.
    def start(now)
      @started = now
      if @candidate
        @state = PENDING
        @bst = now + rand_override
      else
        @state = ACCEPT_ANY
      end
      []
    end

    def candidate? = !@candidate.nil?
    def c_rp? = !@c_rp.nil?
    def elected? = @state == ELECTED

    # For show: the candidacy and the C-RP as configured, with their
    # defaults; the Bootstrap Timer's and the C-RP Advertisement Timer's
    # clock times, nil when stopped.
    def candidacy = @candidate&.dup
    def c_rp_config = @c_rp&.dup
    def bootstrap_timer = @bst
    def c_rp_timer = @crpt

    # The last BSM, as its fragments: to prime a neighbor, and for show.
    def stored = @stored.dup

    # ---- Receiving a Bootstrap (3.1.3, 3.1.4).

    # A Bootstrap received on interface, from src to dst. Answers what to
    # send and what changed.
    def receive(bsm, src:, dst:, interface:, now:)
      src = src.to_s
      dst = dst.to_s
      why = check(bsm, src, dst, interface, now)
      return [Dropped.new(bsm.to_s, why, src)] if why

      multicast = dst == all_pim_routers && !bsm.no_forward?
      weight = weight(bsm.bsr_priority, bsm.bsr.to_s)
      from_current = !@bsr.nil? && bsm.bsr.to_s == @bsr && @state != PENDING && @state != ELECTED
      case @state
      when ACCEPT_ANY then accept(bsm, multicast, now)
      when ACCEPT_PREFERRED
        if weight >= current_weight || from_current
          accept(bsm, multicast, now)
        else
          [Dropped.new(bsm.to_s, :non_preferred, src)]
        end
      when CANDIDATE
        if weight >= current_weight || (from_current && weight >= own_weight)
          accept(bsm, multicast, now)
        elsif from_current
          # Non-preferred BSM from the elected BSR: its priority fell
          # below ours.
          before = @state
          @state = PENDING
          @bst = now + rand_override
          [change(before), *(multicast ? [Flood.new(bootstrap: bsm)] : [])]
        else
          [Dropped.new(bsm.to_s, :non_preferred, src)]
        end
      when PENDING
        return accept(bsm, multicast, now) if weight >= own_weight

        multicast ? [Flood.new(bootstrap: bsm)] : []
      when ELECTED
        return accept(bsm, multicast, now) if weight >= own_weight

        # Non-preferred: assert ourselves with a BSM of our own.
        @bst = [@bst, earliest_bsm(now)].min
        []
      end
    end

    # ---- The C-RP-Set at the BSR (3.3).

    # A Candidate-RP-Advertisement, unicast to this router. Taken only
    # at the elected BSR.
    def receive_c_rp_adv(adv, now:, from: nil)
      from = (from || adv.rp).to_s
      return [Dropped.new(adv.to_s, :not_bsr, from)] unless elected?
      return [Dropped.new(adv.to_s, :family, from)] unless ip_family(adv.rp) == @family

      rp = adv.rp.to_s
      groups = adv.groups.empty? ? [whole_range] : adv.groups.select { group?(_1) }.map { [_1.prefix, _1.bidir?] }
      # No groups is every group. With holdtime 0 that withdraws every
      # range of the RP, as 3.2's "time out the C-RP" asks: FRR
      # withdraws so, though 4.2 forbids a Prefix Count of 0.
      groups = @crp_set.keys.filter_map { |range, r| [range, false] if r == rp } if adv.groups.empty? && adv.holdtime.zero?
      changed = false
      groups.each do |prefix, bidir|
        key = [prefix, rp]
        had = @crp_set[key]
        if adv.holdtime.zero?
          next unless @crp_set.delete(key)

          @withdrawn[key] = now + BS_TIMEOUT
          changed = true
        else
          @crp_set[key] = { priority: adv.priority, holdtime: adv.holdtime, expires: now + adv.holdtime, bidir: bidir }
          @withdrawn.delete(key)
          changed ||= had.nil? || had[:priority] != adv.priority || had[:bidir] != bidir
        end
      end
      @bst = [@bst, earliest_bsm(now)].min if changed
      []
    end

    # The C-RP-Set, for show: range, rp, priority, expiry and bidir.
    def c_rp_set
      @crp_set.map { |(range, rp), v| { group: range, rp: rp, **v } }
    end

    # Each GET, for show: the BSR's mappings' expiry times.
    def expiries
      @gets.map { |(range, rp), at| { group: range, rp: rp, expires: at } }
    end

    # ---- A new neighbor (3.5).

    # A new neighbor on interface, or one with a new GenID, after this
    # router's triggered Hello there. dr says this router is the DR, or
    # would be without the new router: then it sends the stored BSM as a
    # No-Forward Bootstrap.
    def new_neighbor(interface, dr:)
      return [] unless dr && !@stored.empty?

      @stored.map { Flood.new(bootstrap: copy(_1, no_forward: true), interface: interface) }
    end

    # ---- Shutting down (3.2, 3.3).

    # A C-RP sends a C-RP-Adv with holdtime 0; an elected BSR sends its
    # RP-Set with the lowest BSR priority, 0, so that another is elected
    # sooner.
    def shutdown(now)
      out = []
      if @c_rp && @bsr
        adv = c_rp_adv(0)
        if elected?
          receive_c_rp_adv(adv, now: now)
        else
          out << Unicast.new(adv, @bsr)
        end
      end
      out.concat(originate(now, priority: 0)) if elected?
      @crpt = nil
      out
    end

    # ---- Timers (section 5).

    # The clock time of the first timer due, or nil.
    def next_due
      [@bst, @crpt, *@gets.values, *@crp_set.values.map { _1[:expires] }, *@withdrawn.values].compact.min
    end

    # Fires every timer due at now, in time order, each at its own time.
    def tick(now)
      out = []
      loop do
        at = next_due
        break if at.nil? || at > now

        out.concat(fire(at))
      end
      out
    end

    # BS_Rand_Override (section 5): 5 to 23 s, less for a higher weight.
    # Against the stored BSR, else this router alone.
    def rand_override
      my_pri = @candidate[:priority]
      my_addr = IPAddr.new(@candidate[:address]).to_i
      stored = @bsr && @bsr != @candidate[:address]
      stored_pri = stored ? @bsr_priority : my_pri
      stored_addr = stored ? IPAddr.new(@bsr).to_i : my_addr
      best_pri = [stored_pri, my_pri].max
      best_addr = [stored_addr, my_addr].max
      priority_delay = 2 * Math.log2(1 + best_pri - my_pri)
      addr_delay = if best_pri == my_pri
                     Math.log2(1 + best_addr - my_addr) / (bits / 2)
                   else
                     2 - (my_addr.to_f / (2**(bits - 1)))
                   end
      5 + priority_delay + addr_delay
    end

    private

    def candidate(h)
      h = h.transform_keys(&:to_sym)
      { address: IPAddr.new(h.fetch(:address).to_s).to_s, priority: h.fetch(:priority, BSR_PRIORITY),
        hash_mask_len: h.fetch(:hash_mask_len) { HASH_MASK_LEN.fetch(@family) } }
    end

    def c_rp(h)
      h = h.transform_keys(&:to_sym)
      groups = Array(h.fetch(:groups) { [whole_range.first] }).map { IPAddr.new(_1.to_s) }
      { address: IPAddr.new(h.fetch(:address).to_s).to_s, priority: h.fetch(:priority, C_RP_PRIORITY),
        holdtime: h.fetch(:holdtime, C_RP_HOLDTIME), groups: groups.map { "#{_1}/#{_1.prefix}" } }
    end

    # The IP family of an encoded address, nil for one of another
    # family.
    def ip_family(address)
      IPAddr.new(address.to_s).family
    rescue IPAddr::Error
      nil
    end

    def bits = @family == Socket::AF_INET ? 32 : 128

    # A group range this router can use: of its family, its mask no
    # longer than the address.
    def group?(group) = ip_family(group.address) == @family && group.mask_len <= bits

    def all_pim_routers
      @family == Socket::AF_INET ? Message::ALL_PIM_ROUTERS : Message::ALL_PIM_ROUTERS6
    end

    def whole_range
      [@family == Socket::AF_INET ? '224.0.0.0/4' : 'ff00::/8', false]
    end

    # 3.1.3's checks: nil, or why the message is dropped.
    def check(bsm, src, dst, interface, now)
      return :family unless ip_family(bsm.bsr) == @family
      return :not_neighbor unless @neighbor.call(interface, src)

      if dst == all_pim_routers
        if !bsm.no_forward?
          return :not_rpf unless @rpf_neighbor.call(bsm.bsr.to_s) == src
        elsif !startup?(now)
          return :no_forward_late
        end
      elsif @addresses.include?(dst)
        return :unicast_late unless startup?(now)
      else
        return :destination
      end
      return :scoped if bsm.ranges.first&.group&.zone?
      return :hash_mask_len if bsm.hash_mask_len > bits

      nil
    end

    # Only a router just started takes a No-Forward or unicast BSM: no
    # BSM accepted yet, and less than BS_Period since startup.
    def startup?(now) = !@accepted && now - @started <= BS_PERIOD

    # The weight of a BSR (3.1): its priority in the most significant
    # bits, its address in the least.
    def weight(priority, address) = (priority << 128) | IPAddr.new(address).to_i

    def own_weight = weight(@candidate[:priority], @candidate[:address])

    # The current BSR's weight; this router's own in P-BSR (3.1.4).
    def current_weight
      return own_weight if @state == PENDING || @state == ELECTED
      return -1 unless @bsr

      weight(@bsr_priority, @bsr)
    end

    # Receive Preferred BSM, or any in Accept Any: Forward BSM, Store
    # RP-Set, Bootstrap Timer to BS_Timeout, and the candidate in C-BSR,
    # the non-candidate in AP.
    def accept(bsm, multicast, now)
      before = @state
      if before == ELECTED
        @crp_set.clear
        @withdrawn.clear
      end
      old = [@bsr, @bsr_priority]
      @state = @candidate ? CANDIDATE : ACCEPT_PREFERRED
      @bsr = bsm.bsr.to_s
      @bsr_priority = bsm.bsr_priority
      @bst = now + BS_TIMEOUT
      @accepted = true
      out = []
      out << change(before) if before != @state || old != [@bsr, @bsr_priority]
      out << Flood.new(bootstrap: bsm) if multicast
      out.concat(new_bsr(now)) if old[0] != @bsr
      out.concat(store(bsm, now))
      out
    end

    def change(before) = Change.new(before, @state, @bsr, @bsr_priority)

    # A new BSR: the C-RP sends up to three C-RP-Advs, each after
    # C_RP_Adv_Backoff (3.2).
    def new_bsr(now)
      return [] unless @c_rp

      @crpt = now + (@random.rand * C_RP_ADV_BACKOFF)
      @crp_left = 2
      []
    end

    # Store RP-Set (3.1.5) from one fragment: a range is used once all
    # its RP Count RPs came, over the fragments of one tag (4.1.1). An
    # empty BSM changes nothing.
    def store(bsm, now)
      if bsm.fragment_tag != @tag
        @tag = bsm.fragment_tag
        @partial = {}
        @stored = []
      end
      @stored << bsm unless @stored.any? { _1.encode == bsm.encode }
      return [] if empty?(bsm)

      out = rehash(bsm.hash_mask_len)
      bsm.ranges.each do |range|
        next if range.group.bidir? || !group?(range.group)

        prefix = range.group.prefix
        count, rps = @partial[prefix] ||= [range.rp_count, {}]
        range.rps.each { rps[_1.address.to_s] = _1 }
        next if rps.size < count

        @partial.delete(prefix)
        out.concat(use_range(prefix, rps.values, bsm.hash_mask_len, now))
      end
      out
    end

    def empty?(bsm)
      bsm.ranges.empty? || (bsm.ranges.size == 1 && bsm.ranges.first.group.zone? && bsm.ranges.first.rp_count.zero?)
    end

    # One range's RPs from a BSM: the mappings it lists, holdtime 0
    # removed, and the range's other mappings removed.
    def use_range(prefix, rps, mask, now)
      out = []
      listed = rps.map { _1.address.to_s }
      @gets.keys.select { _1[0] == prefix && !listed.include?(_1[1]) }.each do |key|
        out << drop_mapping(key, :removed)
      end
      rps.each do |rp|
        key = [prefix, rp.address.to_s]
        if rp.holdtime.zero?
          out << drop_mapping(key, :removed) if @gets.key?(key)
          next
        end
        old = bsr_mapping(*key)
        @rp_set.add(group: prefix, rp: key[1], priority: rp.priority, origin: :bsr, hash_mask_len: mask)
        @gets[key] = now + rp.holdtime
        if old.nil?
          out << RpChange.new(:added, prefix, key[1], rp.priority, rp.holdtime)
        elsif old.priority != rp.priority
          out << RpChange.new(:changed, prefix, key[1], rp.priority, rp.holdtime)
        end
      end
      out
    end

    # Every mapping of the zone takes the BSM's hash mask length (3.1.5).
    def rehash(mask)
      @rp_set.mappings.select { _1.origin == :bsr && _1.hash_mask_len != mask }.each do |m|
        @rp_set.add(group: "#{m.group}/#{m.group.prefix}", rp: m.rp, priority: m.priority, origin: :bsr,
                    hash_mask_len: mask)
      end
      []
    end

    def bsr_mapping(prefix, rp)
      g = IPAddr.new(prefix)
      @rp_set.mappings.find { _1.origin == :bsr && _1.group == g && _1.group.prefix == g.prefix && _1.rp == rp }
    end

    def drop_mapping(key, what)
      @gets.delete(key)
      m = bsr_mapping(*key)
      @rp_set.remove(group: key[0], rp: key[1], origin: :bsr)
      RpChange.new(what, key[0], key[1], m&.priority, 0)
    end

    # The first timer due at now.
    def fire(now)
      at = now
      if @bst == at
        bst_expired(now)
      elsif @crpt == at
        crpt_expired(now)
      elsif (key = @gets.key(at))
        [drop_mapping(key, :expired)]
      elsif (key = @crp_set.find { _2[:expires] == at }&.first)
        @crp_set.delete(key)
        @withdrawn[key] = now + BS_TIMEOUT
        @bst = [@bst, earliest_bsm(now)].min if elected?
        []
      else
        key = @withdrawn.key(at)
        @withdrawn.delete(key)
        []
      end
    end

    # The Bootstrap Timer's transitions (3.1.1, 3.1.2).
    def bst_expired(now)
      before = @state
      case @state
      when CANDIDATE
        @state = PENDING
        @bst = now + rand_override
        [change(before)]
      when PENDING
        @state = ELECTED
        @bsr = @candidate[:address]
        @bsr_priority = @candidate[:priority]
        [change(before), *new_bsr(now), *originate(now)]
      when ELECTED
        originate(now)
      when ACCEPT_PREFERRED
        # Refresh RP-Set, then Remove BSR state.
        out = @stored.flat_map { store(_1, now) }
        @state = ACCEPT_ANY
        @bsr = nil
        @bsr_priority = nil
        @bst = nil
        @stored = []
        @tag = nil
        [change(before), *out]
      else
        @bst = nil
        []
      end
    end

    # The C-RP Advertisement Timer: an advertisement to the BSR, then the
    # next after a backoff while some are left, else C_RP_Adv_Period.
    def crpt_expired(now)
      out = []
      if @bsr
        adv = c_rp_adv(@c_rp[:holdtime])
        elected? ? receive_c_rp_adv(adv, now: now) : out << Unicast.new(adv, @bsr)
      end
      if @crp_left.positive?
        @crp_left -= 1
        @crpt = now + (@random.rand * C_RP_ADV_BACKOFF)
      else
        @crpt = now + C_RP_ADV_PERIOD
      end
      out
    end

    def c_rp_adv(holdtime)
      CandidateRpAdv.new(priority: @c_rp[:priority], holdtime: holdtime, rp: @c_rp[:address], groups: @c_rp[:groups])
    end

    # The soonest a BSM may go: BS_Min_Interval after the last (3.3).
    def earliest_bsm(now)
      @last_sent ? [now, @last_sent + BS_MIN_INTERVAL].max : now
    end

    # Originate BSM: the RP-Set from the C-RP-Set, in fragments of whole
    # ranges where they fit; stored here as a received BSM would be.
    def originate(now, priority: @candidate[:priority])
      @last_sent = now
      @bst = now + BS_PERIOD
      tag = @random.rand(0x10000)
      fragments = fragment(ranges, tag, priority)
      @tag = nil
      out = fragments.flat_map { store(_1, now) }
      fragments.map { Flood.new(bootstrap: _1) } + out
    end

    # The C-RP-Set by range, each RP's holdtime raised to the floor; a
    # withdrawn RP with holdtime 0. A range with BIDIR and PIM-SM C-RPs
    # keeps the BIDIR ones (3.3).
    def ranges
      by = Hash.new { |h, k| h[k] = [] }
      @crp_set.each do |(range, rp), v|
        by[range] << { address: rp, holdtime: [v[:holdtime], RP_HOLDTIME_FLOOR].max, priority: v[:priority],
                       bidir: v[:bidir] }
      end
      @withdrawn.each_key { |(range, rp)| by[range] << { address: rp, holdtime: 0, priority: 255, bidir: false } }
      by.sort_by { |range, _| [IPAddr.new(range).to_i, IPAddr.new(range).prefix] }.map do |range, rps|
        bidir = rps.any? { _1[:bidir] && _1[:holdtime].positive? }
        rps = rps.select { _1[:holdtime].zero? || _1[:bidir] == bidir }
        { group: { group: range, bidir: bidir }, rps: rps.map { _1.except(:bidir) } }
      end
    end

    # Bootstrap fragments of at most @max_size octets, all of one tag.
    def fragment(list, tag, priority)
      head = { fragment_tag: tag, hash_mask_len: @candidate[:hash_mask_len], bsr_priority: priority,
               bsr: @candidate[:address] }
      fixed = Bootstrap.new(**head, ranges: []).encode.bytesize
      frags = [[]]
      size = fixed
      list.each do |range|
        pieces = split(range, @max_size - fixed)
        pieces.each do |piece|
          octets = Bootstrap::Range.new(piece).encode.bytesize
          if size + octets > @max_size && !frags.last.empty?
            frags << []
            size = fixed
          end
          frags.last << piece
          size += octets
        end
      end
      frags.map { Bootstrap.new(**head, ranges: _1) }
    end

    # A range's RPs over pieces that each fit room, each with the whole
    # range's RP Count (4.1.1).
    def split(range, room)
      whole = Bootstrap::Range.new(range)
      return [range] if whole.encode.bytesize <= room

      each = Bootstrap::Rp.new(range[:rps].first).encode.bytesize
      per = [(room - Bootstrap::Range.new(range.merge(rps: [])).encode.bytesize) / each, 1].max
      range[:rps].each_slice(per).map { range.merge(rps: _1, rp_count: range[:rps].size) }
    end

    def copy(bsm, no_forward:)
      Bootstrap.new(no_forward: no_forward, fragment_tag: bsm.fragment_tag, hash_mask_len: bsm.hash_mask_len,
                    bsr_priority: bsm.bsr_priority, bsr: bsm.bsr, ranges: bsm.ranges)
    end
  end
end
