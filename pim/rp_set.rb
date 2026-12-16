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

module PIM
  # The group-range-to-RP mappings and RP(G) (RFC 7761 4.7.1): the
  # longest group range that matches, then the best priority, then the
  # hash of 4.7.2 among what is left.
  #
  #   set = RpSet.new
  #   set.add(group: '239.1.0.0/16', rp: '10.0.0.1')
  #   set.add(group: '239.0.0.0/8', rp: '10.0.0.2')
  #   set.rp('239.1.2.3')            # => '10.0.0.1', the longer range
  #   set.rp('239.2.2.3')            # => '10.0.0.2'
  #   set.rp('238.0.0.1')            # => nil
  #
  # A priority is an RP Priority as RFC 5059 4.1 carries it: 0 is the
  # highest, the lower the better. A static mapping has priority 0
  # unless given; static and BSR mappings are chosen among together,
  # by the same three steps. How FRR weighs one against the other is
  # not measured yet; step 5 does.
  #
  # Validation.check takes it as rp:, through call.
  class RpSet
    # The hash mask when no mechanism gives one: 30 bits for IPv4, 126
    # for IPv6 (4.7.2). BSR gives its own in each Bootstrap.
    DEFAULT_HASH_MASK_LEN = { Socket::AF_INET => 30, Socket::AF_INET6 => 126 }.freeze

    # One mapping. origin is :static or :bsr. hash_mask_len is the
    # mask its mechanism gave, a BSR's from its Bootstrap (RFC 5059
    # 3.1.5); nil for the default.
    Mapping = Data.define(:group, :rp, :priority, :origin, :hash_mask_len) do
      def initialize(group:, rp:, priority:, origin:, hash_mask_len: nil)
        super
      end

      def to_s = "#{group}/#{group.prefix} RP #{rp} priority #{priority} #{origin}"
    end

    # hash_mask_len: the hash mask's length for each family, when not
    # the default: { Socket::AF_INET => 30 }, or one number for both.
    def initialize(hash_mask_len: nil)
      @hash_mask_len = DEFAULT_HASH_MASK_LEN.merge(
        hash_mask_len.is_a?(Integer) ? DEFAULT_HASH_MASK_LEN.keys.to_h { [_1, hash_mask_len] } : hash_mask_len || {}
      )
      @mappings = []
      @chosen = {}
    end

    def mappings
      @mappings.dup
    end

    # A group range to an RP. The same range and RP again replaces the
    # old mapping.
    def add(group:, rp:, priority: 0, origin: :static, hash_mask_len: nil)
      g = IPAddr.new(group.to_s)
      m = Mapping.new(g, IPAddr.new(rp.to_s).to_s, priority, origin, hash_mask_len)
      @mappings.reject! { _1.group == g && _1.group.prefix == g.prefix && _1.rp == m.rp }
      @mappings << m
      @chosen.clear
      m
    end

    # Removes the mappings of a range, of one RP in it when rp is given,
    # or every mapping of an origin.
    def remove(group: nil, rp: nil, origin: nil)
      g = group && IPAddr.new(group.to_s)
      @chosen.clear
      @mappings.reject! do |m|
        (g.nil? || (m.group == g && m.group.prefix == g.prefix)) && (rp.nil? || m.rp == rp.to_s) &&
          (origin.nil? || m.origin == origin)
      end
    end

    def hash_mask_len(family)
      @hash_mask_len.fetch(family)
    end

    # The candidate RPs for group after 4.7.1's first two steps: the
    # mappings of the longest matching range, then those of the best
    # priority.
    def candidates(group)
      a = IPAddr.new(group.to_s)
      match = @mappings.select { _1.group.include?(a) }
      return [] if match.empty?

      longest = match.map { _1.group.prefix }.max
      match = match.select { _1.group.prefix == longest }
      best = match.map(&:priority).min
      match.select { _1.priority == best }
    end

    # RP(G): the RP's address, or nil when no range matches. One
    # candidate is the RP; among several, the hash decides (4.7.1, 4.7.2),
    # with their mechanism's mask when they all have the same one.
    #
    # Tree asks it on every packet and timer, so each group's answer is
    # kept until a mapping is added or removed, for up to CHOSEN groups.
    CHOSEN = 4096

    def rp(group)
      text = group.to_s
      return @chosen[text] if @chosen.key?(text)

      @chosen.clear if @chosen.size >= CHOSEN
      @chosen[text] = choose(text)&.freeze
    end
    alias call rp

    private

    def choose(group)
      found = candidates(group)
      list = found.map(&:rp).uniq
      return list.first if list.size <= 1

      a = IPAddr.new(group.to_s)
      masks = found.map(&:hash_mask_len).uniq
      mask = masks.size == 1 && masks.first ? masks.first : hash_mask_len(a.family)
      list.max_by { [RpSet.hash_value(a, _1, mask), IPAddr.new(_1).to_i] }
    end

    public

    # Value(G, M, C(i)) of 4.7.2:
    #
    #   (1103515245 * ((1103515245 * (G&M) + 12345) XOR C(i)) + 12345) mod 2^31
    #
    # G&M is the group under a mask of mask_len ones. For IPv6, G&M and
    # C(i) are first made 32-bit digests: an IPv4-compatible address
    # (::a.b.c.d) gives its IPv4 address, any other the exclusive-or of
    # its four 32-bit words (4.7.2, step 1).
    def self.hash_value(group, rp, mask_len)
      g = IPAddr.new(group.to_s).mask(mask_len)
      gm = digest(g)
      c = digest(IPAddr.new(rp.to_s))
      (1_103_515_245 * ((1_103_515_245 * gm + 12_345) ^ c) + 12_345) % (2**31)
    end

    # A 32-bit digest of an address (4.7.2). For IPv6, the exclusive-or
    # of its four 32-bit words; an IPv4-compatible address (::a.b.c.d)
    # has three zero words, so this gives its IPv4 address, as 4.7.2
    # asks of one.
    def self.digest(addr)
      n = addr.to_i
      return n if addr.ipv4?

      [96, 64, 32, 0].map { (n >> _1) & 0xffff_ffff }.reduce(:^)
    end
  end
end
