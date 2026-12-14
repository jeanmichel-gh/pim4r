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

require 'pim/message'
require 'pim/option'

module PIM
  # Bootstrap, type 4 (RFC 5059 4.1): the N (No-Forward) bit in the
  # header's reserved octet, the fragment tag, the hash mask length, the
  # BSR's priority and address, then a group range each with its RPs.
  #
  #   Bootstrap.new(fragment_tag: 0xb70, hash_mask_len: 30, bsr_priority: 10, bsr: '10.99.0.11',
  #                 ranges: [{ group: '239.2.0.0/16',
  #                            rps: [{ address: '10.99.0.12', holdtime: 150, priority: 192 }] }])
  #
  # A range's RP Count is the RPs of the whole message, over every
  # fragment; Frag RP Cnt is this fragment's (4.1). Both follow the RPs
  # given unless given: rp_count:, frag_rp_count:.
  class Bootstrap < Message
    register 4, :bootstrap, 'Bootstrap'
    FIELDS = %i[no_forward fragment_tag hash_mask_len bsr_priority bsr ranges].freeze

    attr_reader :fragment_tag, :hash_mask_len, :bsr_priority, :bsr, :ranges

    def no_forward?
      @no_forward
    end

    def family
      @bsr.family
    end

    # A candidate RP of a range (4.1): its address, holdtime and
    # priority, the lower preferred, and a reserved octet.
    class Rp
      attr_reader :address, :holdtime, :priority, :reserved

      def self.read(reader)
        start = reader.pos
        address = reader.address(Address::Unicast)
        holdtime, priority, reserved = reader.unpack('nCC', 4)
        new(address: address, holdtime: holdtime, priority: priority, reserved: reserved)
      rescue Message::Short
        reader.seek(start)
        raise
      end

      def initialize(arg = nil, **fields)
        case arg
        when nil then assign(fields)
        when Hash then assign(arg)
        when String then parse(Codec.binary(arg))
        when Rp then parse(arg.encode)
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      end

      # Octets past the RP, kept when it is read alone or built with
      # extra:, and written back. A range hands each RP its 8 only.
      def extra
        @extra || String.new
      end

      def encode
        @address.encode << [@holdtime, @priority, @reserved].pack('nCC').b << extra
      end

      def to_shex
        Codec.hex(encode)
      end

      def to_hash
        a = @address.to_hash
        h = { address: a.keys == [:address] ? @address.address : a, holdtime: @holdtime, priority: @priority }
        h[:reserved] = @reserved unless @reserved.zero?
        h[:extra] = extra unless extra.empty?
        h
      end

      # tcpdump -v's: "RP0=10.99.0.12,holdtime=2m31s,prio=192", without
      # the index.
      def to_s
        "#{@address},holdtime=#{Option.duration(@holdtime)},prio=#{@priority}"
      end

      def ==(other)
        other.class == self.class && encode == other.encode
      end
      alias eql? ==

      def hash
        [self.class, encode].hash
      end

      private

      # An RP alone, from its octets: what follows it is kept as extra.
      def parse(octets)
        r = Message::Reader.new(octets)
        copy(whole(r))
        @extra = octets.byteslice(r.pos..) unless r.remaining.zero?
      end

      def whole(reader)
        Rp.read(reader)
      rescue Message::Short
        raise ArgumentError, 'too few octets for an RP'
      end

      def copy(rp)
        @address = rp.address
        @holdtime = rp.holdtime
        @priority = rp.priority
        @reserved = rp.reserved
      end

      def assign(h)
        unknown = h.keys - %i[address holdtime priority reserved extra]
        raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

        a = h.fetch(:address) { raise ArgumentError, 'an RP needs address:' }
        @address = a.is_a?(Address::Unicast) ? a : (a.is_a?(Hash) ? Address::Unicast.new(a) : Address::Unicast.new(address: a.to_s))
        @holdtime = Codec.int('holdtime', h.fetch(:holdtime, 150), Codec::U16)
        @priority = Codec.int('priority', h.fetch(:priority, 192), Codec::U8)
        @reserved = Codec.int('reserved', h.fetch(:reserved, 0), Codec::U8)
        @extra = h.key?(:extra) ? Codec.binary(h[:extra]) : nil
      end
    end

    # A group range and its RPs (4.1).
    class Range
      attr_reader :group, :reserved, :rps

      def self.read(reader)
        start = reader.pos
        group = reader.address(Address::Group)
        count, frag, reserved = reader.unpack('CCn', 4)
        range = new(group: group, rp_count: count, frag_rp_count: frag, reserved: reserved)
        range.send(:read_rps, reader, frag)
        range
      rescue Message::Short
        reader.seek(start)
        raise
      end

      def initialize(arg = nil, **fields)
        case arg
        when nil then assign(fields)
        when Hash then assign(arg)
        when String then parse(Codec.binary(arg))
        when Range then parse(arg.encode)
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      rescue Message::Short
        raise ArgumentError, 'too few octets for a group range'
      end

      def rp_count
        @rp_count || @rps.size
      end

      def frag_rp_count
        @frag_rp_count || @rps.size
      end

      # Octets past the range, kept when it is read alone or built with
      # extra:, and written back. A Bootstrap hands each range its own
      # octets only.
      def extra
        @extra || String.new
      end

      def encode
        count = @rp_count || Codec.counted('RP count', @rps.size, Codec::U8)
        frag = @frag_rp_count || Codec.counted('Frag RP count', @rps.size, Codec::U8)
        @group.encode << [count, frag, @reserved].pack('CCn').b << @rps.map(&:encode).join.b << extra
      end

      def to_shex
        Codec.hex(encode)
      end

      def to_hash
        g = @group.to_hash
        h = { group: g.keys == [:group] ? @group.prefix : g }
        h[:rp_count] = @rp_count if @rp_count && @rp_count != @rps.size
        h[:frag_rp_count] = @frag_rp_count if @frag_rp_count && @frag_rp_count != @rps.size
        h[:reserved] = @reserved unless @reserved.zero?
        h[:rps] = @rps.map(&:to_hash)
        h[:extra] = extra unless extra.empty?
        h
      end

      # tcpdump -v's: "239.2.0.0/16 RPcnt=1 FRPcnt=1 RP0=10.99.0.12,...".
      def to_s
        rps = @rps.each_with_index.map { |rp, i| " RP#{i}=#{rp}" }.join
        "#{@group} RPcnt=#{rp_count} FRPcnt=#{frag_rp_count}#{rps}"
      end

      def ==(other)
        other.class == self.class && encode == other.encode
      end
      alias eql? ==

      def hash
        [self.class, encode].hash
      end

      private

      # A group range alone, from its octets: what follows it is kept as
      # extra.
      def parse(octets)
        r = Message::Reader.new(octets)
        copy(Range.read(r))
        @extra = octets.byteslice(r.pos..) unless r.remaining.zero?
      end

      def read_rps(reader, frag)
        @rps = []
        frag.times { @rps << Rp.read(reader) }
      rescue Message::Short
        nil
      end

      def copy(range)
        %i[@group @reserved @rps @rp_count @frag_rp_count].each do |v|
          instance_variable_set(v, range.instance_variable_get(v))
        end
      end

      def assign(h)
        unknown = h.keys - %i[group rp_count frag_rp_count reserved rps extra]
        raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

        g = h.fetch(:group) { raise ArgumentError, 'a group range needs group:' }
        @group = g.is_a?(Address::Group) ? g : (g.is_a?(Hash) ? Address::Group.new(g) : Address::Group.new(group: g.to_s))
        @rp_count = h[:rp_count] && Codec.int('RP count', h[:rp_count], Codec::U8)
        @frag_rp_count = h[:frag_rp_count] && Codec.int('fragment RP count', h[:frag_rp_count], Codec::U8)
        @reserved = Codec.int('reserved', h.fetch(:reserved, 0), Codec::U16)
        @rps = Array(h.fetch(:rps, [])).map { _1.is_a?(Rp) ? _1 : Rp.new(_1) }
        @extra = h.key?(:extra) ? Codec.binary(h[:extra]) : nil
      end
    end

    # tcpdump -v's: "tag=b70 hashmlen=30 BSRprio=10 BSR=10.99.0.11 (group0: ...)".
    def detail
      s = "tag=#{@fragment_tag.to_s(16)} hashmlen=#{@hash_mask_len} BSRprio=#{@bsr_priority} BSR=#{@bsr}"
      @ranges.each_with_index { |r, i| s += " (group#{i}: #{r})" }
      s
    end

    private

    def reserved_octet
      (@no_forward ? 0x80 : 0) | @reserved
    end

    def parse_reserved(octet)
      @no_forward = octet.anybits?(0x80)
      @reserved = octet & 0x7f
    end

    def assign_reserved(h)
      @no_forward = Codec.bool('no_forward', h.fetch(:no_forward, false))
      @reserved = Codec.int('reserved', h.fetch(:reserved, 0), 0x7f)
    end

    def reserved_hash
      h = {}
      h[:no_forward] = true if @no_forward
      h[:reserved] = @reserved unless @reserved.zero?
      h
    end

    def parse_body(reader)
      @fragment_tag, @hash_mask_len, @bsr_priority = reader.unpack('nCC', 4)
      @bsr = reader.address(Address::Unicast)
      @ranges = []
      @ranges << Range.read(reader) until reader.remaining.zero?
      self
    rescue Short
      raise if @bsr.nil?

      self
    end

    def body_octets
      [@fragment_tag, @hash_mask_len, @bsr_priority].pack('nCC').b << @bsr.encode << @ranges.map(&:encode).join.b
    end

    def body_hash
      { fragment_tag: @fragment_tag, hash_mask_len: @hash_mask_len, bsr_priority: @bsr_priority,
        bsr: compact(@bsr), ranges: @ranges.map(&:to_hash) }
    end

    def assign_body(h)
      @fragment_tag = Codec.int('fragment tag', h.fetch(:fragment_tag, 0), Codec::U16)
      @hash_mask_len = Codec.int('hash mask length', h.fetch(:hash_mask_len, 30), Codec::U8)
      @bsr_priority = Codec.int('BSR priority', h.fetch(:bsr_priority, 64), Codec::U8)
      @bsr = as_unicast(h.fetch(:bsr) { raise ArgumentError, 'a Bootstrap needs bsr:' })
      @ranges = Array(h.fetch(:ranges, [])).map { _1.is_a?(Range) ? _1 : Range.new(_1) }
    end
  end
end
