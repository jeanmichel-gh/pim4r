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

require 'pim/codec'

module PIM
  # The encoded addresses of RFC 7761 4.9.1: unicast, group and source.
  # Each is a family, an encoding type and, for a group or a source, a
  # flags octet and a mask length, then the address.
  #
  #   Address::Unicast.new(address: '10.0.0.1')
  #   Address::Group.new(group: '239.1.0.0/16')
  #   Address::Source.new(source: '10.9.9.9', wildcard: true, rpt: true)
  #
  # The family is IANA's: 1 for IPv4, 2 for IPv6, read from the address
  # unless given. Encoding type 0 is the family's native one, the only
  # one defined. An address of any other family or encoding cannot be
  # read, since nothing says how long it is: it is kept as octets:, with
  # every octet that followed it, and written back as it came.
  module Address
    IPV4 = 1
    IPV6 = 2
    LENGTHS = { IPV4 => 4, IPV6 => 16 }.freeze

    # How many octets the encoded address at offset takes: its header and
    # its address, or every octet left when it cannot be read.
    def self.size_at(klass, octets, offset)
      rest = octets.bytesize - offset
      head = klass::HEAD
      return rest if rest < head

      length = LENGTHS[octets.getbyte(offset)]
      return rest unless length && octets.getbyte(offset + 1).zero? && rest >= head + length

      head + length
    end

    # Reads the encoded address of klass at offset: [address, octets used].
    def self.read(klass, octets, offset)
      size = size_at(klass, octets, offset)
      [klass.new(octets.byteslice(offset, size)), size]
    end

    # What the three kinds share.
    class Base
      attr_reader :family, :encoding, :address, :octets

      def initialize(arg = nil, **fields)
        case arg
        when nil then assign(fields)
        when Hash then assign(arg)
        when String then parse(Codec.binary(arg))
        when self.class then parse(arg.encode)
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      end

      # True when the address could be read: a known family, the native
      # encoding, and as many octets as the family has.
      def readable?
        !@address.nil?
      end

      def ipv6?
        @family == IPV6
      end

      # The full length of the family's address, in bits: 32 or 128.
      def full_length
        ipv6? ? 128 : 32
      end

      def encode
        [@family, @encoding].pack('CC').b << flags_octets << (@address ? Codec.address_octets(@address) : @octets)
      end

      def to_shex
        Codec.hex(encode)
      end

      def ==(other)
        other.class == self.class && encode == other.encode
      end
      alias eql? ==

      def hash
        [self.class, encode].hash
      end

      private

      def parse(octets)
        raise ArgumentError, "an encoded address is at least #{self.class::HEAD} octets" if octets.bytesize < self.class::HEAD

        @family, @encoding = octets.unpack('CC')
        parse_flags(octets)
        rest = octets.byteslice(self.class::HEAD..)
        length = LENGTHS[@family]
        if length && @encoding.zero? && rest.bytesize == length
          @address = Codec.address_text(rest)
          @octets = nil
        else
          @address = nil
          @octets = rest
        end
      end

      # The address text, or nil and the octets of one that cannot be
      # read. The family follows the address unless given.
      def assign_address(text, h)
        @encoding = Codec.int('encoding type', h.fetch(:encoding, 0), Codec::U8)
        if h.key?(:octets)
          raise ArgumentError, "#{self.class.name} takes #{key} or octets:, not both" if text

          @family = Codec.int('address family', h.fetch(:family, IPV4), Codec::U8)
          @address = nil
          @octets = Codec.binary(h[:octets])
        else
          raise ArgumentError, "#{self.class.name} needs #{key}" if text.nil?
          raise ArgumentError, "#{text.inspect} is an address, not a prefix" if text.to_s.include?('/')

          @address = Codec.address_text(Codec.address_octets(text))
          @family = Codec.int('address family', h.fetch(:family, Codec.ipv6?(text) ? IPV6 : IPV4), Codec::U8)
          @octets = nil
        end
      end

      def known!(h, keys)
        unknown = h.keys - keys
        raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?
      end

      # The family and encoding in a hash, where they are not what the
      # address says.
      def head_hash(h)
        natural = @address && (Codec.ipv6?(@address) ? IPV6 : IPV4)
        h[:family] = @family unless @family == natural
        h[:encoding] = @encoding unless @encoding.zero?
        h
      end
    end

    # An Encoded-Unicast address (4.9.1).
    class Unicast < Base
      HEAD = 2

      def to_hash
        h = head_hash(@address ? { address: @address } : {})
        @address ? h : h.merge(octets: @octets)
      end

      def to_s
        @address || "family #{@family} encoding #{@encoding} #{Codec.hex(@octets)}"
      end

      private

      def key
        :address
      end

      def flags_octets
        String.new
      end

      def parse_flags(_octets); end

      def assign(h)
        known!(h, %i[address family encoding octets])
        assign_address(h[:address], h)
      end
    end

    # An Encoded-Group address (4.9.1): the B and Z bits, six reserved
    # bits, and the mask length. Written as a prefix, "239.1.0.0/16";
    # the address is kept as given, host bits included.
    class Group < Base
      HEAD = 4

      attr_reader :reserved, :mask_len

      def bidir?
        @bidir
      end

      def zone?
        @zone
      end

      # "239.1.0.0/16"
      def prefix
        "#{@address}/#{@mask_len}"
      end

      # True for a single group: the mask is the family's full length.
      def single?
        @mask_len == full_length
      end

      def to_hash
        h = @address ? { group: prefix } : { mask_len: @mask_len }
        head_hash(h)
        h[:bidir] = true if @bidir
        h[:zone] = true if @zone
        h[:reserved] = @reserved unless @reserved.zero?
        @address ? h : h.merge(octets: @octets)
      end

      def to_s
        s = @address ? prefix : "family #{@family} encoding #{@encoding} #{Codec.hex(@octets)}/#{@mask_len}"
        s += ' bidir' if @bidir
        s += ' zone' if @zone
        s
      end

      private

      def key
        :group
      end

      def flags_octets
        [(@bidir ? 0x80 : 0) | (@reserved << 1) | (@zone ? 1 : 0), @mask_len].pack('CC').b
      end

      def parse_flags(octets)
        flags, @mask_len = octets.byteslice(2, 2).unpack('CC')
        @bidir = flags.anybits?(0x80)
        @zone = flags.anybits?(0x01)
        @reserved = (flags >> 1) & 0x3f
      end

      def assign(h)
        known!(h, %i[group family encoding bidir zone reserved mask_len octets])
        text, length = split(h[:group])
        assign_address(text, h)
        @mask_len = Codec.int('mask length', h.fetch(:mask_len, length || full_length), Codec::U8)
        @bidir = Codec.bool('bidir', h.fetch(:bidir, false))
        @zone = Codec.bool('zone', h.fetch(:zone, false))
        @reserved = Codec.int('reserved', h.fetch(:reserved, 0), 0x3f)
      end

      def split(prefix)
        return [nil, nil] if prefix.nil?

        text, length = prefix.to_s.split('/', 2)
        [text, length && Integer(length, 10)]
      rescue ArgumentError
        raise ArgumentError, "group #{prefix.inspect} is not ADDRESS or ADDRESS/LENGTH"
      end
    end

    # An Encoded-Source address (4.9.1): five reserved bits, then S, W
    # (wildcard) and R (rpt), and the mask length. S is set for PIM-SM.
    # A mask that is not the full length is written as a prefix,
    # "10.0.0.0/24".
    class Source < Base
      HEAD = 4

      attr_reader :reserved, :mask_len

      def sparse?
        @sparse
      end

      def wildcard?
        @wildcard
      end

      def rpt?
        @rpt
      end

      # :star_g for (*,G), :sg_rpt for (S,G,rpt), :sg for (S,G), from the
      # W and R bits (4.9.5.1); :wc_without_rpt for W alone, which no
      # entry is.
      def kind
        return @rpt ? :star_g : :wc_without_rpt if @wildcard

        @rpt ? :sg_rpt : :sg
      end

      def to_hash
        h = if @address
              { source: @mask_len == full_length ? @address : "#{@address}/#{@mask_len}" }
            else
              { mask_len: @mask_len }
            end
        head_hash(h)
        h[:wildcard] = true if @wildcard
        h[:rpt] = true if @rpt
        h[:sparse] = false unless @sparse
        h[:reserved] = @reserved unless @reserved.zero?
        @address ? h : h.merge(octets: @octets)
      end

      # As tcpdump -v writes a source: "10.9.9.9(S)", "10.0.0.1(SWR)".
      def to_s
        bits = (@sparse ? 'S' : '') + (@wildcard ? 'W' : '') + (@rpt ? 'R' : '')
        a = @address ? @address : "family #{@family} #{Codec.hex(@octets)}"
        a += "/#{@mask_len}" unless @address && @mask_len == full_length
        bits.empty? ? a : "#{a}(#{bits})"
      end

      private

      def key
        :source
      end

      def flags_octets
        [(@reserved << 3) | (@sparse ? 4 : 0) | (@wildcard ? 2 : 0) | (@rpt ? 1 : 0), @mask_len].pack('CC').b
      end

      def parse_flags(octets)
        flags, @mask_len = octets.byteslice(2, 2).unpack('CC')
        @reserved = flags >> 3
        @sparse = flags.anybits?(4)
        @wildcard = flags.anybits?(2)
        @rpt = flags.anybits?(1)
      end

      def assign(h)
        known!(h, %i[source family encoding sparse wildcard rpt reserved mask_len octets])
        text, length = h[:source]&.to_s&.split('/', 2)
        assign_address(text, h)
        length &&= Integer(length, 10)
        @mask_len = Codec.int('mask length', h.fetch(:mask_len, length || full_length), Codec::U8)
        @sparse = Codec.bool('sparse', h.fetch(:sparse, true))
        @wildcard = Codec.bool('wildcard', h.fetch(:wildcard, false))
        @rpt = Codec.bool('rpt', h.fetch(:rpt, false))
        @reserved = Codec.int('reserved', h.fetch(:reserved, 0), 0x1f)
      end
    end
  end
end
