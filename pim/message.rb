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
require 'pim/address'

module PIM
  # A PIM message (RFC 7761 4.9): the header, then a body by type.
  #
  #   |PIM Ver| Type  |   Reserved    |           Checksum            |
  #
  #   Message.new(type: :hello, options: [{ type: :holdtime, value: 105 }])
  #   Message.new(type: :register, null: true, checksum: 0xdead)  # wrong on purpose
  #   Message.new(octets)
  #   Message.new(other)
  #
  # Message.new gives the class of the type: Hello, Register,
  # RegisterStop, JoinPrune, Bootstrap, Assert or CandidateRpAdv. Any
  # other type, PIM-DM's Graft (6) and Graft-Ack (7) among them, is a
  # Message::Unknown with its body's octets. So is a message of a known
  # type too short for its fixed fields, and one built with body:.
  #
  # The checksum (4.9, and routescope's docs/design/pim-sm.md, "The
  # checksum's contract"):
  #
  # - encode(src: nil, dst: nil) is the one way to octets. A checksum
  #   given, or read from the wire, is written as it is.
  # - Without one, encode computes it: over the whole message, or a
  #   Register's first 8 octets. Over IPv6 it covers the pseudo-header
  #   too, so it needs src: and dst:, and encode refuses without them.
  #   A message is over IPv6 when src: is, or when the address its type
  #   says must match the IP header's is: J/P's upstream neighbor,
  #   Assert's and Register-Stop's group, Bootstrap's BSR, C-RP-Adv's RP,
  #   a Register's inner packet. A Hello has none: give src: and dst:
  #   for an IPv6 Hello.
  # - parse never judges the checksum. A read checksum that is the one
  #   encode would compute over IPv4 is dropped, so to_hash shows a
  #   checksum only where it differs or is over IPv6. checksum_ok? tells
  #   whether the one on the wire is right.
  class Message
    REGISTRY = {}
    NAMES = {}
    HEAD = 4
    VERSION = 2
    ALL_PIM_ROUTERS = '224.0.0.13'
    ALL_PIM_ROUTERS6 = 'ff02::d'

    # Octets that end before a fixed field: the message is read as
    # Unknown, or a list stops there.
    Short = Class.new(StandardError)

    # Reads fields from a body, and raises Short when they are not there.
    class Reader
      attr_reader :octets, :pos

      def initialize(octets)
        @octets = octets
        @pos = 0
      end

      def remaining
        @octets.bytesize - @pos
      end

      def take(n)
        raise Short if remaining < n

        s = @octets.byteslice(@pos, n)
        @pos += n
        s
      end

      def unpack(format, n)
        take(n).unpack(format)
      end

      def address(klass)
        raise Short if remaining < klass::HEAD

        a, used = Address.read(klass, @octets, @pos)
        @pos += used
        a
      end

      def rest
        s = @octets.byteslice(@pos..)
        @pos = @octets.bytesize
        s
      end

      def seek(pos)
        @pos = pos
      end
    end

    class << self
      attr_reader :code, :message_name, :title

      def register(code, name, title)
        @code = code
        @message_name = name
        @title = title
        Message::REGISTRY[code] = self
        Message::NAMES[name] = self
      end

      def class_for(type)
        return NAMES.fetch(type) { raise ArgumentError, "unknown message #{type.inspect}" } if type.is_a?(Symbol)

        REGISTRY[type] || Unknown
      end

      def new(arg = nil, **fields)
        return super unless equal?(Message)

        klass = case arg
                when String then string_class(Codec.binary(arg))
                when Message then arg.class
                when Hash, nil then hash_class(arg || fields)
                else raise ArgumentError, "invalid argument, #{arg.inspect}"
                end
        klass.new(arg, **fields)
      end

      # The body's fields, in order, for assign's check of a hash's keys.
      def fields
        const_defined?(:FIELDS) ? self::FIELDS : []
      end

      private

      def string_class(octets)
        raise ArgumentError, "a PIM message is at least #{HEAD} octets, got #{octets.bytesize}" if octets.bytesize < HEAD

        klass = REGISTRY[octets.getbyte(0) & 0x0f]
        return Unknown unless klass

        klass.allocate.send(:parse_body, Reader.new(octets.byteslice(HEAD..)))
        klass
      rescue Short
        Unknown
      end

      def hash_class(h)
        type = h[:type]
        raise ArgumentError, 'a message hash needs :type' if type.nil?
        return Unknown if h.key?(:body)

        class_for(type)
      end
    end

    BASE = %i[type version reserved checksum].freeze

    attr_reader :version, :reserved, :trailer

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(Codec.binary(arg))
      when Message
        raise ArgumentError, "a #{arg.class.name} is not a #{self.class.name}" unless arg.instance_of?(self.class)

        arg.encodable? ? parse(arg.encode) : assign(arg.to_hash)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    def type
      self.class.code
    end

    def name
      self.class.message_name
    end

    # The checksum on the wire: the one given or read, else the one
    # encode computes over IPv4; nil for IPv6 without addresses.
    def checksum
      @checksum || (ipv6? ? nil : computed_checksum)
    end

    # The checksum given or read, when it is not the computed one.
    def given_checksum
      @checksum
    end

    # True when the message names an IPv6 address where the IP header's
    # family must match it.
    def ipv6?
      family == Address::IPV6
    end

    # The family the message's type ties to the IP header's, or nil.
    def family
      nil
    end

    # True when encode needs no addresses.
    def encodable?
      !@checksum.nil? || !ipv6?
    end

    def encode(src: nil, dst: nil)
      body = body_octets << @trailer
      sum = @checksum || computed_checksum(src: src, dst: dst, body: body)
      header(sum) << body
    end

    # The checksum over the message with its checksum field zeroed: its
    # first 8 octets for a Register, unless whole:. Over IPv6 with the
    # pseudo-header, from src: and dst:.
    def computed_checksum(src: nil, dst: nil, whole: false, body: nil)
      body ||= body_octets << @trailer
      covered = header(0) << (whole ? body : checksummed(body))
      if src || dst
        raise ArgumentError, 'a checksum over IPv6 needs both src: and dst:' unless src && dst
        return Codec.checksum(covered) unless Codec.ipv6?(src)

        return Codec.checksum(Codec.pseudo_header(src, dst, pseudo_length(covered.bytesize)) + covered)
      end
      raise ArgumentError, "an IPv6 #{self.class.title} checksum needs src: and dst:, the IPv6 addresses" if ipv6?

      Codec.checksum(covered)
    end

    # True when the checksum on the wire is the computed one. Over IPv6,
    # src: and dst: are the addresses the message came with.
    # A message built without a checksum has the one encode computes.
    def checksum_ok?(src: nil, dst: nil, whole: false)
      return true if @checksum.nil? && ipv6?

      wire = @checksum || computed_checksum
      wire == computed_checksum(src: src, dst: dst, whole: whole)
    end

    def to_shex(src: nil, dst: nil)
      Codec.hex(encode(src: src, dst: dst))
    end

    def to_hash
      h = { type: name }
      h[:version] = @version unless @version == VERSION
      h.merge!(reserved_hash)
      h[:checksum] = @checksum if @checksum
      h.merge!(body_hash)
      h[:trailer] = @trailer unless @trailer.empty?
      h
    end

    # tcpdump 4.99's line: "PIMv2, Hello, length 56". The length is the
    # PIM message's. tcpdump names no type in another version.
    def to_s
      return "PIMv#{@version}, length #{length}" unless @version == VERSION

      "PIMv#{@version}, #{title}, length #{length}"
    end

    def title
      self.class.title
    end

    def length
      HEAD + body_octets.bytesize + @trailer.bytesize
    end

    def ==(other)
      other.class == self.class && identity == other.identity
    end
    alias eql? ==

    def hash
      [self.class, identity].hash
    end

    protected

    def identity
      encodable? ? encode : to_hash
    end

    private

    def header(sum)
      [(@version << 4) | (type & 0x0f), reserved_octet, sum].pack('CCn').b
    end

    def reserved_octet
      @reserved
    end

    def reserved_hash
      @reserved.zero? ? {} : { reserved: @reserved }
    end

    # The part of the body the checksum covers: all of it but a
    # Register's data packet (4.9).
    def checksummed(body)
      body
    end

    # The pseudo-header's Upper-Layer Packet Length: the message's, or 8
    # for a Register (4.9), even over the whole Register (4.9.3).
    def pseudo_length(length)
      length
    end

    def parse(octets)
      raise ArgumentError, "a PIM message is at least #{HEAD} octets, got #{octets.bytesize}" if octets.bytesize < HEAD

      first, octet, @checksum = octets.unpack('CCn')
      @version = first >> 4
      parse_reserved(octet)
      reader = Reader.new(octets.byteslice(HEAD..))
      parse_body(reader)
      @trailer = reader.rest
      @checksum = nil if !ipv6? && @checksum == computed_checksum
    end

    def parse_reserved(octet)
      @reserved = octet
    end

    def assign(h)
      unknown = h.keys - BASE - self.class.fields - %i[trailer]
      raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

      @version = Codec.int('version', h.fetch(:version, VERSION), 0x0f)
      assign_reserved(h)
      @checksum = h[:checksum] && Codec.int('checksum', h[:checksum], Codec::U16)
      assign_body(h)
      @trailer = Codec.binary(h.fetch(:trailer, ''))
    end

    def assign_reserved(h)
      @reserved = Codec.int('reserved', h.fetch(:reserved, 0), Codec::U8)
    end

    # A hash's address: a String is the address alone, a Hash every field.
    def as_unicast(value)
      case value
      when Address::Unicast then value
      when Hash then Address::Unicast.new(value)
      else Address::Unicast.new(address: value.to_s)
      end
    end

    def as_group(value)
      case value
      when Address::Group then value
      when Hash then Address::Group.new(value)
      else Address::Group.new(group: value.to_s)
      end
    end

    def as_source(value)
      case value
      when Address::Source then value
      when Hash then Address::Source.new(value)
      else Address::Source.new(source: value.to_s)
      end
    end

    # An address as a hash writes it: the address alone when that is all
    # it has.
    def compact(address)
      h = address.to_hash
      h.size == 1 && !h.key?(:octets) && !h.key?(:mask_len) ? h.values.first : h
    end

    # A count field kept only when it differs from the list it counts.
    def count(name, given, actual, h)
      h[name] = given if given && given != actual
    end

    # Any other type, or a known one too short to read: its body as
    # octets.
    #
    #   Message.new(type: 6, body: "\x01\x02".b)
    class Unknown < Message
      FIELDS = %i[body].freeze

      attr_reader :body

      def type
        @type
      end

      def name
        Message::REGISTRY[@type]&.message_name || @type
      end

      # tcpdump 4.99's names for the types PIM-SM does not define.
      OTHER_TITLES = { 6 => 'Graft', 7 => 'Graft Acknowledgement', 9 => 'Prune Refresh',
                       10 => 'DF Election', 11 => 'ECMP Redirect' }.freeze

      def title
        Message::REGISTRY[@type]&.title || OTHER_TITLES.fetch(@type, 'Unknown Type')
      end

      private

      def parse(octets)
        raise ArgumentError, "a PIM message is at least #{HEAD} octets, got #{octets.bytesize}" if octets.bytesize < HEAD

        @type = octets.getbyte(0) & 0x0f
        super
      end

      def parse_body(reader)
        @body = reader.rest
      end

      def body_octets
        @body.dup
      end

      def body_hash
        { body: @body }
      end

      def assign(h)
        t = h[:type]
        @type = Codec.int('type', t.is_a?(Symbol) ? Message.class_for(t).code : t, 0x0f)
        super
      end

      def assign_body(h)
        @body = Codec.binary(h.fetch(:body, ''))
      end
    end
  end
end
