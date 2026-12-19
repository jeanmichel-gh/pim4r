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

require 'igmp/codec'

module IGMP
  # An IGMP message (RFC 9776 4; RFC 2236 2): the type, an octet whose
  # use is the type's, the checksum, then a body by type.
  #
  #   |     Type      |   (by type)   |           Checksum            |
  #
  #   Message.new(type: :query, version: 3, max_resp: 10.0, group: '232.1.1.1',
  #               sources: ['10.9.9.9'], qrv: 2, qqi: 125)
  #   Message.new(type: :report, version: 3,
  #               records: [{ type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'] }])
  #   Message.new(type: :leave, group: '239.1.1.1', checksum: 0xdead)  # wrong on purpose
  #   Message.new(octets)
  #   Message.new(other)
  #
  # Message.new gives the class of the type: Query, for all three
  # versions; Report, the v1 and v2 Reports; Leave; V3Report. A hash's
  # :report is a V3Report unless its version is 1 or 2. Any other type
  # is a Message::Unknown with its body's octets. So is a known type too
  # short for its fields, a Query of a length RFC 9776 7.1 gives no
  # version to, 9 to 11 octets, and one built with body:.
  #
  # The checksum covers the whole message, the octets after its fields
  # too (RFC 9776 4.1.2, 4.1.10, 4.2.2, 4.2.12; RFC 2236 2.3, 2.5). A
  # checksum given or read is written as it is; without one, encode
  # computes it. parse never judges it: it drops a read checksum that is
  # the computed one, so to_hash shows a checksum only where it is
  # another: a wrong one, or 0xffff where 0x0000 is computed, which is
  # right. checksum_ok? says whether the one on the wire is right.
  #
  # The octets after a message's fields are its trailer: RFC 9776's
  # additional data (4.1.10, 4.2.12), or what follows the first 8
  # octets of a v1 or v2 message (RFC 2236 2.5). They are kept and
  # written back.
  class Message
    REGISTRY = {}
    HEAD = 4
    ALL_SYSTEMS = '224.0.0.1'
    ALL_ROUTERS = '224.0.0.2'
    ALL_V3_ROUTERS = '224.0.0.22'

    # Octets that end before a fixed field: the message is read as
    # Unknown, or a list stops there.
    Short = Class.new(StandardError)

    # Reads fields from a body, and raises Short when they are not there.
    class Reader
      attr_reader :pos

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

      def address
        Codec.address_text(take(4))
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
      attr_reader :message_name, :title

      def register(codes, name, title)
        @message_name = name
        @title = title
        Array(codes).each { Message::REGISTRY[_1] = self }
      end

      # The class of a hash's type: a Symbol with its version, or a type
      # code.
      def class_for(type, version = nil)
        return REGISTRY[type] || Unknown if type.is_a?(Integer)

        case type
        when :query then Query
        when :leave then Leave
        when :report then [1, 2].include?(version) ? Report : V3Report
        else raise ArgumentError, "unknown message #{type.inspect}"
        end
      end

      # The type code of a hash's type and version.
      def code_for(type, version = nil)
        return type if type.is_a?(Integer)

        klass = class_for(type, version)
        klass == Report ? Report::CODES.fetch(version) : klass::CODE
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

      # The body's fields, for assign's check of a hash's keys.
      def fields
        const_defined?(:FIELDS) ? self::FIELDS : []
      end

      # True when octets of this class's type can be read as one: long
      # enough for its fields, and a length its version allows.
      def readable?(octets)
        octets.bytesize >= 8
      end

      private

      def string_class(octets)
        raise ArgumentError, "an IGMP message is at least #{HEAD} octets, got #{octets.bytesize}" if octets.bytesize < HEAD

        klass = REGISTRY[octets.getbyte(0)]
        klass&.readable?(octets) ? klass : Unknown
      end

      def hash_class(h)
        type = h[:type]
        raise ArgumentError, 'a message hash needs :type' if type.nil?
        return Unknown if h.key?(:body)

        class_for(type, h[:version])
      end
    end

    BASE = %i[type checksum].freeze

    attr_reader :trailer

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(Codec.binary(arg))
      when Message
        raise ArgumentError, "a #{arg.class.name} is not a #{self.class.name}" unless arg.instance_of?(self.class)

        parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    def type
      self.class::CODE
    end

    def name
      self.class.message_name
    end

    def title
      self.class.title
    end

    # The checksum on the wire: the one given or read, else the one
    # encode computes.
    def checksum
      @checksum || computed_checksum
    end

    # The checksum given or read, when it is not the computed one.
    def given_checksum
      @checksum
    end

    def encode
      body = body_octets << @trailer
      header(@checksum || Codec.checksum(header(0) << body)) << body
    end

    # The checksum over the whole message with its checksum field zeroed.
    def computed_checksum
      Codec.checksum(header(0) << body_octets << @trailer)
    end

    # True when the message, its checksum field included, sums to all
    # ones, as a receiver checks it (RFC 1071 1). Where the computed
    # checksum is 0x0000, 0xffff passes too. A message built without a
    # checksum has the one encode computes.
    def checksum_ok?
      @checksum.nil? || Codec.checksum(header(@checksum) << body_octets << @trailer).zero?
    end

    def to_shex
      Codec.hex(encode)
    end

    def to_hash
      h = { type: name }
      h[:checksum] = @checksum if @checksum
      h.merge!(body_hash)
      h[:trailer] = @trailer unless @trailer.empty?
      h
    end

    def length
      encode.bytesize
    end

    def ==(other)
      other.class == self.class && encode == other.encode
    end
    alias eql? ==

    def hash
      [self.class, encode].hash
    end

    private

    def header(sum)
      [type, second_octet, sum].pack('CCn').b
    end

    def parse(octets)
      raise ArgumentError, "an IGMP message is at least #{HEAD} octets, got #{octets.bytesize}" if octets.bytesize < HEAD

      code, second, @checksum = octets.unpack('CCn')
      parse_head(code, second)
      reader = Reader.new(octets.byteslice(HEAD..))
      begin
        parse_body(reader)
      rescue Short
        raise ArgumentError, "#{octets.bytesize} octets are too few for #{a_title}"
      end
      @trailer = reader.rest
      @checksum = nil if @checksum == computed_checksum
    end

    def a_title
      "an IGMP #{title}"
    end

    def assign(h)
      unknown = h.keys - BASE - self.class.fields - %i[trailer]
      raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

      own_type!(h[:type]) if h.key?(:type)
      @checksum = h[:checksum] && Codec.int('checksum', h[:checksum], Codec::U16)
      assign_body(h)
      @trailer = Codec.binary(h.fetch(:trailer, ''))
    end

    # A hash's type, a code or a name, must be this class's.
    def own_type!(type)
      ok = type.is_a?(Integer) ? REGISTRY[type] == self.class : type == self.class.message_name
      raise ArgumentError, "type #{type.inspect} is not an IGMP #{self.class.title}" unless ok
    end

    def address(name, value)
      Codec.address_octets(value)
      value.to_s
    rescue ArgumentError
      raise ArgumentError, "#{name} #{value.inspect} is not an IPv4 address"
    end

    # A count field kept only when it differs from the list it counts.
    def count(name, given, actual, h)
      h[name] = given if given && given != actual
    end

    # Any other type, or a known one too short to read: its second octet
    # and its body as octets.
    #
    #   Message.new(type: 0x13, body: "\x01\x02".b)
    #   Message.new(type: :query, code: 100, body: "\x00" * 6)  # 10 octets: no version
    class Unknown < Message
      FIELDS = %i[version code body].freeze

      attr_reader :code, :body

      def type
        @type
      end

      def name
        @type
      end

      def title
        Message::REGISTRY[@type]&.title || 'Unknown Type'
      end

      # Types of other protocols that IGMP carries, which tcpdump
      # dissects: DVMRP, PIMv1 and mtrace's query and response. to_s
      # gives the words tcpdump starts with, not the rest of its line.
      OTHER = { 0x13 => 'igmp dvmrp', 0x14 => 'igmp pimv1', 0x1e => 'mtrace', 0x1f => 'mresp' }.freeze

      # tcpdump 4.99's line (test/fixtures/igmp-crafted.tcpdump.txt):
      # "igmp-48" for a type it has no name for; a Query of 9 to 11
      # octets as v1 or v2 with its length, "igmp query v2 [gaddr
      # 239.1.1.1] [len 10]"; a message cut before its group, " [|igmp]".
      def to_s
        octets = encode
        klass = Message::REGISTRY[@type]
        return klass.new(octets).to_s if klass&.readable?(octets)
        return query_line(octets.bytesize) if @type == Query::CODE
        return "igmp v3 report [invalid len #{octets.bytesize}]" if @type == V3Report::CODE
        return ' [|igmp]' if klass

        OTHER.fetch(@type) { "igmp-#{@type}" }
      end

      private

      def query_line(length)
        s = @code.zero? ? +'igmp query v1' : +'igmp query v2'
        s << " [max resp time #{@code}]" unless @code.zero? || @code == Query::DEFAULT_MAX_RESP_CODE
        return s << ' [|igmp]' if @body.bytesize < 4

        group = Codec.address_text(@body.byteslice(0, 4))
        s << " [gaddr #{group}]" unless group == '0.0.0.0'
        s << " [len #{length}]"
      end

      def second_octet
        @code
      end

      def parse(octets)
        raise ArgumentError, "an IGMP message is at least #{HEAD} octets, got #{octets.bytesize}" if octets.bytesize < HEAD

        @type = octets.getbyte(0)
        super
      end

      def parse_head(_code, second)
        @code = second
      end

      def parse_body(reader)
        @body = reader.rest
      end

      def body_octets
        @body.dup
      end

      def body_hash
        h = {}
        h[:code] = @code unless @code.zero?
        h[:body] = @body
        h
      end

      def assign(h)
        @type = Codec.int('type', Message.code_for(h[:type], h[:version]), Codec::U8)
        super(h.except(:version))
      end

      # Any type is an Unknown's.
      def own_type!(_type); end

      def assign_body(h)
        @code = Codec.int('code', h.fetch(:code, 0), Codec::U8)
        @body = Codec.binary(h.fetch(:body, ''))
      end
    end
  end
end
