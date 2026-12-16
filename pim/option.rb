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
  # A Hello option (RFC 7761 4.9.2): a type and a length of two octets
  # each, then the value.
  #
  #   Option.new(type: :holdtime, value: 105)
  #   Option.new(type: :lan_prune_delay, propagation_delay: 500, override_interval: 2500)
  #   Option.new(type: 65001, value: "\x01\x02".b)   # any type, its octets
  #   Option.new(octets)
  #
  # A value given as a String is the option's octets, kept as an
  # Option::Unknown under its type, whatever the type: so is an option
  # read from the wire whose value is not the length its type has.
  # Octets past an option's length, read alone, are kept as extra:. A
  # length that says more than the message holds is kept as length:,
  # with the octets that were there.
  class Option
    REGISTRY = {}
    NAMES = {}
    HEAD = 4

    class << self
      attr_reader :code, :option_name, :title

      def register(code, name, title)
        @code = code
        @option_name = name
        @title = title
        Option::REGISTRY[code] = self
        Option::NAMES[name] = self
      end

      # The option at offset of a Hello's octets: [option, octets used].
      # One whose length overruns the octets takes what is there.
      def read(octets, offset)
        rest = octets.bytesize - offset
        return [Unknown.new(type: nil, value: octets.byteslice(offset, rest)), rest] if rest < HEAD

        length = octets.byteslice(offset + 2, 2).unpack1('n')
        size = [HEAD + length, rest].min
        [new(octets.byteslice(offset, size)), size]
      end

      def new(arg = nil, **fields)
        return super unless equal?(Option)

        klass = case arg
                when String then string_class(Codec.binary(arg))
                when Option then arg.class
                when Hash, nil then hash_class(arg || fields)
                else raise ArgumentError, "invalid argument, #{arg.inspect}"
                end
        klass.new(arg, **fields)
      end

      private

      def string_class(octets)
        return Unknown if octets.bytesize < HEAD

        type, length = octets.unpack('nn')
        klass = REGISTRY[type]
        value = octets.byteslice(HEAD..)
        # Octets past length are the option's extra: a Hello never
        # hands an option more than its length, but one read alone may
        # have them.
        klass && value.bytesize >= length && klass.fits?(value.byteslice(0, length)) ? klass : Unknown
      end

      def hash_class(h)
        type = h[:type]
        # A value given as octets is an Unknown under its type: nil, too,
        # for the fragment of fewer than four octets that ends a Hello.
        return Unknown if h[:value].is_a?(String)
        raise ArgumentError, 'an option hash needs :type' if type.nil?
        return NAMES.fetch(type) { raise ArgumentError, "unknown option #{type.inspect}" } if type.is_a?(Symbol)

        REGISTRY[type] || Unknown
      end
    end

    # True when octets are a value this class can read.
    def self.fits?(value)
      value.bytesize == self::SIZE
    end

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(Codec.binary(arg))
      when Option then parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    def type
      self.class.code
    end

    def name
      self.class.option_name
    end

    # The length on the wire: given, or the value's.
    def length
      @length || value_octets.bytesize
    end

    # The octets of the value there are, whatever length says.
    def value_size
      value_octets.bytesize
    end

    # Octets past the option, kept when it is read alone or built with
    # extra:, and written back. A Hello hands each option its own octets
    # only, so there an option has none.
    def extra
      @extra || String.new
    end

    def encode
      [type, @length || Codec.counted('option length', value_octets.bytesize, Codec::U16)].pack('nn').b << value_octets << extra
    end

    def to_shex
      Codec.hex(encode)
    end

    def to_hash
      h = { type: name }.merge(value_hash)
      h[:length] = @length if @length
      h[:extra] = extra unless extra.empty?
      h
    end

    # tcpdump 4.99's -v line: "Hold Time Option (1), length 2, Value: 1m45s".
    def to_s
      "#{self.class.title} Option (#{type}), length #{length}, Value: #{value_text}"
    end

    def ==(other)
      other.class == self.class && encode == other.encode
    end
    alias eql? ==

    def hash
      [self.class, encode].hash
    end

    private

    # A type's own value is its SIZE when it has one, else what length
    # says, as far as the octets go. What follows it is kept as extra.
    # Fewer octets than a SIZE cannot be that type: Option.new reads them
    # as Unknown.
    def parse(octets)
      raise ArgumentError, "too few octets for an option, #{octets.bytesize}" if octets.bytesize < HEAD

      _, length = octets.unpack('nn')
      body = octets.byteslice(HEAD..)
      size = own_size(body, length)
      raise ArgumentError, "a #{self.class.title} value is #{size} octets, got #{body.bytesize}" if body.bytesize < size

      @length = length == size ? nil : length
      @extra = body.byteslice(size..) if body.bytesize > size
      parse_value(body.byteslice(0, size))
    end

    def own_size(body, length)
      self.class.const_defined?(:SIZE, false) ? self.class::SIZE : [length, body.bytesize].min
    end

    def assign(h)
      unknown = h.keys - %i[type length extra] - self.class::FIELDS
      raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

      @length = h[:length] && Codec.int('length', h[:length], Codec::U16)
      @extra = h.key?(:extra) ? Codec.binary(h[:extra]) : nil
      assign_value(h)
    end

    # Seconds as tcpdump writes them: "1m45s", "3m30s".
    def self.duration(seconds)
      return 'infinity' if seconds == Codec::U16

      m, s = seconds.divmod(60)
      h, m = m.divmod(60)
      [h.positive? ? "#{h}h" : nil, h.positive? || m.positive? ? "#{m}m" : nil, "#{s}s"].compact.join
    end

    # A value of one unsigned integer.
    class Scalar < Option
      FIELDS = %i[value].freeze

      attr_reader :value

      private

      def value_hash
        { value: @value }
      end

      def value_octets
        [@value].pack(self.class::PACK).b
      end

      def parse_value(octets)
        @value = octets.unpack1(self.class::PACK)
      end

      def assign_value(h)
        @value = Codec.int(self.class.option_name.to_s, h.fetch(:value, self.class::DEFAULT), self.class::MAX)
      end
    end

    # Holdtime, type 1: seconds; 0 is a goodbye, 0xffff never times out
    # (4.9.2).
    class Holdtime < Scalar
      register 1, :holdtime, 'Hold Time'
      SIZE = 2
      PACK = 'n'
      MAX = Codec::U16
      DEFAULT = 105

      private

      def value_text
        Option.duration(@value)
      end
    end

    # LAN Prune Delay, type 2: the T bit, then Propagation_Delay (15
    # bits) and Override_Interval (16 bits), in milliseconds (4.9.2).
    class LanPruneDelay < Option
      register 2, :lan_prune_delay, 'LAN Prune Delay'
      SIZE = 4
      FIELDS = %i[t propagation_delay override_interval].freeze

      attr_reader :propagation_delay, :override_interval

      def t?
        @t
      end

      private

      def value_hash
        h = { propagation_delay: @propagation_delay, override_interval: @override_interval }
        @t ? { t: true }.merge(h) : h
      end

      def value_octets
        [(@t ? 0x8000 : 0) | @propagation_delay, @override_interval].pack('nn').b
      end

      def parse_value(octets)
        first, @override_interval = octets.unpack('nn')
        @t = first.anybits?(0x8000)
        @propagation_delay = first & 0x7fff
      end

      def assign_value(h)
        @t = Codec.bool('t', h.fetch(:t, false))
        @propagation_delay = Codec.int('propagation delay', h.fetch(:propagation_delay, 500), 0x7fff)
        @override_interval = Codec.int('override interval', h.fetch(:override_interval, 2500), Codec::U16)
      end

      def value_text
        "T-bit=#{@t ? 1 : 0}, LAN delay #{@propagation_delay}ms, Override interval #{@override_interval}ms"
      end
    end

    # DR Priority, type 19: unsigned, the larger preferred (4.9.2, 4.3.2).
    class DrPriority < Scalar
      register 19, :dr_priority, 'DR Priority'
      SIZE = 4
      PACK = 'N'
      MAX = Codec::U32
      DEFAULT = 1

      private

      def value_text
        @value.to_s
      end
    end

    # Generation ID, type 20: random, new whenever PIM starts on the
    # interface (4.9.2).
    class GenerationId < Scalar
      register 20, :genid, 'Generation ID'
      SIZE = 4
      PACK = 'N'
      MAX = Codec::U32
      DEFAULT = 0

      private

      def value_text
        format('0x%08x', @value)
      end
    end

    # Address List, type 24: secondary addresses, each an
    # Encoded-Unicast address (4.9.2, 4.3.4).
    class AddressList < Option
      register 24, :address_list, 'Address List'
      FIELDS = %i[addresses].freeze

      attr_reader :addresses

      def self.fits?(_value)
        true
      end

      private

      def value_hash
        { addresses: @addresses.map { _1.readable? && _1.to_hash.keys == [:address] ? _1.address : _1.to_hash } }
      end

      def value_octets
        @addresses.map(&:encode).join.b
      end

      def parse_value(octets)
        @addresses = []
        off = 0
        while off < octets.bytesize
          a, used = Address.read(Address::Unicast, octets, off)
          @addresses << a
          off += used
        end
      end

      def assign_value(h)
        @addresses = Array(h.fetch(:addresses, [])).map do |a|
          case a
          when Address::Unicast then a
          when Hash then Address::Unicast.new(a)
          else Address::Unicast.new(address: a)
          end
        end
      end

      def value_text
        @addresses.join(' ')
      end
    end

    # Any other option, and one whose value is not its type's length: its
    # type and its octets. type is nil for fewer than four octets at the
    # end of a Hello, kept as value.
    class Unknown < Option
      FIELDS = %i[value].freeze

      attr_reader :value

      def type
        @type
      end

      def name
        @type
      end

      def encode
        return @value.dup if @type.nil?

        super
      end

      private

      def value_hash
        { value: @value }
      end

      def value_octets
        @value
      end

      def value_text
        Codec.hex(@value)
      end

      def parse(octets)
        if octets.bytesize < HEAD
          @type = nil
          @length = nil
          @value = octets
          return
        end
        @type = octets.unpack1('n')
        super
      end

      def own_size(body, _length)
        body.bytesize
      end

      def parse_value(octets)
        @value = octets
      end

      def assign(h)
        type = h[:type]
        @type = type.is_a?(Symbol) ? NAMES.fetch(type) { raise ArgumentError, "unknown option #{type.inspect}" }.code : type
        @type = Codec.int('option type', @type, Codec::U16) unless @type.nil?
        super
      end

      def assign_value(h)
        @value = Codec.binary(h.fetch(:value, ''))
      end

      public

      def to_s
        return "#{Codec.hex(@value)} (#{@value.bytesize} octets)" if @type.nil?

        title = REGISTRY[@type]&.title || 'Unknown'
        "#{title} Option (#{@type}), length #{length}, Value: #{value_text}"
      end
    end
  end
end
