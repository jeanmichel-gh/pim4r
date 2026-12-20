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

require 'igmp/message'

module IGMP
  # One Group Record of a v3 Report (RFC 9776 4.2, Figure 5):
  #
  #   |  Record Type  |  Aux Data Len |     Number of Sources (N)     |
  #   |                       Multicast Address                       |
  #   |                       Source Address [1]                      |
  #   ...
  #   |                         Auxiliary Data                        |
  #
  #   GroupRecord.new(type: :allow, group: '232.1.1.1', sources: ['10.9.9.9'])
  #   GroupRecord.new(type: 9, group: '239.1.1.1')                     # unknown type
  #   GroupRecord.new(type: :is_ex, group: '239.1.1.1', aux: "\x00" * 4)
  #
  # The six types are 4.2.13's, named as 4.2.16 and tcpdump write them:
  # is_in, is_ex, to_in, to_ex, allow and block. Any other is kept as
  # its number. Aux Data Len counts 32-bit words of aux (4.2.7); aux of
  # another length needs aux_len: given, or it is refused. A record's
  # octets are as long as its counts say; read alone, the octets past
  # them are kept as extra, and written back.
  class GroupRecord
    TYPES = { 1 => :is_in, 2 => :is_ex, 3 => :to_in, 4 => :to_ex, 5 => :allow, 6 => :block }.freeze
    CODES = TYPES.invert.freeze
    FIELDS = %i[type aux_len number_of_sources group sources aux extra].freeze

    attr_reader :group, :sources, :aux

    # The record that starts where the reader is. Short, and the reader
    # back where it was, when the octets end before the record does.
    def self.read(reader)
      start = reader.pos
      head = reader.take(8)
      aux_len, n = head.unpack('xCn')
      new(head + reader.take((4 * n) + (4 * aux_len)))
    rescue Message::Short
      reader.seek(start)
      raise
    end

    def initialize(arg = nil, **fields)
      case arg
      when nil then assign(fields)
      when Hash then assign(arg)
      when String then parse(Codec.binary(arg))
      when GroupRecord then parse(arg.encode)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # The type's name, or its number when it is none of the six.
    def type
      TYPES.fetch(@code, @code)
    end

    def code
      @code
    end

    def known?
      TYPES.key?(@code)
    end

    def aux_len
      @aux_len || Codec.counted('Aux Data Len', @aux.bytesize / 4, Codec::U8)
    end

    def number_of_sources
      @number_of_sources || @sources.size
    end

    # Octets past the record, kept when it is read alone or built with
    # extra:. A Report hands each record its own octets only.
    def extra
      @extra || String.new
    end

    def encode
      n = @number_of_sources || Codec.counted('Number of Sources', @sources.size, Codec::U16)
      octets = [@code, aux_len, n].pack('CCn').b << Codec.address_octets(@group)
      @sources.each { octets << Codec.address_octets(_1) }
      octets << @aux << extra
    end

    def to_hash
      h = { type: type, group: @group }
      h[:aux_len] = @aux_len if @aux_len && @aux_len * 4 != @aux.bytesize
      h[:number_of_sources] = @number_of_sources if @number_of_sources && @number_of_sources != @sources.size
      h[:sources] = @sources unless @sources.empty?
      h[:aux] = @aux unless @aux.empty?
      h[:extra] = @extra if @extra && !@extra.empty?
      h
    end

    # tcpdump 4.99 -v's part for the record: "[gaddr 239.1.1.1 to_ex, 0
    # source(s)]", and for a type it does not know "[gaddr 239.1.1.1
    # [v3-report-#7], 0 source(s)]", with two spaces.
    def to_s
      name = known? ? type : " [v3-report-##{@code}]"
      "[gaddr #{@group} #{name}, #{number_of_sources} source(s)]"
    end

    def to_shex
      Codec.hex(encode)
    end

    def ==(other)
      other.is_a?(GroupRecord) && encode == other.encode
    end
    alias eql? ==

    def hash
      encode.hash
    end

    private

    def parse(octets)
      raise ArgumentError, "a group record is at least 8 octets, got #{octets.bytesize}" if octets.bytesize < 8

      @code, aux_len, n = octets.unpack('CCn')
      need = 8 + (4 * n) + (4 * aux_len)
      raise ArgumentError, "a group record of #{n} sources and #{aux_len} aux words is #{need} octets, got #{octets.bytesize}" if octets.bytesize < need

      @group = Codec.address_text(octets.byteslice(4, 4))
      @sources = Array.new(n) { Codec.address_text(octets.byteslice(8 + (4 * _1), 4)) }
      @aux = octets.byteslice(8 + (4 * n), 4 * aux_len)
      @extra = octets.byteslice(need..)
      @aux_len = nil
      @number_of_sources = nil
    end

    def assign(h)
      unknown = h.keys - FIELDS
      raise ArgumentError, "unknown IGMP::GroupRecord field #{unknown.join(', ')}" unless unknown.empty?

      t = h.fetch(:type) { raise ArgumentError, 'a group record needs type:' }
      @code = t.is_a?(Symbol) ? CODES.fetch(t) { raise ArgumentError, "unknown record type #{t.inspect}" } : Codec.int('type', t, Codec::U8)
      @group = text('group', h.fetch(:group) { raise ArgumentError, 'a group record needs group:' })
      @sources = Array(h.fetch(:sources, [])).map { text('source', _1) }
      @aux = Codec.binary(h.fetch(:aux, ''))
      @aux_len = h[:aux_len] && Codec.int('aux_len', h[:aux_len], Codec::U8)
      @number_of_sources = h[:number_of_sources] && Codec.int('number_of_sources', h[:number_of_sources], Codec::U16)
      @extra = Codec.binary(h.fetch(:extra, ''))
      return if @aux_len || (@aux.bytesize % 4).zero?

      raise ArgumentError, "aux of #{@aux.bytesize} octets is no whole number of 32-bit words; give aux_len: to send it"
    end

    def text(name, value)
      Codec.address_octets(value)
      value.to_s
    rescue ArgumentError
      raise ArgumentError, "#{name} #{value.inspect} is not an IPv4 address"
    end
  end

  # The v3 Membership Report, type 0x22 (RFC 9776 4.2), sent to
  # 224.0.0.22:
  #
  #   |  Type = 0x22  |    Reserved   |           Checksum            |
  #   |             Flags             |  Number of Group Records (M)  |
  #   |                        Group Record [1]                       |
  #   ...
  #
  #   V3Report.new(records: [{ type: :to_ex, group: '239.1.1.1' }])
  #   Message.new(type: :report, version: 3, records: [...])
  #
  # Records are read while Number of Group Records says there are more
  # and the octets hold a whole one; what is left is the trailer, the
  # additional data of 4.2.12. A count that lies is kept as given.
  class V3Report < Message
    CODE = 0x22
    register CODE, :report, 'v3 Report'
    FIELDS = %i[version reserved flags number_of_records records].freeze

    attr_reader :reserved, :flags, :records

    def version
      3
    end

    def number_of_records
      @number_of_records || @records.size
    end

    # tcpdump 4.99's line: "igmp v3 report, 1 group record(s)", the
    # count from the field. A Report shorter than 16 octets, or whose
    # length is no whole number of words, is invalid to it.
    def to_s
      return "igmp v3 report [invalid len #{length}]" if length < 16 || !(length % 4).zero?

      "igmp v3 report, #{number_of_records} group record(s)"
    end

    private

    def second_octet
      @reserved
    end

    def parse_head(_code, second)
      @reserved = second
    end

    def parse_body(reader)
      @flags, m = reader.unpack('nn', 4)
      @records = []
      while @records.size < m
        begin
          @records << GroupRecord.read(reader)
        rescue Short
          break
        end
      end
      @number_of_records = m unless m == @records.size
      self
    end

    def body_octets
      m = @number_of_records || Codec.counted('Number of Group Records', @records.size, Codec::U16)
      @records.each_with_object([@flags, m].pack('nn').b) { |r, octets| octets << r.encode }
    end

    def body_hash
      h = { version: 3 }
      h[:reserved] = @reserved unless @reserved.zero?
      h[:flags] = @flags unless @flags.zero?
      count(:number_of_records, @number_of_records, @records.size, h)
      h[:records] = @records.map(&:to_hash)
      h
    end

    def assign_body(h)
      v = h.fetch(:version, 3)
      raise ArgumentError, "a V3Report's version is 3, not #{v.inspect}" unless v == 3

      @reserved = Codec.int('reserved', h.fetch(:reserved, 0), Codec::U8)
      @flags = Codec.int('flags', h.fetch(:flags, 0), Codec::U16)
      @number_of_records = h[:number_of_records] && Codec.int('number_of_records', h[:number_of_records], Codec::U16)
      @records = Array(h.fetch(:records, [])).map { _1.is_a?(GroupRecord) ? _1 : GroupRecord.new(_1) }
    end
  end
end
