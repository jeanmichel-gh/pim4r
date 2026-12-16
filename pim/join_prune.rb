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
  # Join/Prune, type 3 (RFC 7761 4.9.5): the upstream neighbor, a
  # reserved octet, the number of groups and the holdtime, then a group
  # set each: the group, the numbers of joined and pruned sources, and
  # the sources.
  #
  #   JoinPrune.new(upstream: '10.0.0.1', holdtime: 210,
  #                 groups: [{ group: '239.1.1.1/32',
  #                            joins: [{ source: '10.9.9.9', wildcard: true, rpt: true }],
  #                            prunes: ['10.8.8.8'] }])
  #
  # A source given as a String is an (S,G) entry. A count that differs
  # from its list is kept: num_groups:, and joined_count: and
  # pruned_count: in a group set. Octets after the last group set that
  # could be read are kept as trailer:.
  class JoinPrune < Message
    register 3, :join_prune, 'Join / Prune'
    FIELDS = %i[upstream reserved2 num_groups holdtime groups].freeze

    attr_reader :upstream, :reserved2, :holdtime, :groups

    def num_groups
      @num_groups || @groups.size
    end

    def family
      @upstream.family
    end

    # A group set (4.9.5): a group and its joined and pruned sources.
    class GroupSet
      attr_reader :group, :joins, :prunes

      def self.read(reader)
        start = reader.pos
        group = reader.address(Address::Group)
        joined, pruned = reader.unpack('nn', 4)
        set = new(group: group, joins: [], prunes: [])
        set.send(:read_sources, reader, joined, pruned)
        set
      rescue Message::Short
        reader.seek(start)
        raise
      end

      def initialize(arg = nil, **fields)
        case arg
        when nil then assign(fields)
        when Hash then assign(arg)
        when String then parse(Codec.binary(arg))
        when GroupSet then parse(arg.encode)
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      end

      # Octets past the group set, kept when it is read alone or built
      # with extra:, and written back. A Join/Prune hands each group set
      # its own octets only.
      def extra
        @extra || String.new
      end

      def joined_count
        @joined_count || @joins.size
      end

      def pruned_count
        @pruned_count || @prunes.size
      end

      def encode
        joined = @joined_count || Codec.counted('number of joined sources', @joins.size, Codec::U16)
        pruned = @pruned_count || Codec.counted('number of pruned sources', @prunes.size, Codec::U16)
        @group.encode << [joined, pruned].pack('nn').b << (@joins + @prunes).map(&:encode).join.b << extra
      end

      def to_shex
        Codec.hex(encode)
      end

      def to_hash
        h = { group: entry(@group) }
        h[:joins] = @joins.map { entry(_1) } unless @joins.empty?
        h[:prunes] = @prunes.map { entry(_1) } unless @prunes.empty?
        h[:joined_count] = @joined_count if @joined_count && @joined_count != @joins.size
        h[:pruned_count] = @pruned_count if @pruned_count && @pruned_count != @prunes.size
        h[:extra] = extra unless extra.empty?
        h
      end

      # tcpdump -v's group line.
      def to_s
        g = @group.single? ? @group.address : @group.to_s
        "#{g}, joined sources: #{joined_count}, pruned sources: #{pruned_count}"
      end

      def ==(other)
        other.class == self.class && encode == other.encode
      end
      alias eql? ==

      def hash
        [self.class, encode].hash
      end

      private

      # A group set alone, from its octets: what follows it is kept as
      # extra.
      def parse(octets)
        r = Message::Reader.new(octets)
        copy(GroupSet.read(r))
        @extra = octets.byteslice(r.pos..) unless r.remaining.zero?
      end

      def entry(address)
        h = address.to_hash
        h.size == 1 && !h.key?(:octets) && !h.key?(:mask_len) ? h.values.first : h
      end

      # As many sources as the counts say and the octets hold.
      def read_sources(reader, joined, pruned)
        @joined_count = joined
        @pruned_count = pruned
        joined.times { @joins << reader.address(Address::Source) }
        pruned.times { @prunes << reader.address(Address::Source) }
      rescue Message::Short
        nil
      end

      def copy(set)
        @group = set.group
        @joins = set.joins
        @prunes = set.prunes
        @joined_count = set.instance_variable_get(:@joined_count)
        @pruned_count = set.instance_variable_get(:@pruned_count)
      end

      def assign(h)
        unknown = h.keys - %i[group joins prunes joined_count pruned_count extra]
        raise ArgumentError, "unknown #{self.class.name} field #{unknown.join(', ')}" unless unknown.empty?

        g = h.fetch(:group) { raise ArgumentError, 'a group set needs group:' }
        @group = g.is_a?(Address::Group) ? g : (g.is_a?(Hash) ? Address::Group.new(g) : Address::Group.new(group: g.to_s))
        @joins = Array(h.fetch(:joins, [])).map { source(_1) }
        @prunes = Array(h.fetch(:prunes, [])).map { source(_1) }
        @joined_count = h[:joined_count] && Codec.int('joined count', h[:joined_count], Codec::U16)
        @pruned_count = h[:pruned_count] && Codec.int('pruned count', h[:pruned_count], Codec::U16)
        @extra = h.key?(:extra) ? Codec.binary(h[:extra]) : nil
      end

      def source(value)
        case value
        when Address::Source then value
        when Hash then Address::Source.new(value)
        else Address::Source.new(source: value.to_s)
        end
      end
    end

    # tcpdump -v's: "upstream-neighbor: 10.99.0.11".
    def detail
      "upstream-neighbor: #{@upstream}, #{num_groups} group(s), holdtime: #{Option.duration(@holdtime)}"
    end

    private

    def parse_body(reader)
      @upstream = reader.address(Address::Unicast)
      @reserved2, count, @holdtime = reader.unpack('CCn', 4)
      @num_groups = count
      @groups = []
      count.times { @groups << GroupSet.read(reader) }
      self
    rescue Short
      raise if @holdtime.nil?

      self
    end

    def body_octets
      groups = @num_groups || Codec.counted('number of groups', @groups.size, Codec::U8)
      @upstream.encode << [@reserved2, groups, @holdtime].pack('CCn').b << @groups.map(&:encode).join.b
    end

    def body_hash
      h = { upstream: compact(@upstream) }
      h[:reserved2] = @reserved2 unless @reserved2.zero?
      count(:num_groups, @num_groups, @groups.size, h)
      h.merge(holdtime: @holdtime, groups: @groups.map(&:to_hash))
    end

    def assign_body(h)
      @upstream = as_unicast(h.fetch(:upstream) { raise ArgumentError, 'a Join/Prune needs upstream:' })
      @reserved2 = Codec.int('reserved2', h.fetch(:reserved2, 0), Codec::U8)
      @num_groups = h[:num_groups] && Codec.int('number of groups', h[:num_groups], Codec::U8)
      @holdtime = Codec.int('holdtime', h.fetch(:holdtime, 210), Codec::U16)
      @groups = Array(h.fetch(:groups, [])).map { _1.is_a?(GroupSet) ? _1 : GroupSet.new(_1) }
    end
  end
end
