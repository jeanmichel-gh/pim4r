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
  # Candidate-RP-Advertisement, type 8 (RFC 5059 4.2): the prefix count,
  # the priority, the lower preferred, the holdtime, the RP, then the
  # group ranges.
  #
  #   CandidateRpAdv.new(priority: 192, holdtime: 150, rp: '10.99.0.12', groups: ['239.2.0.0/16'])
  #
  # The prefix count follows the groups unless given: prefix_count:. A
  # count of 0 is sent as asked, though a C-RP must not send one (4.2).
  class CandidateRpAdv < Message
    register 8, :candidate_rp_adv, 'Candidate RP Advertisement'
    FIELDS = %i[prefix_count priority holdtime rp groups].freeze

    attr_reader :priority, :holdtime, :rp, :groups

    def prefix_count
      @prefix_count || @groups.size
    end

    def family
      @rp.family
    end

    # tcpdump -v's: "prefix-cnt=1 prio=192 holdtime=2m31s RP=10.99.0.12 Group0=239.2.0.0/16".
    def detail
      s = "prefix-cnt=#{prefix_count} prio=#{@priority} holdtime=#{Option.duration(@holdtime)} RP=#{@rp}"
      @groups.each_with_index { |g, i| s += " Group#{i}=#{g}" }
      s
    end

    private

    def parse_body(reader)
      count, @priority, @holdtime = reader.unpack('CCn', 4)
      @prefix_count = count
      @rp = reader.address(Address::Unicast)
      @groups = []
      count.times { @groups << reader.address(Address::Group) }
      self
    rescue Short
      raise if @rp.nil?

      self
    end

    def body_octets
      count = @prefix_count || Codec.counted('prefix count', @groups.size, Codec::U8)
      [count, @priority, @holdtime].pack('CCn').b << @rp.encode << @groups.map(&:encode).join.b
    end

    def body_hash
      h = {}
      count(:prefix_count, @prefix_count, @groups.size, h)
      h.merge(priority: @priority, holdtime: @holdtime, rp: compact(@rp), groups: @groups.map { compact(_1) })
    end

    def assign_body(h)
      @prefix_count = h[:prefix_count] && Codec.int('prefix count', h[:prefix_count], Codec::U8)
      @priority = Codec.int('priority', h.fetch(:priority, 192), Codec::U8)
      @holdtime = Codec.int('holdtime', h.fetch(:holdtime, 150), Codec::U16)
      @rp = as_unicast(h.fetch(:rp) { raise ArgumentError, 'a C-RP-Adv needs rp:' })
      @groups = Array(h.fetch(:groups, [])).map { as_group(_1) }
    end
  end
end
