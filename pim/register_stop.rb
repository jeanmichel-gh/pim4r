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

module PIM
  # Register-Stop, type 2 (RFC 7761 4.9.4): the group and source of the
  # Register's data packet. A source of all zeros is any source.
  #
  #   RegisterStop.new(group: '239.1.1.1/32', source: '10.9.9.9')
  class RegisterStop < Message
    register 2, :register_stop, 'Register Stop'
    FIELDS = %i[group source].freeze

    attr_reader :group, :source

    def family
      @group.family
    end

    # tcpdump -v's: "group=239.1.1.1 source=10.9.9.9".
    def detail
      g = @group.single? ? @group.address : @group.to_s
      "group=#{g} source=#{@source}"
    end

    private

    def parse_body(reader)
      @group = reader.address(Address::Group)
      @source = reader.address(Address::Unicast)
      self
    end

    def body_octets
      @group.encode << @source.encode
    end

    def body_hash
      { group: compact(@group), source: compact(@source) }
    end

    def assign_body(h)
      @group = as_group(h.fetch(:group) { raise ArgumentError, 'a Register-Stop needs group:' })
      @source = as_unicast(h.fetch(:source, @group.ipv6? ? '::' : '0.0.0.0'))
    end
  end
end
