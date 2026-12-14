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
  # Assert, type 5 (RFC 7761 4.9.6): the group, the source, the RPT bit
  # and 31 bits of metric preference, then the metric.
  #
  #   Assert.new(group: '239.1.1.1/32', source: '10.9.9.9', preference: 110, metric: 20)
  #   Assert.new(group: '239.1.1.1/32', rpt: true, preference: Assert::INFINITE_PREFERENCE,
  #              metric: Assert::INFINITE_METRIC)   # an AssertCancel (4.6.4)
  class Assert < Message
    register 5, :assert, 'Assert'
    FIELDS = %i[group source rpt preference metric].freeze
    INFINITE_PREFERENCE = Codec::U31
    INFINITE_METRIC = Codec::U32

    attr_reader :group, :source, :preference, :metric

    def rpt?
      @rpt
    end

    # An AssertCancel(*,G): the RPT bit, and the preference and metric at
    # their largest (4.6.4).
    def cancel?
      @rpt && @preference == INFINITE_PREFERENCE && @metric == INFINITE_METRIC
    end

    def family
      @group.family
    end

    private

    def parse_body(reader)
      @group = reader.address(Address::Group)
      @source = reader.address(Address::Unicast)
      word, @metric = reader.unpack('NN', 8)
      @rpt = word.anybits?(0x8000_0000)
      @preference = word & Codec::U31
      self
    end

    def body_octets
      @group.encode << @source.encode << [(@rpt ? 0x8000_0000 : 0) | @preference, @metric].pack('NN').b
    end

    def body_hash
      h = { group: compact(@group), source: compact(@source) }
      h[:rpt] = true if @rpt
      h.merge(preference: @preference, metric: @metric)
    end

    def assign_body(h)
      @group = as_group(h.fetch(:group) { raise ArgumentError, 'an Assert needs group:' })
      @source = as_unicast(h.fetch(:source, @group.ipv6? ? '::' : '0.0.0.0'))
      @rpt = Codec.bool('rpt', h.fetch(:rpt, false))
      @preference = Codec.int('preference', h.fetch(:preference, 0), Codec::U31)
      @metric = Codec.int('metric', h.fetch(:metric, 0), Codec::U32)
    end
  end
end
