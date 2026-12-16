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

require 'ipaddr'

module PIM
  # The SSM range (RFC 7761 4.8): 232.0.0.0/8 for IPv4 and ff3x::/32
  # for IPv6 unless configured. A group in it follows 4.8.1: no (*,G)
  # or (S,G,rpt) Join/Prune, no Register, no forwarding on (*,G) or
  # (S,G,rpt) state.
  #
  #   ssm = Ssm.new                  # the defaults
  #   ssm.include?('232.1.1.1')      # => true
  #   Ssm.new(['239.232.0.0/16'])    # a range of one's own
  #
  # Validation.check takes it as ssm:.
  class Ssm
    # ff3x::/32 is the sixteen prefixes ff30::/32 to ff3f::/32: the
    # flags nibble 3, any scope (4.8, RFC 4607 1).
    DEFAULT = ['232.0.0.0/8', *(0..15).map { format('ff3%x::/32', _1) }].freeze

    def initialize(ranges = DEFAULT)
      @ranges = ranges.map { _1.is_a?(IPAddr) ? _1 : IPAddr.new(_1.to_s) }.freeze
    end

    def include?(group)
      a = group.is_a?(IPAddr) ? group : IPAddr.new(group.to_s)
      @ranges.any? { _1.include?(a) }
    end

    # The prefixes, as IPAddr: what Validation.check reads.
    def to_a
      @ranges.dup
    end

    def to_s
      @ranges.map { "#{_1}/#{_1.prefix}" }.join(' ')
    end
  end
end
