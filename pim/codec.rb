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
  # What the codec classes share: field checks, addresses in their text
  # form, and the checksum.
  module Codec
    U8 = 0xff
    U16 = 0xffff
    U32 = 0xffff_ffff
    U31 = 0x7fff_ffff

    # IP protocol 103 (RFC 7761 4.9).
    PROTOCOL = 103

    module_function

    def binary(octets)
      String.new(octets, encoding: Encoding::BINARY)
    end

    # A length or a count the codec works out from the content, which
    # must fit its field: one that does not would be sent as another
    # value, cut to the field's width. A length or count given
    # explicitly is sent as given.
    def counted(name, value, max)
      return value if value <= max

      raise ArgumentError, "the #{name} worked out from the content, #{value}, does not fit its field " \
                           "(at most #{max}); give it explicitly to send another"
    end

    # An Integer that fits 0..max, else ArgumentError: the one thing a
    # constructor refuses, since a wider value cannot be sent at all.
    def int(name, value, max)
      return value if value.is_a?(Integer) && value.between?(0, max)

      raise ArgumentError, "#{name} #{value.inspect} does not fit (0 to #{max})"
    end

    def bool(name, value)
      return value if [true, false].include?(value)

      raise ArgumentError, "#{name} #{value.inspect} is not true or false"
    end

    # An address in its text form, as 4 or 16 octets.
    def address_octets(text)
      IPAddr.new(text.to_s).hton.b
    rescue IPAddr::Error
      raise ArgumentError, "#{text.inspect} is not an IPv4 or IPv6 address"
    end

    def address_text(octets)
      IPAddr.new_ntoh(octets).to_s
    end

    def ipv6?(text)
      text.to_s.include?(':')
    end

    def hex(octets)
      octets.unpack1('H*')
    end

    # The 16-bit one's complement of the one's complement sum, the octets
    # padded with a zero to a whole number of 16-bit words (RFC 7761 4.9).
    def checksum(octets)
      octets += "\x00".b if octets.bytesize.odd?
      sum = octets.unpack('n*').sum
      sum = (sum & U16) + (sum >> 16) while sum > U16
      ~sum & U16
    end

    # IPv6's pseudo-header, which RFC 7761 4.9 takes from RFC 2460 8.1:
    # source, destination, the upper-layer length, three zero octets and
    # the next header, 103. The length is the PIM message's, or 8 for a
    # Register.
    def pseudo_header(src, dst, length)
      address_octets(src) + address_octets(dst) + [length, PROTOCOL].pack('NxxxC').b
    end
  end
end
