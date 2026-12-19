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

module IGMP
  # What the codec classes share: field checks, IPv4 addresses in their
  # text form, the checksum, and the two time codes. IGMP's classes know
  # nothing of PIM (routescope docs/design/igmp.md, "Why it lives in
  # pim4rd"), so these are IGMP's own, as PIM::Codec is PIM's.
  module Codec
    U8 = 0xff
    U16 = 0xffff

    # IP protocol 2 (RFC 9776 4).
    PROTOCOL = 2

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

    # An IPv4 address in its text form, as 4 octets. IGMP carries no
    # other (RFC 9776 4.1, 4.2).
    def address_octets(text)
      a = IPAddr.new(text.to_s)
      raise ArgumentError, "#{text.inspect} is not an IPv4 address" unless a.ipv4? && !text.to_s.include?('/')

      a.hton.b
    rescue IPAddr::Error
      raise ArgumentError, "#{text.inspect} is not an IPv4 address"
    end

    def address_text(octets)
      IPAddr.new_ntoh(octets).to_s
    end

    def hex(octets)
      octets.unpack1('H*')
    end

    # The 16-bit one's complement of the one's complement sum of the
    # whole IGMP message, padded with a zero to a whole number of 16-bit
    # words (RFC 9776 4.1.2, 4.2.2; RFC 2236 2.3; RFC 1071).
    def checksum(octets)
      octets += "\x00".b if octets.bytesize.odd?
      sum = octets.unpack('n*').sum
      sum = (sum & U16) + (sum >> 16) while sum > U16
      ~sum & U16
    end

    # The value of a Max Resp Code or a QQIC (RFC 9776 4.1.1, 4.1.7): a
    # code below 128 is the value; one of 128 or more is |1| exp | mant |,
    # and the value (mant | 0x10) << (exp + 3). In tenths of a second for
    # the Max Resp Code, in seconds for the QQIC.
    def time_value(code)
      return code if code < 128

      ((code & 0x0f) | 0x10) << (((code >> 4) & 0x07) + 3)
    end

    # The code of a value, or nil when no code gives it. A value has one
    # code at most: codes below 128 give 0 to 127, and each exp of the
    # float form a range of its own, 128 to 248 by 8 for exp 0, 256 to
    # 496 by 16 for exp 1, up to 31744.
    def time_code(value)
      return nil unless value.is_a?(Integer) && value >= 0
      return value if value < 128

      (0..7).each do |exp|
        mant = value >> (exp + 3)
        return 0x80 | (exp << 4) | (mant & 0x0f) if mant.between?(16, 31) && mant << (exp + 3) == value
      end
      nil
    end
  end
end
