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
  # Register, type 1 (RFC 7761 4.9.3): the B and N bits, 30 reserved
  # bits, then the source's data packet. The checksum covers the first
  # 8 octets only.
  #
  #   Register.new(packet: ip_packet)
  #   Register.new(null: true, packet: Register.dummy_header(source: '10.9.9.9', group: '239.1.1.1'))
  #
  # border: is the deprecated B bit, kept so it can be sent (4.9.3).
  class Register < Message
    register 1, :register, 'Register'
    FIELDS = %i[border null reserved2 packet].freeze
    COVERED = 8

    attr_reader :reserved2, :packet

    def border?
      @border
    end

    def null?
      @null
    end

    # The inner packet's IP version, 4 or 6, or nil with no packet.
    def inner_version
      @packet.empty? ? nil : @packet.getbyte(0) >> 4
    end

    def family
      inner_version == 6 ? Address::IPV6 : nil
    end

    # The inner packet's source and destination, S and G, or nil when
    # its header is not all there.
    def inner_source
      inner_addresses&.first
    end

    def inner_group
      inner_addresses&.last
    end

    # For an IPv4 inner header: true or false for its header checksum,
    # nil when the field is zero, which a receiver must not check (4.9.3),
    # or when there is no IPv4 header.
    def inner_checksum_ok?
      return nil unless inner_version == 4 && @packet.bytesize >= 20

      ihl = (@packet.getbyte(0) & 0x0f) * 4
      return nil if @packet.byteslice(10, 2).unpack1('n').zero? || @packet.bytesize < ihl

      Codec.checksum(@packet.byteslice(0, ihl)).zero?
    end

    # The dummy header of an (S,G) Null-Register (4.9.3). IPv4: version
    # 4, header length 5, total length 20, protocol 103, its header
    # checksum; TTL 0, as FRR 10.7.1 sends. IPv6: the IPv6 header with
    # next header 103 and length 4, then a dummy PIM header of version,
    # type and reserved 0 with its checksum over the pseudo-header.
    def self.dummy_header(source:, group:)
      if Codec.ipv6?(source)
        pim = [0, 0, 0].pack('CCn').b
        sum = Codec.checksum(Codec.pseudo_header(source, group, 4) + pim)
        return [0x6000_0000, 4, Codec::PROTOCOL, 0].pack('NnCC').b <<
               Codec.address_octets(source) << Codec.address_octets(group) << [0, 0, sum].pack('CCn').b
      end

      head = [0x45, 0, 20, 0, 0, 0, Codec::PROTOCOL, 0].pack('CCnnnCCn').b <<
             Codec.address_octets(source) << Codec.address_octets(group)
      head[10, 2] = [Codec.checksum(head)].pack('n')
      head
    end

    private

    def inner_addresses
      case inner_version
      when 4
        return nil if @packet.bytesize < 20

        [Codec.address_text(@packet.byteslice(12, 4)), Codec.address_text(@packet.byteslice(16, 4))]
      when 6
        return nil if @packet.bytesize < 40

        [Codec.address_text(@packet.byteslice(8, 16)), Codec.address_text(@packet.byteslice(24, 16))]
      end
    end

    def checksummed(body)
      body.byteslice(0, COVERED - HEAD)
    end

    def pseudo_length(_length)
      COVERED
    end

    def parse_body(reader)
      word = reader.unpack('N', 4).first
      @border = word.anybits?(0x8000_0000)
      @null = word.anybits?(0x4000_0000)
      @reserved2 = word & 0x3fff_ffff
      @packet = reader.rest
      self
    end

    def body_octets
      [(@border ? 0x8000_0000 : 0) | (@null ? 0x4000_0000 : 0) | @reserved2].pack('N').b << @packet
    end

    def body_hash
      h = {}
      h[:border] = true if @border
      h[:null] = true if @null
      h[:reserved2] = @reserved2 unless @reserved2.zero?
      h[:packet] = @packet
      h
    end

    def assign_body(h)
      @border = Codec.bool('border', h.fetch(:border, false))
      @null = Codec.bool('null', h.fetch(:null, false))
      @reserved2 = Codec.int('reserved2', h.fetch(:reserved2, 0), 0x3fff_ffff)
      @packet = Codec.binary(h.fetch(:packet, ''))
    end

    public

    # tcpdump -v's: "Flags [ none ]", "Flags [ Null ]".
    def detail
      flags = [@border ? 'Border' : nil, @null ? 'Null' : nil].compact
      "Flags [ #{flags.empty? ? 'none' : flags.join(', ')} ]"
    end
  end
end
