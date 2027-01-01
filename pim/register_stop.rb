#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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
