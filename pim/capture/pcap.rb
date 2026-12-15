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


module PIM
  module Capture
    # Reads the classic pcap format, as tcpdump -w writes it, from an IO,
    # one record at a time, so it works on a live pipe. As ldp4r's.
    #
    #   r = Capture::Pcap.new($stdin)
    #   r.link                          # => 1, Ethernet
    #   r.each { |rec| rec.time; rec.data; rec.length }
    class Pcap
      class Error < StandardError; end

      Record = Struct.new(:time, :data, :length, keyword_init: true)

      # Microsecond and nanosecond pcap: the fraction's units per second.
      MAGIC = { 0xa1b2c3d4 => 1_000_000, 0xa1b23c4d => 1_000_000_000 }.freeze
      MAX_RECORD = 262_144

      attr_reader :link

      def initialize(io)
        @io = io
        head = read(24) or raise Error, 'no pcap header: the capture produced nothing'
        @order = MAGIC.key?(head.unpack1('V')) ? 'V' : 'N'
        @frac = MAGIC[head.unpack1(@order)] or raise Error, format('not a pcap stream (magic 0x%08x)', head.unpack1('V'))
        @link = head.byteslice(20, 4).unpack1(@order)
      end

      def each
        return enum_for(:each) unless block_given?

        while (rec = self.next)
          yield rec
        end
      end

      # The next record, or nil at the end of the stream.
      def next
        h = read(16) or return nil
        sec, frac, incl, orig = h.unpack(@order * 4)
        raise Error, "a record of #{incl} octets: the stream is damaged" if incl > MAX_RECORD

        data = read(incl) or return nil
        Record.new(time: Time.at(sec, frac * (1_000_000_000 / @frac), :nsec), data: data, length: orig)
      end

      private

      def read(n)
        return String.new if n.zero?

        buf = @io.read(n)
        buf && buf.bytesize == n ? buf.b : nil
      end
    end
  end
end
