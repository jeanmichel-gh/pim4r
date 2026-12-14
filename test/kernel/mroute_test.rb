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

require 'test/unit'
require 'json'
require_relative '../support/netns'

# Step 0's kernel contracts (routescope docs/design/pim-sm.md, "Work"),
# measured in network namespaces and kept as tests, root. This file
# holds what the design measured on 2026-12-07, now through
# PIM::Mroute: the controller socket, the VIFs and pimreg, the NOCACHE
# upcall for a new source, an MFC entry that forwards, and WHOLEPKT
# when pimreg is in its list. Measured on Linux 7.0 (2026-12-14), and
# held here:
# - the packet that made the NOCACHE waits in the kernel's queue and
#   goes out when its entry goes in;
# - NOCACHE is 28 bytes, struct igmpmsg and 8 more; WHOLEPKT is
#   struct igmpmsg and then the packet, and names the register VIF,
#   not the one the packet came in on.
#
#   src --sa/ra-- r --rb/ba-- rcv
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/mroute_test.rb
#
# Without root it omits, unless PIM4R_REQUIRE_ROOT=1: then it fails.
class KernelMroute_Test < Test::Unit::TestCase
  S = '10.1.0.2'
  G = '239.1.1.1'

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('mr')
    @net.link(:src, 'sa', "#{S}/24", :r, 'ra', '10.1.0.1/24')
    @net.link(:r, 'rb', '10.2.0.1/24', :rcv, 'ba', '10.2.0.2/24')
    @net.run(:src, 'ip route add default via 10.1.0.1')
  end

  def teardown
    @net&.stop
  end

  def router
    @net.ruby(:r, 'test/kernel/mroute_agent.rb') do |stdin, stdout|
      @ask = lambda do |c|
        stdin.puts(JSON.generate(c))
        JSON.parse(stdout.gets)
      end
      yield
    end
  end

  def ask(**c) = @ask.call(c)

  def send_packets(count, first, interval = 0.05)
    @net.run(:src, "#{RbConfig.ruby} #{Netns::ROOT}/test/kernel/send.rb #{S} #{G} #{count} #{interval} #{first}")
  end

  # A receiver in rcv for seconds; answers the sequence numbers it got.
  def receiving(seconds)
    @net.ruby(:rcv, 'test/kernel/receive.rb', '10.2.0.2', G, seconds.to_s) do |_in, out|
      JSON.parse(out.gets)
      yield
      return JSON.parse(out.gets)['seqs']
    end
  end

  def test_the_controller_the_vifs_and_the_upcalls
    router do
      assert_equal({ 'version' => 0x305 }, ask(do: 'start', pim: true))
      assert_equal({ 'init' => 'EADDRINUSE' }, ask(do: 'init_again'), 'one controller per table')
      assert_equal({ 'init' => 'ok' }, ask(do: 'init_again', table: 7), 'another table has its own')
      ask(do: 'vif', index: 0, ifname: 'ra')
      ask(do: 'vif', index: 1, ifname: 'rb')
      ask(do: 'vif', index: 2, register: true)
      assert_match(/pimreg/, @net.run(:r, 'ip link show pimreg'), 'VIFF_REGISTER made pimreg')

      seqs = receiving(6) do
        sleep 0.5
        # A new source: NOCACHE, on the VIF it came in on.
        send_packets(1, 1)
        got = ask(do: 'upcalls', seconds: 3, max: 1)['upcalls']
        assert_equal [['nocache', 0, S, G, nil, 28]],
                     got.map { _1.values_at('type', 'vif', 'source', 'group', 'packet', 'bytes') }

        # The entry: out on rb.
        ask(do: 'mfc', source: S, group: G, parent: 0, oifs: { 1 => 1 })
        send_packets(5, 2)
        sleep 0.3
        counts = ask(do: 'counts', source: S, group: G)['counts']
        assert_equal [6, 0], counts.values_at('packets', 'wrong_if'), 'the queued packet, then five'
        assert_equal({ 'counts' => nil }, ask(do: 'counts', source: S, group: '239.9.9.9'), 'no entry')

        # pimreg in the list too: WHOLEPKT, the whole packet, for a DR to
        # encapsulate (4.4.1).
        ask(do: 'mfc', source: S, group: G, parent: 0, oifs: { 1 => 1, 2 => 1 })
        send_packets(3, 7)
        got = ask(do: 'upcalls', seconds: 2, max: 3)['upcalls']
        assert_equal [['wholepkt', 2]] * 3, got.map { _1.values_at('type', 'vif') }
        inner = got.map { [_1['packet']].pack('H*') }
        assert_equal got.map { _1['bytes'] - 20 }, inner.map(&:bytesize)
        assert_equal [17] * 3, inner.map { _1.getbyte(9) }
        assert_equal [[S, G]] * 3, inner.map { [_1.byteslice(12, 4), _1.byteslice(16, 4)].map { |a| IPAddr.new_ntoh(a).to_s } }
        assert_equal ['seq 7', 'seq 8', 'seq 9'], inner.map { _1.byteslice(28..) }
        show = @net.run(:r, 'ip mroute show')
        assert_match(/\(#{Regexp.escape(S)},\s*#{Regexp.escape(G)}\)\s+Iif: ra\s+Oifs: rb pimreg/, show)
      end
      assert_equal (1..9).to_a, seqs, 'each once, the first from the queue'
    end
  end
end
