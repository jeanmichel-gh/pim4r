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
require_relative '../support/netns'

# Step 0's first contract (routescope docs/design/pim-sm.md, "The
# daemon"): what Linux does with a Register at the RP. Measured on
# Linux 7.0, 2026-12-14, and held here, root:
# - with the register VIF, the kernel decapsulates every Register
#   itself and hands the inner packet in on pimreg: with no entry it
#   gives a NOCACHE naming the register VIF and queues the packets;
#   an entry whose incoming VIF is the register VIF forwards them, the
#   queued ones included;
# - a Null-Register is never decapsulated;
# - once the entry's incoming VIF is another, the inner packets arrive
#   on the wrong VIF and are dropped, one WRONGVIF naming the register
#   VIF for several;
# - without the register VIF nothing is decapsulated;
# - the raw protocol 103 socket gets every Register in every case;
# - Linux makes none of 4.4.2's checks: with the entry in, a Register
#   sent to another of the RP's addresses, not RP(G), is forwarded too.
# So Linux forwards a Register before pim4rd reads its copy: keeping
# to 4.4.2 is the daemon's requirement (docs/kernel.md).
#
#   dr --da/ra-- r --rb/ba-- rcv        RP 10.9.9.9 on r's loopback
#
#   sudo env "PATH=$PATH" bundle exec ruby -I. test/kernel/register_test.rb
class KernelRegister_Test < Test::Unit::TestCase
  S = '10.5.0.50'
  G = '239.1.1.1'
  RP = '10.9.9.9'
  DR = '10.1.0.2'
  REG = 2

  def setup
    why = Netns.missing
    if why
      flunk(why) if ENV['PIM4R_REQUIRE_ROOT'] == '1'
      omit(why)
    end
    @net = Netns.new('rg')
    @net.link(:dr, 'da', "#{DR}/24", :r, 'ra', '10.1.0.1/24')
    @net.link(:r, 'rb', '10.2.0.1/24', :rcv, 'ba', '10.2.0.2/24')
    @net.run(:r, "ip addr add #{RP}/32 dev lo")
    @net.run(:dr, "ip route add #{RP}/32 via 10.1.0.1")
  end

  def teardown
    @net&.stop
  end

  # The RP's agent with VIFs ra 0, rb 1 and, with register, pimreg 2;
  # its PIM socket open; a receiver on rcv while the block runs.
  def rp(register: true)
    seqs = nil
    @net.agent(:r) do |ask|
      ask.call(do: 'start', pim: true, assert: true)
      ask.call(do: 'vif', index: 0, ifname: 'ra')
      ask.call(do: 'vif', index: 1, ifname: 'rb')
      ask.call(do: 'vif', index: REG, register: true) if register
      ask.call(do: 'pim_listen')
      seqs = @net.receiving(:rcv, '10.2.0.2', G, 5) { yield ask }
    end
    seqs
  end

  def registers(count, first, null: false, to: RP)
    @net.run(:dr, "#{RbConfig.ruby} -I #{Netns::ROOT} #{Netns::ROOT}/test/kernel/register_send.rb " \
                  "#{to} #{DR} #{S} #{G} #{count} 0.05 #{first}#{' null' if null}")
  end

  def heard(ask) = ask.call(do: 'pim_read', seconds: 0.5)['pim'].map { _1.values_at('from', 'dst', 'type', 'null') }

  def kinds(ask, seconds) = ask.call(do: 'upcalls', seconds: seconds)['upcalls'].map { _1.values_at('type', 'vif', 'source', 'group') }

  def test_the_kernel_decapsulates_and_queues_until_the_entry
    seqs = rp do |ask|
      registers(2, 1)
      assert_equal [['nocache', REG, S, G]], kinds(ask, 2)
      assert_equal [[DR, RP, 'Register', false]] * 2, heard(ask)
      ask.call(do: 'mfc', source: S, group: G, parent: REG, oifs: { 1 => 1 })
      registers(3, 3)
      assert_equal [], kinds(ask, 0.5)
      assert_equal 5, ask.call(do: 'counts', source: S, group: G)['counts']['packets']
      assert_equal 3, heard(ask).size
    end
    assert_equal [1, 2, 3, 4, 5], seqs, 'the two queued, then three: each once'
  end

  # 4.4.2 drops a Register whose outer destination is not RP(G) and
  # answers it with a Register-Stop. Linux forwards it.
  def test_linux_does_not_check_the_outer_destination
    seqs = rp do |ask|
      ask.call(do: 'mfc', source: S, group: G, parent: REG, oifs: { 1 => 1 })
      registers(3, 1, to: '10.1.0.1')
      assert_equal [['10.1.0.2', '10.1.0.1', 'Register', false]] * 3, heard(ask)
      assert_equal 3, ask.call(do: 'counts', source: S, group: G)['counts']['packets']
    end
    assert_equal [1, 2, 3], seqs
  end

  def test_a_null_register_is_never_decapsulated
    seqs = rp do |ask|
      registers(2, 1, null: true)
      assert_equal [], kinds(ask, 1)
      assert_equal [[DR, RP, 'Register', true]] * 2, heard(ask)
      ask.call(do: 'mfc', source: S, group: G, parent: REG, oifs: { 1 => 1 })
      registers(2, 3, null: true)
      assert_equal 0, ask.call(do: 'counts', source: S, group: G)['counts']['packets']
    end
    assert_equal [], seqs
  end

  # The SPT bit set: the entry comes in on ra. The tunnel's packets are
  # dropped as wrong-VIF; one upcall for three, naming pimreg.
  def test_after_the_spt_bit_nothing_comes_through_the_tunnel
    seqs = rp do |ask|
      ask.call(do: 'mfc', source: S, group: G, parent: 0, oifs: { 1 => 1 })
      registers(3, 1)
      assert_equal [['wrongvif', REG, S, G]], kinds(ask, 1)
      counts = ask.call(do: 'counts', source: S, group: G)['counts']
      assert_equal [3, 3], counts.values_at('packets', 'wrong_if')
    end
    assert_equal [], seqs
  end

  def test_without_the_register_vif_nothing_is_decapsulated
    seqs = rp(register: false) do |ask|
      registers(2, 1)
      assert_equal [], kinds(ask, 1)
      assert_equal 2, heard(ask).size
    end
    assert_equal [], seqs
  end
end
