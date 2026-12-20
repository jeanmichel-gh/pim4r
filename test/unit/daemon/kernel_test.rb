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
require 'tempfile'
require 'pim4r'
require 'pim/daemon/kernel'

# PIM::Daemon::Kernel with a fake Mroute: the VIFs, what Core's actions
# become, the upcalls named, and the proc file read. The kernel itself
# is the kernel tier's (test/kernel/forwarding_test.rb).
class DaemonKernel_Test < Test::Unit::TestCase
  include PIM
  include PIM::Daemon

  # Records what it was asked; its socket one end of a pair.
  class FakeMroute
    attr_reader :calls, :socket, :peer

    def initialize
      @calls = []
      @socket, @peer = UNIXSocket.pair(:DGRAM)
    end

    def start(**opts) = @calls << [:start, opts]
    def add_vif(vif) = @calls << [:vif, vif.index, vif.register?, vif.ifindex]
    def add_mfc(mfc) = @calls << [:mfc, mfc.source, mfc.group, mfc.parent, mfc.oifs]
    def del_mfc(source, group) = @calls << [:del, source, group]
    def counts(source, group) = [source, group]
  end

  class FakeDeliver
    attr_reader :sent

    def initialize = @sent = []
    def send_on(interface, packet) = @sent << [interface, packet]
    def close = nil
  end

  # /proc/net/ip_mr_cache in a namespace on Linux 7.0 (2026-12-15): an
  # entry in on VIF 0, out on 1 and 2, three packets; an unresolved one.
  CACHE = <<~TEXT
    Group    Origin   Iif     Pkts    Bytes    Wrong Oifs
    010101EF 0200010A 0          3       99        0  1:1    2:1  
    020202EF 0200010A -1         0        0        0
  TEXT

  def setup
    @pushed = Queue.new
    @logs = []
    @mroute = FakeMroute.new
    @deliver = FakeDeliver.new
    @cache = Tempfile.new('ip_mr_cache')
    @cache.write(CACHE)
    @cache.flush
    @kernel = Kernel.new(interfaces: %w[lo lo2], push: ->(x) { @pushed << x }, logger: ->(l, m) { @logs << [l, m] },
                         mroute: @mroute, deliver: @deliver, cache: @cache.path)
  end

  def teardown
    @kernel.close
    @cache.close!
  end

  def lo = Socket.getifaddrs.find { _1.name == 'lo' }.ifindex

  def test_an_interface_that_is_not_there
    assert_raise(Errno::ENODEV) { @kernel.start }
  end

  def started
    @kernel = Kernel.new(interfaces: %w[lo], push: ->(x) { @pushed << x }, logger: ->(l, m) { @logs << [l, m] },
                         mroute: @mroute, deliver: @deliver, cache: @cache.path)
    @kernel.start
  end

  def test_a_vif_per_interface_then_the_register_vif
    started
    assert_equal [[:start, { pim: true, assert: true, wrvifwhole: true }], [:vif, 0, false, lo], [:vif, 1, true, 0]],
                 @mroute.calls
    assert_equal({ 0 => 'lo', 1 => Tree::REGISTER_VIF }, @kernel.vifs)
  end

  def test_core_s_actions
    started
    @kernel.act([Core::Mfc.new('10.1.0.2', '239.1.1.1', 'lo', [Tree::REGISTER_VIF]),
                 Core::MfcGone.new('10.1.0.2', '239.1.1.1'), Core::Forwarded.new('lo', 'x')])
    assert_equal [[:mfc, '10.1.0.2', '239.1.1.1', 0, { 1 => 1 }], [:del, '10.1.0.2', '239.1.1.1']], @mroute.calls.drop(3)
    assert_equal [%w[lo x]], @deliver.sent
  end

  # An interface with no VIF is logged, and the rest goes on.
  def test_an_unknown_interface_is_logged
    started
    @kernel.act([Core::Mfc.new('10.1.0.2', '239.1.1.1', 'eth9', []), Core::MfcGone.new('10.1.0.2', '239.1.1.1')])
    assert_match(/eth9/, @logs.first[1])
    assert_equal [:del, '10.1.0.2', '239.1.1.1'], @mroute.calls.last
  end

  # An upcall comes to the Runner with its VIF named; an IGMP packet,
  # or a VIF not ours, does not.
  def test_upcalls_are_pushed_with_the_vif_named
    started
    up = lambda do |type, vif, packet = ''|
      [0x45, 0, 0, 0, 0, 0].pack('C6').b + "\x00\x00".b + [type, 0, vif, 0].pack('CCCC') +
        IPAddr.new('10.1.0.2').hton + IPAddr.new('239.1.1.1').hton + packet
    end
    @mroute.peer.send(up.call(1, 0), 0)
    @mroute.peer.send(up.call(3, 1, 'whole'), 0)
    @mroute.peer.send(up.call(2, 7), 0)
    igmp = up.call(1, 0)
    igmp.setbyte(9, 2)
    @mroute.peer.send(igmp, 0)
    @mroute.peer.send(up.call(4, 0, 'p'), 0)
    got = Array.new(3) { @pushed.pop(timeout: 2) }
    assert_equal [[:upcall, :nocache, 'lo', '10.1.0.2', '239.1.1.1', nil],
                  [:upcall, :wholepkt, Tree::REGISTER_VIF, '10.1.0.2', '239.1.1.1', 'whole'],
                  [:upcall, :wrvifwhole, 'lo', '10.1.0.2', '239.1.1.1', 'p']], got
    assert_nil @pushed.pop(timeout: 0.2)
  end

  # An IGMP interface: the socket joins 224.0.0.22 and 224.0.0.2 there
  # and reads IP_PKTINFO, and a packet of protocol 2 that came on it is
  # pushed as IGMP, its interface named; on another interface it is
  # not. A UDP socket on lo stands for the routing socket: what comes is
  # the payload, here shaped as an IPv4 header, with lo's IP_PKTINFO.
  def test_igmp_is_pushed_with_its_interface
    udp = Socket.new(:INET, :DGRAM)
    udp.bind(Socket.sockaddr_in(0, '127.0.0.1'))
    @mroute.define_singleton_method(:socket) { udp }
    @kernel = Kernel.new(interfaces: %w[lo], igmp: { 'lo' => '127.0.0.1' }, push: ->(x) { @pushed << x },
                         mroute: @mroute, deliver: @deliver, cache: @cache.path)
    @kernel.start
    packet = [0x46, 0, 32, 0, 0, 1, 2, 0].pack('CCnnnCCn').b + IPAddr.new('10.3.0.2').hton +
             IPAddr.new('224.0.0.22').hton + "\x94\x04\x00\x00".b + "\x22\x00".b
    Socket.new(:INET, :DGRAM).send(packet, 0, udp.local_address)
    assert_equal [:igmp, 'lo', packet], @pushed.pop(timeout: 2)
    assert_equal [1].pack('i'), udp.getsockopt(:IP, :PKTINFO).data
    assert_equal "\x94\x04\x00\x00".b, udp.getsockopt(:IP, :OPTIONS).data
  ensure
    udp&.close
  end

  def test_igmp_on_an_interface_without_it_is_not_pushed
    udp = Socket.new(:INET, :DGRAM)
    udp.bind(Socket.sockaddr_in(0, '127.0.0.1'))
    udp.setsockopt(:IP, :PKTINFO, [1].pack('i'))
    @mroute.define_singleton_method(:socket) { udp }
    @kernel = Kernel.new(interfaces: %w[lo], push: ->(x) { @pushed << x }, mroute: @mroute, deliver: @deliver,
                         cache: @cache.path)
    @kernel.start
    packet = [0x45, 0, 28, 0, 0, 1, 2, 0].pack('CCnnnCCn').b + IPAddr.new('10.3.0.2').hton +
             IPAddr.new('224.0.0.22').hton + "\x22\x00".b
    Socket.new(:INET, :DGRAM).send(packet, 0, udp.local_address)
    assert_nil @pushed.pop(timeout: 0.3)
  ensure
    udp&.close
  end

  # drain: every upcall the socket held is pushed by the time it
  # returns, whether it or the reader read it.
  # drain alone reads them: the reader thread is not started here.
  def test_drain_pushes_what_the_socket_holds
    @kernel = Kernel.new(interfaces: %w[lo], push: ->(x) { @pushed << x }, mroute: @mroute, deliver: @deliver,
                         cache: @cache.path)
    @kernel.define_singleton_method(:reader) { nil }
    @kernel.start
    up = [0x45, 0, 0, 0, 0, 0].pack('C6').b + "\x00\x00".b + [4, 0, 0, 0].pack('CCCC') +
         IPAddr.new('10.1.0.2').hton + IPAddr.new('239.1.1.1').hton + 'p'
    5.times { @mroute.peer.send(up, 0) }
    assert_equal 5, @kernel.drain
    got = Array.new(5) { @pushed.pop(timeout: 0) }
    assert_equal [[:upcall, :wrvifwhole, 'lo', '10.1.0.2', '239.1.1.1', 'p']] * 5, got
    assert_equal 0, @kernel.drain
    assert_nil @pushed.pop(timeout: 0.2)
  end

  def test_drain_before_start_is_nothing
    assert_equal 0, Kernel.new(interfaces: %w[lo], push: ->(_) {}).drain
  end

  def test_the_entries_from_the_proc_file
    started
    a, b = @kernel.entries
    assert_equal Kernel::Entry.new('10.1.0.2', '239.1.1.1', 'lo', [Tree::REGISTER_VIF], 3, 99, 0), a
    assert_equal Kernel::Entry.new('10.1.0.2', '239.2.2.2', nil, [], 0, 0, 0), b
  end

  def test_no_proc_file_no_entries
    started
    @cache.close!
    assert_equal [], @kernel.entries
  end
end
