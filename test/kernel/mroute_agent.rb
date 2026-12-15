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

require 'json'
require 'io/wait'
require 'pim4r'
require 'pim/daemon/deliver'

# The router's side of the kernel tests: a PIM::Mroute in this
# namespace, driven by JSON lines on stdin, one answer per line on
# stdout. A test tool, so it reads the clock.
#
#   {"do":"start","pim":true,"assert":false,"table":null}
#   {"do":"vif","index":0,"ifname":"ra"}  {"do":"vif","index":2,"register":true}
#   {"do":"mfc","source":S,"group":G,"parent":0,"oifs":{"1":1}}
#   {"do":"del_mfc","source":S,"group":G}
#   {"do":"upcalls","seconds":2,"max":1}   the upcalls read in that time
#   {"do":"counts","source":S,"group":G}
#   {"do":"init_again","table":null}       MRT_INIT on a second socket
#   {"do":"assert","on":true}              MRT_ASSERT
#   {"do":"pim_listen"}                    a raw protocol 103 socket
#   {"do":"pim_read","seconds":1}          the PIM messages it read
#   {"do":"deliver","ifname":"rb","packet":HEX}
#                                          an IP packet, its header as given,
#                                          out of ifname, as pim4rd sends a
#                                          decapsulated one
$stdout.sync = true
m = nil
pim = nil
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0 }

answer = lambda do |c|
  case c['do']
  when 'start'
    m = PIM::Mroute.new(table: c['table']).start(pim: c.fetch('pim', true), assert: c.fetch('assert', false),
                                                  wrvifwhole: c.fetch('wrvifwhole', false))
    { version: m.version }
  when 'vif'
    vif = if c['register']
            PIM::Mroute::Vif.new(index: c['index'], flags: PIM::Mroute::VIFF_REGISTER)
          else
            PIM::Mroute::Vif.new(index: c['index'], ifindex: File.read("/sys/class/net/#{c['ifname']}/ifindex").to_i)
          end
    m.add_vif(vif)
    {}
  when 'mfc'
    m.add_mfc(PIM::Mroute::Mfc.new(source: c['source'], group: c['group'], parent: c['parent'],
                                   oifs: c['oifs'].to_h { |k, v| [k.to_i, v] }))
    {}
  when 'del_mfc'
    m.del_mfc(c['source'], c['group'])
    {}
  when 'upcalls'
    t = clock.call
    stop = t + c['seconds']
    got = []
    while (left = stop - clock.call).positive? && got.size < c.fetch('max', 1_000_000)
      next unless m.socket.wait_readable(left)

      bytes = m.socket.recv(65_535)
      up = PIM::Mroute.upcall(bytes) or next
      got << up.to_h.merge(packet: up.packet&.unpack1('H*'), bytes: bytes.bytesize, at: (clock.call - t).round(3))
    end
    { upcalls: got }
  when 'counts'
    { counts: m.counts(c['source'], c['group'])&.to_h }
  when 'assert'
    m.assert = c['on']
    {}
  when 'pim_listen'
    pim = Socket.new(:INET, :RAW, PIM::Codec::PROTOCOL)
    {}
  when 'pim_read'
    stop = clock.call + c['seconds']
    got = []
    while (left = stop - clock.call).positive?
      next unless pim.wait_readable(left)

      bytes, from = pim.recvfrom(65_535)
      ihl = (bytes.getbyte(0) & 0x0f) * 4
      msg = PIM::Message.new(bytes.byteslice(ihl..))
      got << { from: from.ip_address, dst: PIM::Mroute.addr(bytes.byteslice(16, 4)), type: msg.class.name.split('::').last,
               null: msg.respond_to?(:null?) ? msg.null? : nil }
    end
    { pim: got }
  when 'deliver'
    PIM::Daemon::Deliver.new.send_on(c['ifname'], [c['packet']].pack('H*'))
    {}
  when 'init_again'
    begin
      PIM::Mroute.new(table: c['table']).start
      { init: 'ok' }
    rescue SystemCallError => e
      { init: e.class.name.split('::').last }
    end
  else
    raise "unknown command #{c['do']}"
  end
end

$stdin.each_line do |line|
  c = JSON.parse(line)
  begin
    puts JSON.generate(answer.call(c))
  rescue SystemCallError => e
    puts JSON.generate(error: e.class.name.split('::').last, message: e.message)
  end
end
