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
require 'tmpdir'
require 'fileutils'
require 'rbconfig'
require 'pim4r'
require 'pim/daemon/client'
require_relative '../support/netns'

# pim4rd in Netns's namespaces, for the mixed-vendor tests: each from a
# file given as a Hash, its log in a folder kept when a test fails.
#
#   include Pim4rds
#   client = pim4rd(:d, interfaces: { da: { address: '10.1.0.1' } })
#   stop_pim4rds
module Pim4rds
  # pim4rd in namespace ns of @net with file; answers a Client once it
  # answers.
  def pim4rd(ns, file)
    @pim4rd_dir ||= Dir.mktmpdir('pim4r-mixed')
    @pim4rds ||= {}
    yml = File.join(@pim4rd_dir, "#{ns}.yml")
    sock = File.join(@pim4rd_dir, "#{ns}.sock")
    log = File.join(@pim4rd_dir, "#{ns}.log")
    File.write(yml, JSON.generate(file))
    @pim4rds[ns] = Process.spawn('ip', 'netns', 'exec', @net.name(ns), RbConfig.ruby, '-I', Netns::ROOT,
                                 "#{Netns::ROOT}/exe/pim4rd", '-f', yml, '-s', sock, '--debug', %i[out err] => log)
    wait_for(60, "pim4rd in #{ns}") do
      raise "pim4rd in #{ns} exited: #{File.read(log)}" if Process.waitpid(@pim4rds[ns], Process::WNOHANG)

      File.socket?(sock)
    end
    PIM::Daemon::Client.new(sock)
  end

  # signal to the pim4rd of namespace ns, and its exit waited for:
  # TERM for a graceful stop, KILL for a crash.
  def stop_pim4rd(ns, signal = 'TERM')
    pid = @pim4rds.delete(ns) or return
    Process.kill(signal, pid)
    Process.wait(pid)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  end

  # TERM to each, then the logs' folder removed, or kept and named when
  # the test failed or PIM4R_KEEP_LOGS=1.
  def stop_pim4rds
    (@pim4rds || {}).each_value do |pid|
      Process.kill('TERM', pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end
    return unless @pim4rd_dir

    if passed? && ENV['PIM4R_KEEP_LOGS'] != '1'
      FileUtils.rm_rf(@pim4rd_dir)
    else
      warn "pim4rd logs kept in #{@pim4rd_dir}"
    end
  end

  # The block's value once it is true, polled every 0.2 s; a failure,
  # with what diagnostics answers, after seconds.
  def wait_for(seconds, what)
    stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    until (got = yield)
      flunk("#{what}: not within #{seconds} s\n#{diagnostics}") if Process.clock_gettime(Process::CLOCK_MONOTONIC) > stop
      sleep 0.2
    end
    got
  end

  def diagnostics = ''

  def neighbors(client) = client.call('show.neighbors').map { _1['address'] }.sort

  # Each number's count: what was lost and what came twice.
  def report(seqs, count)
    "lost: #{(1..count).to_a - seqs}, doubled: #{seqs.tally.select { _2 > 1 }.keys}, first: #{seqs.first(12)}"
  end
end
