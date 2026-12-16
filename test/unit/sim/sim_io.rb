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

# An Io for the injector's tests: what it was asked to send, kept.
class SimIo
  attr_reader :sent, :closed

  def initialize(fail_with: nil)
    @sent = []
    @fail = fail_with
    @closed = false
  end

  def start
    raise @fail if @fail

    self
  end

  def act(actions)
    @sent.concat(actions)
    nil
  end

  def close = @closed = true
end
