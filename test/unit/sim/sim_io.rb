#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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
