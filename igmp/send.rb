#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

module IGMP
  # A message to send from an interface, to dst. What Querier, Group,
  # Router and Host answer, for their owner to send with TTL 1 and the
  # Router Alert option (RFC 9776 4).
  Send = Data.define(:message, :dst) do
    def to_s = "send #{message} to #{dst}"
  end
end
