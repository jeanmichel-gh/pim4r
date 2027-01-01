#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# IGMP alone: require 'igmp'. pim4r.rb loads it with PIM. IGMP's
# classes know nothing of PIM (routescope docs/design/igmp.md): the
# codec, IGMP::Validation, and the state machines on a manual clock.
require 'igmp/codec'
require 'igmp/message'
require 'igmp/query'
require 'igmp/report'
require 'igmp/v3_report'
require 'igmp/validation'
require 'igmp/send'
require 'igmp/timers'
require 'igmp/group'
require 'igmp/querier'
require 'igmp/router'
require 'igmp/host'
require 'igmp/fault'
require 'igmp/behaviour'
