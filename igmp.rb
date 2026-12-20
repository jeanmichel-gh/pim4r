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
