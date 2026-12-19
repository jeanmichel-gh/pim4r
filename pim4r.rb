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

# The whole library: require 'pim4r'.
require 'pim/version'
require 'pim/codec'
require 'pim/address'
require 'pim/option'
require 'pim/message'
require 'pim/hello'
require 'pim/register'
require 'pim/register_stop'
require 'pim/join_prune'
require 'pim/bootstrap'
require 'pim/assert'
require 'pim/candidate_rp_adv'
require 'pim/validation'
require 'pim/fault'
require 'pim/neighbors'
require 'pim/ssm'
require 'pim/rp_set'
require 'pim/bsr'
require 'pim/tree'
require 'pim/mroute'
require 'pim/netlink'
require 'pim/kernel_mrib'
require 'pim/producers'
require 'igmp'
