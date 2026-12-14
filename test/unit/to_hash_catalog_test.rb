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
require_relative 'to_hash_catalog'

# Each codec class is built four ways, and all four give the same
# object (routescope docs/design/protocol-conventions.md, part 1): field
# values, a Hash, its wire bytes, and another instance.
class ToHashCatalog_Test < Test::Unit::TestCase
  def test_every_entry_round_trips
    ToHashCatalog::ENTRIES.each do |klass, h|
      obj = ToHashCatalog.build(klass, h)
      assert_instance_of klass, obj
      assert_equal h, obj.to_hash, klass.name
      assert_equal obj, ToHashCatalog.build(klass, obj.encode), klass.name
      assert_equal obj, ToHashCatalog.build(klass, obj.to_hash), klass.name
      assert_equal obj, klass.new(**h), "#{klass.name}, from field values"
      assert_equal obj, klass.new(obj), "#{klass.name}, from an instance"
      assert_equal obj, klass.new(obj.encode), "#{klass.name}, from its own class and bytes"
      assert_not_same obj, klass.new(obj), klass.name
      assert_kind_of String, obj.to_s
      assert_match(/\A\h*\z/, obj.to_shex)
    end
  end

  def test_every_codec_class_has_an_entry
    listed = ToHashCatalog::ENTRIES.map(&:first).uniq
    missing = ToHashCatalog.codec_classes - listed
    assert_empty missing.map(&:name)
  end
end
