#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause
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

  # The conventions' methods, part 1, as eigrp4r's catalog checks them:
  # encode, to_hash, to_s and to_shex in the open, parse kept private,
  # and no to_json of our own.
  def test_every_codec_class_has_the_conventions_methods
    ToHashCatalog::ENTRIES.map(&:first).uniq.each do |klass|
      %i[encode to_hash to_s to_shex].each { assert klass.public_method_defined?(_1), "#{klass.name}##{_1}" }
      assert klass.private_method_defined?(:parse), "#{klass.name}#parse is private"
      own = klass.method_defined?(:to_json) && klass.instance_method(:to_json).owner.name.to_s.match?(/\A(PIM|IGMP)::/)
      assert_false own, "#{klass.name}#to_json"
    end
  end

  # Put in its container, an object keeps its octets, and the container
  # reads back the same from the wire: an address in an option, a
  # message or a group set; an option in a Hello; a group set in a
  # Join/Prune; an RP in a range; a range in a Bootstrap; an IGMP group
  # record in a v3 Report. A container
  # hands each part only its own octets, so a part with extra octets,
  # which only a part read alone has, is left out.
  def test_every_entry_keeps_its_octets_inside_a_container
    ToHashCatalog::ENTRIES.each do |klass, h|
      object = ToHashCatalog.build(klass, h)
      outer, at = ToHashCatalog.contain(object)
      next if klass <= PIM::Message || klass <= IGMP::Message || h.key?(:extra)

      assert_not_nil outer, "#{klass.name} has a container"
      octets = object.encode
      assert_equal Codec_hex(octets), Codec_hex(outer.encode.byteslice(at, octets.bytesize)), "#{klass.name}: #{h.inspect}"
      back = case outer
             when PIM::Message then PIM::Message.new(outer.encode)
             when IGMP::Message then IGMP::Message.new(outer.encode)
             else outer.class.new(outer.encode)
             end
      assert_equal outer.to_shex, back.to_shex, "#{klass.name} contained, from the wire"
    end
  end

  def Codec_hex(octets) = octets.unpack1('H*')

  def test_every_codec_class_has_an_entry
    classes = ToHashCatalog.codec_classes
    assert_equal 26, classes.size, 'discovery found the classes'
    assert_equal classes.map(&:name).sort, ToHashCatalog::ENTRIES.map(&:first).uniq.map(&:name).sort
  end
end
