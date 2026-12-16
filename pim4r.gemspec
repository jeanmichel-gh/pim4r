require File.expand_path('pim/version', __dir__)

Gem::Specification.new do |s|
  s.name = 'pim4r'
  s.version = PIM::VERSION
  s.authors = ['Jean-Michel Esnault']
  s.summary = 'PIM-SM in Ruby: build, parse and check PIM messages'
  s.description = 'A pure Ruby library to build, parse and send PIM-SM messages (RFC 7761) and ' \
                  "BSR's (RFC 5059), valid or not, for routing labs and protocol tests."
  s.homepage = 'https://github.com/jeanmichel-gh/pim4r'
  s.license = 'GPL-3.0-or-later'
  s.require_paths = ['.']
  s.bindir = 'exe'
  s.executables = %w[pim4rd pim4r-cli pim4r pim4r-sim pim4r-flow]
  # 3.2, as rip4r, bfd4r, ldp4r, isis, ospfv2 and bgp4r.
  s.required_ruby_version = '>= 3.2'
  # A test must not load this file: git ls-files fails where there is
  # no .git, as in a Docker image (bgp4r CLAUDE.md).
  s.files = `git ls-files -z`.split("\x0")
end
