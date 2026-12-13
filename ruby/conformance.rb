# frozen_string_literal: true
require "json"
require_relative "argus_csrf"
v = JSON.parse(File.read(ARGV[0]))
fails = 0
v["signatures"].each do |c|
  fails += 1 unless ArgusCsrf.sign_nonce(c["secret"], c["nonce"]) == c["sig"]
  puts "  FAIL #{c['nonce']}" unless ArgusCsrf.sign_nonce(c["secret"], c["nonce"]) == c["sig"]
end
puts fails.zero? ? "CSRF (ruby): all signatures matched" : "CSRF (ruby): #{fails} failures"
exit(fails.zero? ? 0 : 1)
