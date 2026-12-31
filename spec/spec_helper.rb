require 'fileutils'
require 'rspec-puppet'

# Expose the module itself in the module path used by the tests
root = File.expand_path('..', __dir__)
modules = File.join(__dir__, 'fixtures', 'modules')
FileUtils.mkdir_p(modules)
link = File.join(modules, 'windows_dns_policy')
FileUtils.ln_s(root, link) unless File.exist?(link)
$LOAD_PATH.unshift(File.join(root, 'lib'))

RSpec.configure do |config|
  config.module_path = modules
end
