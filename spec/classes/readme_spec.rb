require 'spec_helper'
require 'yaml'

# The examples of the README have to work
describe 'windows_dns_policy' do
  let(:facts) { { 'os' => { 'family' => 'windows' }, 'networking' => { 'ip' => '10.0.0.1' } } }

  readme = File.read(File.expand_path('../../README.md', __dir__))
  blocks = readme.scan(%r{^\s*```(yaml|puppet)\n(.*?)^\s*```}m)

  blocks.select { |language, _| language == 'yaml' }.each_with_index do |(_, text), index|
    data = YAML.safe_load(text.gsub('%{facts.networking.ip}', '10.0.0.1'))
    data = data.to_h { |key, value| [key.delete_prefix('windows_dns_policy::').to_sym, value] }
    # Overrides of a node are not complete on their own
    next if text.start_with?('# nodes/')

    context "with the YAML example #{index + 1} (#{data.keys.join(', ')})" do
      let(:params) { data }

      it { is_expected.to compile.with_all_deps }
    end
  end

  blocks.select { |language, _| language == 'puppet' }.each_with_index do |(_, text), index|
    context "with the Puppet example #{index + 1}" do
      let(:pre_condition) { text.sub('include windows_dns_policy', '') }

      it { is_expected.to compile.with_all_deps }
    end
  end
end
