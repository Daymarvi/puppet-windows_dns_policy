require 'puppet/parameter/boolean'
require_relative '../../puppet_x/windows_dns_policy'

Puppet::Type.newtype(:windows_dns_reload) do
  @doc = <<-DOC
    Restart the DNS service of a read-only domain controller when it is needed.

    An RODC only loads replicated zone scopes and new policies when its DNS
    service starts. This resource restarts the service:

    * when it is refreshed (`notify` or `~>`);
    * with `load_zone_scopes`, when a scope used by a policy of the catalog is not
      loaded yet.
  DOC

  newparam(:name, namevar: true) do
    desc 'Arbitrary name of the resource'
  end

  newparam(:load_zone_scopes, boolean: true, parent: Puppet::Parameter::Boolean) do
    desc 'Whether to restart the service when a scope used by a policy of the catalog is missing'
    defaultto false
  end

  newparam(:min_uptime) do
    desc 'Do not restart for a missing scope if the service started less than this number of seconds ago. ' \
         'It avoids a restart at every run while a scope is not replicated, or is misspelled'
    defaultto 14_400
    validate { |value| raise ArgumentError, "Invalid min_uptime '#{value}'" unless %r{\A\d+\z}.match?(value.to_s) }
    munge { |value| value.to_i }
  end

  newproperty(:zone_scopes_loaded) do
    desc 'Whether the zone scopes are loaded. Do not set it'
    newvalues(:true)
    defaultto :true
  end

  # Zone scopes used by the policies of the catalog
  def scopes
    return [] unless self[:load_zone_scopes] && catalog
    policies = catalog.resources.select do |res|
      res.is_a?(Puppet::Type) && res.class.name == :windows_dns_query_resolution_policy && res[:ensure] == :present
    end
    policies.flat_map { |policy|
      zone, = PuppetX::WindowsDnsPolicy.split_name(policy[:name])
      policy.zone_scopes.map { |scope| { zone: zone, scope: scope } }
    }.uniq
  end

  def refresh
    provider.restart
  end
end
