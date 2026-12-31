require_relative '../../puppet_x/windows_dns_policy'

Puppet::Type.newtype(:windows_dns_zone_scope) do
  @doc = <<-DOC
    Manage the scopes of a DNS zone.

    The scopes of an Active Directory integrated zone are replicated: declare
    them on a single writable domain controller.
  DOC

  ensurable do
    desc 'How to ensure this zone scope (`present` or `absent`). Removing a scope removes its records'
    defaultvalues
    defaultto :present
  end

  newparam(:name, namevar: true) do
    desc 'Zone and scope names, as `zone/scope`'
    validate do |value|
      zone, scope = PuppetX::WindowsDnsPolicy.split_name(value)
      raise ArgumentError, "Invalid name '#{value}'. Expected 'zone/scope'" if zone.to_s.empty? || scope.empty?
      raise ArgumentError, "Invalid name '#{value}'. A scope cannot be named after its zone" if zone.casecmp(scope).zero?
    end
  end

  # Do not remove a scope that is still used by a policy
  autorequire(:windows_dns_query_resolution_policy) do
    PuppetX::WindowsDnsPolicy.policies_before_removal(self) do |policy|
      zone, = PuppetX::WindowsDnsPolicy.split_name(policy[:name])
      policy.zone_scopes.any? { |scope| "#{zone}/#{scope}".casecmp(self[:name]).zero? }
    end
  end
end
