require_relative '../../puppet_x/windows_dns_policy'

Puppet::Type.newtype(:windows_dns_client_subnet) do
  @doc = <<-DOC
    Manage DNS server client subnets, the named groups of networks used by DNS policies.

    Client subnets are managed on each DNS server that has policies using them.
  DOC

  ensurable do
    desc 'How to ensure this client subnet (`present` or `absent`)'
    defaultvalues
    defaultto :present
  end

  newparam(:name, namevar: true) do
    desc 'Name of the client subnet'
  end

  [:ipv4, :ipv6].each do |family|
    newproperty(:"#{family}_subnet", array_matching: :all) do
      desc "#{family.to_s.sub('ip', 'IP')} networks in CIDR notation. The list is authoritative: other networks are removed. Not managed when omitted"

      validate { |value| PuppetX::WindowsDnsPolicy.subnet(value, family) }
      munge { |value| PuppetX::WindowsDnsPolicy.subnet(value, family) }

      def insync?(is)
        is.is_a?(Array) && is.sort == should.uniq.sort
      end
    end
  end

  validate do
    # `puppet resource` builds resources from existing objects, without attributes
    if self[:ensure] == :present && !provider&.exists? && Array(self[:ipv4_subnet]).empty? && Array(self[:ipv6_subnet]).empty?
      raise Puppet::Error, 'ipv4_subnet or ipv6_subnet is required'
    end
  end

  # The server refuses to remove a subnet that is still used by a policy
  autorequire(:windows_dns_query_resolution_policy) do
    PuppetX::WindowsDnsPolicy.policies_before_removal(self) do |policy|
      policy.client_subnets.any? { |subnet| subnet.casecmp(self[:name]).zero? }
    end
  end
end
