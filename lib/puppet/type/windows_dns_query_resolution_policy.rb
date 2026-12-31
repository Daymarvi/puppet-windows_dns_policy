require_relative '../../puppet_x/windows_dns_policy'

Puppet::Type.newtype(:windows_dns_query_resolution_policy) do
  @doc = <<-DOC
    Manage DNS server query resolution policies.

    Policies are local to a DNS server, they are never replicated: declare them on
    each server. A criterion that is not declared is removed from the policy.

    Criteria use the syntax of Add-DnsServerQueryResolutionPolicy:
    `EQ,value[,value...][;NE,value...]`.
  DOC

  ensurable do
    desc 'How to ensure this policy (`present` or `absent`)'
    defaultvalues
    defaultto :present
  end

  newparam(:name, namevar: true) do
    desc 'Name of the policy: `zone/policy` for a zone level policy, `policy` for a server level one'
    validate do |value|
      zone, policy = PuppetX::WindowsDnsPolicy.split_name(value)
      raise ArgumentError, "Invalid name '#{value}'. Expected 'zone/policy' or 'policy'" if zone == '' || policy.empty?
    end
  end

  newproperty(:action) do
    desc 'What to do with a matching query (`allow`, `deny` or `ignore`). `allow` is for zone level policies only'
    newvalues(:allow, :deny, :ignore)
  end

  newproperty(:condition) do
    desc 'How the criteria are combined (`and` or `or`)'
    newvalues(:and, :or)
    defaultto :and
  end

  newproperty(:enabled) do
    desc 'Whether the policy is enabled (`true` or `false`)'
    newvalues(:true, :false)
    defaultto :true
  end

  newproperty(:processing_order) do
    desc 'Position of the policy, the lowest is evaluated first. Not managed when omitted (new policies are added last)'
    validate { |value| raise ArgumentError, "Invalid processing_order '#{value}'" unless %r{\A[1-9]\d*\z}.match?(value.to_s) }
    munge { |value| value.to_i }
  end

  newproperty(:zone_scope, array_matching: :all) do
    desc 'Scopes used to answer, with optional weights: `scope[,weight][;scope[,weight]...]`. Zone level policies only'
    defaultto ''
    validate { |value| PuppetX::WindowsDnsPolicy.zone_scope(value) }

    def insync?(is)
      PuppetX::WindowsDnsPolicy.zone_scope(is).casecmp(PuppetX::WindowsDnsPolicy.zone_scope(should)).zero?
    end
  end

  {
    client_subnet: 'Client subnet names, for example `EQ,vpn_subnet`',
    server_interface_ip: 'IP addresses of the server receiving the query, for example `EQ,10.0.0.1`',
    fqdn: 'Queried names, for example `EQ,*.contoso.com`',
    qtype: 'Queried record types, for example `EQ,A,AAAA`',
    transport_protocol: 'Transport protocols, for example `EQ,TCP`',
    internet_protocol: 'IP versions, for example `EQ,IPv4`',
    time_of_day: 'Time ranges, for example `EQ,10:00-12:00,22:00-23:00`',
  }.each do |criterion, text|
    newproperty(criterion, array_matching: :all) do
      desc "#{text}. `any` when the criterion is not used"
      defaultto 'any'
      validate { |value| PuppetX::WindowsDnsPolicy.criterion(value, criterion) }

      def insync?(is)
        PuppetX::WindowsDnsPolicy.criterion(is, name).casecmp(PuppetX::WindowsDnsPolicy.criterion(should, name)).zero?
      end
    end
  end

  validate do
    next unless self[:ensure] == :present

    # `puppet resource` builds resources from existing objects, without attributes
    raise Puppet::Error, 'action is required' if self[:action].nil? && !provider&.exists?
    unless PuppetX::WindowsDnsPolicy.split_name(self[:name]).first
      raise Puppet::Error, 'a server level policy can only deny or ignore' if self[:action] == :allow
      raise Puppet::Error, 'zone_scope requires a zone level policy' unless zone_scopes.empty?
    end
  end

  # Names of the scopes this policy answers from
  def zone_scopes
    PuppetX::WindowsDnsPolicy.scope_names(self[:zone_scope] || '')
  end

  # Names of the client subnets this policy uses
  def client_subnets
    PuppetX::WindowsDnsPolicy.criterion(self[:client_subnet] || 'any').split(%r{[,;]}) - ['any', 'EQ', 'NE']
  end

  autorequire(:windows_dns_client_subnet) do
    client_subnets if self[:ensure] == :present
  end

  autorequire(:windows_dns_zone_scope) do
    zone, = PuppetX::WindowsDnsPolicy.split_name(self[:name])
    zone_scopes.map { |scope| "#{zone}/#{scope}" } if self[:ensure] == :present
  end
end
