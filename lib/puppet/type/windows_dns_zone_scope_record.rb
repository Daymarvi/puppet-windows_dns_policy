require_relative '../../puppet_x/windows_dns_policy'

Puppet::Type.newtype(:windows_dns_zone_scope_record) do
  @doc = <<-DOC
    Manage the A, AAAA and CNAME records of a zone scope.

    One resource manages all the values of a name and record type. The records of
    the default scope, meaning the zone itself, are not managed by this type.
  DOC

  ensurable do
    desc 'How to ensure this record (`present` or `absent`)'
    defaultvalues
    defaultto :present
  end

  newparam(:name, namevar: true) do
    desc 'Zone, scope, record name (`@` for the zone itself) and record type, as `zone/scope/record/type`'
    validate do |value|
      zone, scope, record, type = PuppetX::WindowsDnsPolicy.split_record(value)
      if [zone, scope, record].any? { |part| part.to_s.empty? } || !['A', 'AAAA', 'CNAME'].include?(type)
        raise ArgumentError, "Invalid name '#{value}'. Expected 'zone/scope/record/type' with type A, AAAA or CNAME"
      end
    end
  end

  newproperty(:data, array_matching: :all) do
    desc 'Values of the record: IP addresses, or the target of a CNAME. The list is authoritative'

    validate { |value| PuppetX::WindowsDnsPolicy.record_data(value, resource[:name].split('/').last) }
    munge { |value| PuppetX::WindowsDnsPolicy.record_data(value, resource[:name].split('/').last) }

    def insync?(is)
      is.is_a?(Array) && is.sort == should.uniq.sort
    end
  end

  newproperty(:ttl) do
    desc 'Time to live in seconds. Not managed when omitted (new records use the default of the zone)'
    validate { |value| raise ArgumentError, "Invalid ttl '#{value}'" unless %r{\A[1-9]\d*\z}.match?(value.to_s) }
    munge { |value| value.to_i }
  end

  validate do
    # `puppet resource` builds resources from existing objects, without attributes
    if self[:ensure] == :present && !provider&.exists? && Array(self[:data]).empty?
      raise Puppet::Error, 'data is required'
    end
    if self[:name].end_with?('/CNAME') && Array(self[:data]).size > 1
      raise Puppet::Error, 'a CNAME record has a single value'
    end
  end

  autorequire(:windows_dns_zone_scope) do
    PuppetX::WindowsDnsPolicy.split_record(self[:name])[0, 2].join('/')
  end
end
