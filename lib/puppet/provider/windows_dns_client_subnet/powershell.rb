require_relative '../../../puppet_x/windows_dns_policy'

Puppet::Type.type(:windows_dns_client_subnet).provide(:powershell) do
  desc 'Manage client subnets with the DnsServer PowerShell module'
  confine 'os.family' => :windows
  mk_resource_methods

  def self.instances
    PuppetX::WindowsDnsPolicy.query('list-subnets').map do |item|
      # Networks are removed with the exact text the server returned
      raw = {}
      PuppetX::WindowsDnsPolicy::SUBNETS.each do |property, family|
        raw[property] = Array(item[property]).to_h { |value| [PuppetX::WindowsDnsPolicy.subnet(value, family), value] }
      end
      new(name: item[:name], ensure: :present, raw: raw,
          ipv4_subnet: raw[:ipv4_subnet].keys, ipv6_subnet: raw[:ipv6_subnet].keys)
    end
  end

  def self.prefetch(resources)
    found = instances
    resources.each do |name, resource|
      provider = found.find { |instance| instance.name.casecmp(name).zero? }
      resource.provider = provider if provider
    end
  end

  def exists?
    @property_hash[:ensure] == :present
  end

  def create
    PuppetX::WindowsDnsPolicy.bridge('add-subnet', name: resource[:name], ipv4_subnet: resource.should(:ipv4_subnet),
                                                   ipv6_subnet: resource.should(:ipv6_subnet))
  end

  def destroy
    PuppetX::WindowsDnsPolicy.bridge('remove-subnet', name: resource[:name])
  end

  PuppetX::WindowsDnsPolicy::SUBNETS.each_key do |property|
    define_method(:"#{property}=") { |_value| @changed = true }
  end

  def flush
    return unless @changed
    payload = { name: resource[:name] }
    PuppetX::WindowsDnsPolicy::SUBNETS.each_key do |property|
      wanted = resource.should(property)
      next if wanted.nil?
      current = @property_hash[:raw][property]
      payload[:"add_#{property}"] = wanted.uniq - current.keys
      payload[:"remove_#{property}"] = (current.keys - wanted).map { |value| current[value] }
    end
    PuppetX::WindowsDnsPolicy.bridge('update-subnet', payload)
  end
end
