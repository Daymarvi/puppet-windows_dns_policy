require_relative '../../../puppet_x/windows_dns_policy'

Puppet::Type.type(:windows_dns_zone_scope).provide(:powershell) do
  desc 'Manage zone scopes with the DnsServer PowerShell module'
  confine 'os.family' => :windows
  mk_resource_methods

  def self.instances(zones = nil)
    PuppetX::WindowsDnsPolicy.query('list-scopes', zones: zones).map { |item| new(name: item[:name], ensure: :present) }
  end

  def self.prefetch(resources)
    found = instances(PuppetX::WindowsDnsPolicy.zones(resources.keys) { |name| PuppetX::WindowsDnsPolicy.split_name(name).first })
    resources.each do |name, resource|
      provider = found.find { |instance| instance.name.casecmp(name).zero? }
      resource.provider = provider if provider
    end
  end

  def exists?
    @property_hash[:ensure] == :present
  end

  def create
    run('add-scope')
  end

  def destroy
    run('remove-scope')
  end

  def run(command)
    zone, scope = PuppetX::WindowsDnsPolicy.split_name(resource[:name])
    PuppetX::WindowsDnsPolicy.bridge(command, zone: zone, scope: scope)
  end
end
