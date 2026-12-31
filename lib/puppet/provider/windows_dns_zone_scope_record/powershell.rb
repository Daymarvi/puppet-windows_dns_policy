require_relative '../../../puppet_x/windows_dns_policy'

Puppet::Type.type(:windows_dns_zone_scope_record).provide(:powershell) do
  desc 'Manage the records of zone scopes with the DnsServer PowerShell module'
  confine 'os.family' => :windows
  mk_resource_methods

  def self.instances(zones = nil)
    PuppetX::WindowsDnsPolicy.query('list-records', zones: zones).map do |item|
      type = item[:name].split('/').last
      data = Array(item[:data]).map { |value| PuppetX::WindowsDnsPolicy.record_data(value, type) }
      new(name: item[:name], ensure: :present, data: data, ttl: item[:ttl])
    end
  end

  def self.prefetch(resources)
    found = instances(PuppetX::WindowsDnsPolicy.zones(resources.keys) { |name| PuppetX::WindowsDnsPolicy.split_record(name).first })
    resources.each do |name, resource|
      provider = found.find { |instance| instance.name.casecmp(name).zero? }
      resource.provider = provider if provider
    end
  end

  def exists?
    @property_hash[:ensure] == :present
  end

  def create
    write(resource.should(:data))
  end

  def destroy
    write([])
  end

  def data=(_value)
    @changed = true
  end

  def ttl=(_value)
    @changed = true
  end

  def flush
    write(resource.should(:data)) if @changed
  end

  def write(data)
    zone, scope, record, type = PuppetX::WindowsDnsPolicy.split_record(resource[:name])
    PuppetX::WindowsDnsPolicy.bridge('set-record', zone: zone, scope: scope, record: record, type: type,
                                                   data: data.uniq, ttl: resource[:ttl])
  end
end
