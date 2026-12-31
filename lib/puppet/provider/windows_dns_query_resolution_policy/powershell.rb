require_relative '../../../puppet_x/windows_dns_policy'

Puppet::Type.type(:windows_dns_query_resolution_policy).provide(:powershell) do
  desc 'Manage query resolution policies with the DnsServer PowerShell module'
  confine 'os.family' => :windows
  mk_resource_methods

  def self.instances(filter = {})
    PuppetX::WindowsDnsPolicy.query('list-policies', filter).map do |item|
      hash = {
        name: item[:name],
        ensure: :present,
        action: item[:action].to_sym,
        condition: item[:condition].to_sym,
        enabled: item[:enabled].to_s.to_sym,
        processing_order: item[:processing_order],
        zone_scope: PuppetX::WindowsDnsPolicy.zone_scope(item[:zone_scope]),
      }
      PuppetX::WindowsDnsPolicy::CRITERIA.each_key do |criterion|
        hash[criterion] = PuppetX::WindowsDnsPolicy.criterion(item[criterion] || 'any', criterion)
      end
      new(hash)
    end
  end

  def self.prefetch(resources)
    zones = PuppetX::WindowsDnsPolicy.zones(resources.keys) { |name| PuppetX::WindowsDnsPolicy.split_name(name).first }
    found = instances(zones: zones, server: resources.keys.any? { |name| !name.include?('/') })
    resources.each do |name, resource|
      provider = found.find { |instance| instance.name.casecmp(name).zero? }
      resource.provider = provider if provider
    end
  end

  def exists?
    @property_hash[:ensure] == :present
  end

  def create
    PuppetX::WindowsDnsPolicy.bridge('add-policy', payload)
  end

  def destroy
    zone, policy = PuppetX::WindowsDnsPolicy.split_name(resource[:name])
    PuppetX::WindowsDnsPolicy.bridge('remove-policy', zone: zone, name: policy)
  end

  [:action, :condition, :enabled, :processing_order, :zone_scope, *PuppetX::WindowsDnsPolicy::CRITERIA.keys].each do |property|
    define_method(:"#{property}=") { |_value| (@changed ||= []) << property }
  end

  def flush
    return unless @changed
    PuppetX::WindowsDnsPolicy.bridge('update-policy', payload.merge(order_only: @changed == [:processing_order]))
  end

  def payload
    zone, policy = PuppetX::WindowsDnsPolicy.split_name(resource[:name])
    arguments = { Action: resource[:action].to_s.upcase, Condition: resource[:condition].to_s.upcase }
    # A policy that is recreated keeps its position unless told otherwise
    order = resource[:processing_order] || @property_hash[:processing_order]
    arguments[:ProcessingOrder] = order if order
    scopes = PuppetX::WindowsDnsPolicy.zone_scope(resource.should(:zone_scope))
    arguments[:ZoneScope] = scopes unless scopes.empty?
    PuppetX::WindowsDnsPolicy::CRITERIA.each do |property, parameter|
      criterion = PuppetX::WindowsDnsPolicy.criterion(resource.should(property), property)
      arguments[parameter] = criterion unless criterion == 'any'
    end
    { zone: zone, name: policy, enabled: resource[:enabled] == :true, scopes: resource.zone_scopes, arguments: arguments }
  end
end
