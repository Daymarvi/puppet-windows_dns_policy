require 'ipaddr'
require 'json'

# Helpers shared by the windows_dns_* types and providers
module PuppetX; end unless defined?(PuppetX)

# Value normalisation, and calls to the PowerShell bridge
module PuppetX::WindowsDnsPolicy
  # lib/ is copied as a whole by pluginsync, so this relative path is valid with
  # an agent, `puppet apply` and `puppet resource`.
  BRIDGE = File.expand_path('../ps/windows_dns_policy/ps-bridge.ps1', __dir__)

  # Property name => parameter of Add-DnsServerQueryResolutionPolicy
  CRITERIA = {
    client_subnet: 'ClientSubnet',
    server_interface_ip: 'ServerInterfaceIP',
    fqdn: 'Fqdn',
    qtype: 'QType',
    transport_protocol: 'TransportProtocol',
    internet_protocol: 'InternetProtocol',
    time_of_day: 'TimeOfDay',
  }.freeze

  # Property name => address family
  SUBNETS = { ipv4_subnet: :ipv4, ipv6_subnet: :ipv6 }.freeze

  def self.bridge(command, payload = {})
    Puppet.debug("windows_dns_policy: #{command} #{payload}")
    cmd = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', BRIDGE,
           command, [JSON.generate(payload)].pack('m0')]
    out = Puppet::Util::Execution.execute(cmd, failonfail: false, combine: true)
    raise Puppet::Error, "windows_dns_policy: #{command} failed: #{out.to_s.strip}" unless out.exitstatus.zero?
    out.to_s
  end

  # Run a bridge command that returns a list of objects
  def self.query(command, payload = {})
    JSON.parse(bridge(command, payload)).map { |item| item.transform_keys(&:to_sym) }
  end

  # 'zone/name' => ['zone', 'name'], 'name' => [nil, 'name']
  # Split on the last slash: classless reverse zones may contain one.
  def self.split_name(name)
    zone, slash, short = name.rpartition('/')
    slash.empty? ? [nil, name] : [zone, short]
  end

  # 'zone/scope/record/type' => ['zone', 'scope', 'record', 'type']
  def self.split_record(name)
    parts = name.split('/')
    [parts[0..-4].join('/'), *parts[-3..-1]]
  end

  # Policies of the catalog to apply before removing an object: all of them but
  # the ones that still use it, which the block selects.
  def self.policies_before_removal(resource)
    return [] unless resource[:ensure] == :absent && resource.catalog
    policies = resource.catalog.resources.select do |res|
      res.is_a?(Puppet::Type) && res.class.name == :windows_dns_query_resolution_policy
    end
    policies.reject { |policy| policy[:ensure] == :present && yield(policy) }.map { |policy| policy[:name] }
  end

  # Names of the zones used by some resources, for a targeted prefetch
  def self.zones(names)
    names.map { |name| yield(name) }.compact.uniq(&:downcase)
  end

  # The server rewrites some values: names are absolute, and ANY is named ALL
  def self.criterion_value(value, property)
    case property
    when :fqdn then (value == '.') ? value : value.chomp('.')
    when :qtype then value.casecmp('all').zero? ? 'ANY' : value
    when :time_of_day
      # It also rounds the times, which would cause a change at every run
      unless %r{\A\d\d:(00|15|30|45)-\d\d:(00|15|30|45)\z}.match?(value)
        raise ArgumentError, "Invalid time range '#{value}'. Expected 'HH:MM-HH:MM', in quarters of an hour"
      end
      value
    else value
    end
  end

  # Normal form of a criterion: 'eq, b,a ; NE,c' => 'EQ,a,b;NE,c'
  def self.criterion(value, property = nil)
    text = Array(value).join(';')
    return 'any' if text.casecmp('any').zero?

    groups = {}
    operator = nil
    text.split(%r{[,;]}).map(&:strip).reject(&:empty?).each do |token|
      if %r{\A(eq|ne)\z}i.match?(token)
        operator = token.upcase
        groups[operator] ||= []
      elsif operator
        groups[operator] << criterion_value(token, property)
      else
        raise ArgumentError, "Invalid criterion '#{text}'. Expected 'EQ,value[,value...][;NE,value...]' or 'any'"
      end
    end
    if groups.empty? || groups.value?([])
      raise ArgumentError, "Invalid criterion '#{text}'. Expected 'EQ,value[,value...][;NE,value...]' or 'any'"
    end
    groups.sort.map { |op, values| [op, *values.uniq(&:downcase).sort_by(&:downcase)].join(',') }.join(';')
  end

  # Normal form of weighted scopes: 'b,3; a' => 'a,1;b,3'
  def self.zone_scope(value)
    scopes = Array(value).join(';').split(';').map(&:strip).reject(&:empty?).map do |item|
      name, weight, extra = item.split(',').map(&:strip)
      weight ||= '1'
      if name.to_s.empty? || extra || !%r{\A\d+\z}.match?(weight)
        raise ArgumentError, "Invalid zone scope '#{item}'. Expected 'scope[,weight][;scope[,weight]...]'"
      end
      "#{name},#{weight.to_i}"
    end
    scopes.sort_by(&:downcase).join(';')
  end

  def self.scope_names(value)
    zone_scope(value).split(';').map { |item| item.split(',').first }
  end

  # Normal form of a subnet: '10.1.2.3/8' => '10.0.0.0/8'
  def self.subnet(value, family)
    address, prefix, extra = value.to_s.split('/')
    ip = IPAddr.new(address.to_s)
    valid = (family == :ipv4) ? ip.ipv4? : ip.ipv6?
    max = (family == :ipv4) ? 32 : 128
    raise ArgumentError, 'bad prefix or family' unless valid && !extra && %r{\A\d+\z}.match?(prefix.to_s) && prefix.to_i <= max
    "#{ip.mask(prefix.to_i)}/#{prefix.to_i}"
  rescue ArgumentError
    raise ArgumentError, "Invalid #{family} subnet '#{value}'. Expected CIDR notation"
  end

  # Normal form of the data of a record
  def self.record_data(value, type)
    return value.to_s.downcase.chomp('.') if type == 'CNAME'
    ip = IPAddr.new(value.to_s)
    raise ArgumentError unless !value.to_s.include?('/') && ((type == 'A') ? ip.ipv4? : ip.ipv6?)
    ip.to_s
  rescue ArgumentError
    raise ArgumentError, "Invalid #{type} record data '#{value}'"
  end
end
