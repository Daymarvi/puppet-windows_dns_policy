require 'spec_helper'
require 'puppet'
require 'puppet_x/windows_dns_policy'

describe PuppetX::WindowsDnsPolicy do
  it 'normalises criteria' do
    expect(described_class.criterion('eq, b,a ; NE,c')).to eq('EQ,a,b;NE,c')
    expect(described_class.criterion('EQ,b,NE,c')).to eq('EQ,b;NE,c')
    expect(described_class.criterion(['EQ,b', 'EQ,a'])).to eq('EQ,a,b')
    expect(described_class.criterion('any')).to eq('any')
  end

  it 'ignores what the server rewrites in criteria' do
    expect(described_class.criterion('EQ,*.contoso.com.;NE,.', :fqdn)).to eq('EQ,*.contoso.com;NE,.')
    expect(described_class.criterion('EQ,ALL', :qtype)).to eq('EQ,ANY')
  end

  it 'refuses times the server would round' do
    expect(described_class.criterion('EQ,22:15-24:00', :time_of_day)).to eq('EQ,22:15-24:00')
    expect { described_class.criterion('EQ,10:07-12:00', :time_of_day) }.to raise_error(ArgumentError, %r{quarters})
  end

  ['', 'vpn_subnet', 'EQ', 'EQ,a;NE'].each do |value|
    it "rejects the criterion '#{value}'" do
      expect { described_class.criterion(value) }.to raise_error(ArgumentError, %r{Invalid criterion})
    end
  end

  it 'normalises zone scopes' do
    expect(described_class.zone_scope('b,3; a')).to eq('a,1;b,3')
    expect(described_class.zone_scope('')).to eq('')
    expect { described_class.zone_scope('a,b') }.to raise_error(ArgumentError)
  end

  it 'normalises and validates subnets' do
    expect(described_class.subnet('10.1.2.3/8', :ipv4)).to eq('10.0.0.0/8')
    expect(described_class.subnet('2001:DB8::1/32', :ipv6)).to eq('2001:db8::/32')
    ['10.0.0.1', '10.0.0.0/33', '2001:db8::/32', 'x/8'].each do |value|
      expect { described_class.subnet(value, :ipv4) }.to raise_error(ArgumentError, %r{Invalid ipv4 subnet})
    end
  end

  it 'splits names' do
    expect(described_class.split_name('contoso.com/p')).to eq(['contoso.com', 'p'])
    expect(described_class.split_name('p')).to eq([nil, 'p'])
    expect(described_class.split_record('0/25.2.0.192.in-addr.arpa/s/www/A')).to eq(['0/25.2.0.192.in-addr.arpa', 's', 'www', 'A'])
  end
end

describe 'types and providers' do
  let(:calls) { [] }
  let(:catalog) { Puppet::Resource::Catalog.new }

  # Record the bridge calls, and answer the queries with `state`
  def stub_bridge(state = {})
    allow(PuppetX::WindowsDnsPolicy).to receive(:bridge) do |command, payload = {}|
      calls << [command, payload]
      JSON.generate(state.fetch(command, []))
    end
  end

  def build(type, params)
    klass = Puppet::Type.type(type)
    resource = klass.new(params.merge(provider: :powershell))
    klass.provider(:powershell).prefetch(resource[:name] => resource) if klass.provider(:powershell).respond_to?(:prefetch)
    resource
  end

  # Apply one resource the way Puppet does, and return the changed properties
  def converge(resource)
    is = resource.retrieve
    if is[resource.property(:ensure)] != resource[:ensure]
      resource.property(:ensure).sync
      changed = [:ensure]
    else
      changed = resource.properties.reject { |prop| prop.name == :ensure || prop.safe_insync?(is[prop]) }
      changed.each(&:sync)
      changed = changed.map(&:name)
    end
    resource.flush if resource.respond_to?(:flush)
    changed
  end

  before(:each) do
    [:windows_dns_client_subnet, :windows_dns_zone_scope, :windows_dns_zone_scope_record,
     :windows_dns_query_resolution_policy, :windows_dns_reload].each do |type|
      allow(Puppet::Type.type(type).provider(:powershell)).to receive(:suitable?).and_return(true)
    end
  end

  describe 'windows_dns_client_subnet' do
    let(:state) { { 'list-subnets' => [{ name: 'VPN_subnet', ipv4_subnet: ['10.1.0.5/16', '10.2.0.0/16'], ipv6_subnet: [] }] } }

    it 'is idempotent whatever the order and the host bits' do
      stub_bridge(state)
      resource = build(:windows_dns_client_subnet, name: 'vpn_subnet', ipv4_subnet: ['10.2.0.0/16', '10.1.0.0/16'])
      expect(converge(resource)).to eq([])
    end

    it 'adds and removes only the differences' do
      stub_bridge(state)
      resource = build(:windows_dns_client_subnet, name: 'vpn_subnet', ipv4_subnet: ['10.2.0.0/16', '10.3.0.0/16'])
      expect(converge(resource)).to eq([:ipv4_subnet])
      expect(calls.last).to eq(['update-subnet', { name: 'vpn_subnet', add_ipv4_subnet: ['10.3.0.0/16'], remove_ipv4_subnet: ['10.1.0.5/16'] }])
    end

    it 'requires a subnet' do
      expect { build(:windows_dns_client_subnet, name: 'x') }.to raise_error(Puppet::Error, %r{is required})
    end
  end

  describe 'windows_dns_zone_scope_record' do
    let(:name) { 'contoso.com/vpn/rodc01/A' }

    it 'creates a record with several values' do
      stub_bridge
      expect(converge(build(:windows_dns_zone_scope_record, name: name, data: ['10.0.0.1', '10.0.0.2']))).to eq([:ensure])
      expect(calls.last).to eq(['set-record', { zone: 'contoso.com', scope: 'vpn', record: 'rodc01', type: 'A',
                                                data: ['10.0.0.1', '10.0.0.2'], ttl: nil }])
    end

    it 'is idempotent' do
      stub_bridge('list-records' => [{ name: name, data: ['10.0.0.2', '10.0.0.1'], ttl: 3600 }])
      expect(converge(build(:windows_dns_zone_scope_record, name: name, data: ['10.0.0.1', '10.0.0.2']))).to eq([])
    end

    it 'validates the data against the type' do
      expect { build(:windows_dns_zone_scope_record, name: name, data: '2001:db8::1') }.to raise_error(Puppet::Error, %r{Invalid A record})
    end
  end

  describe 'windows_dns_query_resolution_policy' do
    let(:name) { 'contoso.com/vpn_policy' }
    let(:params) { { name: name, action: 'allow', client_subnet: 'EQ,vpn_subnet', server_interface_ip: 'EQ,10.0.0.1', zone_scope: 'vpn_scope' } }
    let(:current) do
      { name: name, action: 'allow', condition: 'and', processing_order: 2, enabled: true, zone_scope: 'vpn_scope,1',
        client_subnet: 'EQ,vpn_subnet', server_interface_ip: 'EQ,10.0.0.1' }
    end

    it 'creates the policy' do
      stub_bridge
      expect(converge(build(:windows_dns_query_resolution_policy, params))).to eq([:ensure])
      expect(calls.last).to eq(['add-policy', { zone: 'contoso.com', name: 'vpn_policy', enabled: true, scopes: ['vpn_scope'],
                                                arguments: { Action: 'ALLOW', Condition: 'AND', ZoneScope: 'vpn_scope,1',
                                                             'ClientSubnet' => 'EQ,vpn_subnet', 'ServerInterfaceIP' => 'EQ,10.0.0.1' } }])
    end

    it 'is idempotent' do
      stub_bridge('list-policies' => [current])
      expect(converge(build(:windows_dns_query_resolution_policy, params))).to eq([])
    end

    it 'removes undeclared criteria and keeps the position' do
      stub_bridge('list-policies' => [current.merge(fqdn: 'EQ,*.contoso.com')])
      expect(converge(build(:windows_dns_query_resolution_policy, params))).to eq([:fqdn])
      command, payload = calls.last
      expect(command).to eq('update-policy')
      expect(payload[:order_only]).to be(false)
      expect(payload[:arguments]).to include(ProcessingOrder: 2)
      expect(payload[:arguments].keys.map(&:to_s)).not_to include('Fqdn')
    end

    it 'changes the position in place' do
      stub_bridge('list-policies' => [current])
      expect(converge(build(:windows_dns_query_resolution_policy, params.merge(processing_order: 1)))).to eq([:processing_order])
      expect(calls.last.last).to include(order_only: true)
    end

    it 'can be listed' do
      stub_bridge('list-policies' => [current])
      type = Puppet::Type.type(:windows_dns_query_resolution_policy)
      instance = type.provider(:powershell).instances.first
      expect { type.new(name: name, provider: instance) }.not_to raise_error
    end

    it 'is applied before the removal of the objects it used' do
      stub_bridge
      subnet = Puppet::Type.type(:windows_dns_client_subnet).new(name: 'vpn_subnet', ensure: :absent)
      scope = Puppet::Type.type(:windows_dns_zone_scope).new(name: 'contoso.com/vpn_scope', ensure: :absent)
      policy = build(:windows_dns_query_resolution_policy, name: name, ensure: :absent)
      catalog.add_resource(subnet, scope, policy)
      [subnet, scope].each { |res| expect(res.autorequire.map { |edge| edge.source.ref }).to eq([policy.ref]) }
      expect(policy.autorequire).to be_empty
    end

    it 'refuses allow at the server level' do
      expect { build(:windows_dns_query_resolution_policy, name: 'p', action: 'allow') }.to raise_error(Puppet::Error, %r{only deny or ignore})
    end

    it 'requires the objects it uses' do
      stub_bridge
      subnet = Puppet::Type.type(:windows_dns_client_subnet).new(name: 'vpn_subnet', ipv4_subnet: '10.0.0.0/8')
      scope = Puppet::Type.type(:windows_dns_zone_scope).new(name: 'contoso.com/vpn_scope')
      policy = build(:windows_dns_query_resolution_policy, params)
      catalog.add_resource(subnet, scope, policy)
      expect(policy.autorequire.map { |edge| edge.source.ref }).to contain_exactly(subnet.ref, scope.ref)
    end
  end

  describe 'windows_dns_reload' do
    def reload(state)
      stub_bridge('service-state' => [state])
      resource = build(:windows_dns_reload, name: 'x', load_zone_scopes: true)
      policy = Puppet::Type.type(:windows_dns_query_resolution_policy).new(name: 'contoso.com/p', action: 'allow', zone_scope: 'vpn')
      catalog.add_resource(resource, policy)
      converge(resource)
    end

    # This type is not ensurable
    def converge(resource)
      prop = resource.property(:zone_scopes_loaded)
      return [] if prop.safe_insync?(prop.retrieve)
      prop.sync
      [prop.name]
    end

    it 'restarts when a scope is missing' do
      expect(reload(missing: ['contoso.com/vpn'], uptime: 99_999)).to eq([:zone_scopes_loaded])
      expect(calls.last).to eq(['restart-service', { scopes: [{ zone: 'contoso.com', scope: 'vpn' }] }])
    end

    it 'does nothing when the scopes are loaded' do
      expect(reload(missing: [], uptime: 99_999)).to eq([])
    end

    it 'does not restart in a loop' do
      expect(reload(missing: ['contoso.com/vpn'], uptime: 60)).to eq([])
    end
  end
end
