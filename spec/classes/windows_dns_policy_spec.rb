require 'spec_helper'

describe 'windows_dns_policy' do
  let(:facts) { { 'os' => { 'family' => 'windows' }, 'networking' => { 'ip' => '10.0.0.1' } } }
  let(:policies) do
    { 'contoso.com/vpn_policy' => {
      'action' => 'allow', 'client_subnet' => 'EQ,vpn_subnet',
      'server_interface_ip' => 'EQ,10.0.0.1', 'zone_scope' => 'vpn_scope,1'
    } }
  end

  context 'without parameters' do
    it { is_expected.to compile.with_all_deps }
    it { is_expected.to have_windows_dns_query_resolution_policy_resource_count(0) }
    it { is_expected.to have_windows_dns_reload_resource_count(0) }
  end

  context 'on a writable domain controller' do
    let(:params) do
      { zone_scopes: {
        'contoso.com/vpn_scope' => { 'records' => { 'rodc01' => { 'data' => ['10.0.0.1', '10.0.0.2'] },
                                                         'www/CNAME' => { 'data' => 'rodc01.contoso.com.' } } },
        'contoso.com/old' => { 'ensure' => 'absent', 'records' => { 'x' => { 'data' => '10.0.0.1' } } },
      } }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_windows_dns_zone_scope('contoso.com/old').with_ensure('absent') }
    it { is_expected.to have_windows_dns_zone_scope_record_resource_count(2) }
    it { is_expected.to contain_windows_dns_zone_scope_record('contoso.com/vpn_scope/www/CNAME') }

    it {
      is_expected.to contain_windows_dns_zone_scope_record('contoso.com/vpn_scope/rodc01/A')
        .with_data(['10.0.0.1', '10.0.0.2'])
    }
  end

  context 'when everything is removed' do
    let(:params) do
      { restart_service: true, zone_scopes: { 'contoso.com/vpn_scope' => { 'ensure' => 'absent' } },
        client_subnets: { 'vpn_subnet' => { 'ensure' => 'absent' } },
        query_resolution_policies: { 'contoso.com/vpn_policy' => { 'ensure' => 'absent' } } }
    end

    it { is_expected.to compile.with_all_deps }
  end

  context 'on a read-only domain controller' do
    let(:params) do
      { restart_service: true, query_resolution_policies: policies,
        client_subnets: { 'vpn_subnet' => { 'ipv4_subnet' => ['10.10.0.0/16'] } } }
    end

    it { is_expected.to compile.with_all_deps }

    it {
      is_expected.to contain_windows_dns_query_resolution_policy('contoso.com/vpn_policy')
        .that_requires('Windows_dns_reload[windows_dns_policy zone scopes]')
        .that_notifies('Windows_dns_reload[windows_dns_policy policies]')
    }

    it {
      is_expected.to contain_windows_dns_client_subnet('vpn_subnet')
        .that_notifies('Windows_dns_reload[windows_dns_policy policies]')
    }
  end
end
