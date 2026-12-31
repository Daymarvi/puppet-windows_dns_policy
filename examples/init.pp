# The same as examples/hiera, without Hiera and on a single server
class { 'windows_dns_policy':
  zone_scopes               => {
    'contoso.com/vpn_scope' => {
      'records' => { 'rodc01' => { 'data' => '192.0.2.11' } },
    },
  },
  client_subnets            => {
    'vpn_subnet' => { 'ipv4_subnet' => ['10.10.0.0/16', '10.20.0.0/16'] },
  },
  query_resolution_policies => {
    'contoso.com/vpn_policy' => {
      'action'        => 'allow',
      'client_subnet' => 'EQ,vpn_subnet',
      'zone_scope'    => 'vpn_scope,1',
    },
  },
}
