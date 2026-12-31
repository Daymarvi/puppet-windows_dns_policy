# @summary Manage DNS server policies, and the objects they use, from Hiera
#
# Nothing is managed by default. The three hashes are merged across the Hiera
# levels.
#
# @param zone_scopes
#   Zone scopes, keyed by `zone/scope`. Each value may have `ensure` and
#   `records`: a hash keyed by `name` (an A record) or `name/type`, whose values
#   are the attributes of `windows_dns_zone_scope_record`.
#   With Active Directory integrated zones, set it on one writable domain
#   controller only: scopes and their records are replicated.
#
# @param client_subnets
#   Client subnets, keyed by name. Values are the attributes of
#   `windows_dns_client_subnet`.
#
# @param query_resolution_policies
#   Policies, keyed by `zone/policy`, or `policy` for a server level policy.
#   Values are the attributes of `windows_dns_query_resolution_policy`.
#
# @param restart_service
#   Restart the DNS service when a policy or a client subnet changes, or when a
#   zone scope used by a policy is not loaded. Required on read-only domain
#   controllers, useless on writable ones.
#
# @param restart_min_uptime
#   Do not restart the service for a missing zone scope if it started less than
#   this number of seconds ago.
#
# @example On the RODCs
#   class { 'windows_dns_policy':
#     restart_service           => true,
#     client_subnets            => { 'vpn_subnet' => { 'ipv4_subnet' => ['10.10.0.0/16'] } },
#     query_resolution_policies => {
#       'contoso.com/vpn_policy' => {
#         'action'              => 'allow',
#         'client_subnet'       => 'EQ,vpn_subnet',
#         'server_interface_ip' => "EQ,${facts['networking']['ip']}",
#         'zone_scope'          => 'vpn_scope,1',
#       },
#     },
#   }
class windows_dns_policy (
  Hash[Pattern[/\A.+\/[^\/]+\z/], Hash] $zone_scopes               = {},
  Hash[String[1], Hash]                 $client_subnets            = {},
  Hash[String[1], Hash]                 $query_resolution_policies = {},
  Boolean                               $restart_service           = false,
  Integer[0]                            $restart_min_uptime        = 14400,
) {
  $zone_scopes.each |$scope, $attributes| {
    windows_dns_zone_scope { $scope:
      * => $attributes - 'records',
    }

    # The records of a removed scope are removed with it
    if $attributes['ensure'] != 'absent' {
      $attributes.get('records', {}).each |$record, $record_attributes| {
        $record_name = $record ? {
          /\//    => $record,
          default => "${record}/A",
        }
        windows_dns_zone_scope_record { "${scope}/${record_name}":
          * => $record_attributes,
        }
      }
    }
  }

  $client_subnets.each |$subnet, $attributes| {
    windows_dns_client_subnet { $subnet:
      * => $attributes,
    }
  }

  $query_resolution_policies.each |$policy, $attributes| {
    windows_dns_query_resolution_policy { $policy:
      * => $attributes,
    }
  }

  if $restart_service {
    # Before the policies: load the zone scopes they use
    windows_dns_reload { 'windows_dns_policy zone scopes':
      load_zone_scopes => true,
      min_uptime       => $restart_min_uptime,
    }

    # After them: load the policies
    windows_dns_reload { 'windows_dns_policy policies': }

    # A removed scope is removed after the policies
    Windows_dns_zone_scope <| ensure != absent |>
    -> Windows_dns_reload['windows_dns_policy zone scopes']
    -> Windows_dns_query_resolution_policy <| |>
    ~> Windows_dns_reload['windows_dns_policy policies']

    Windows_dns_client_subnet <| |>
    ~> Windows_dns_reload['windows_dns_policy policies']
  }
}
