# windows_dns_policy

Manage [Windows DNS server policies](https://learn.microsoft.com/en-us/windows-server/networking/dns/deploy/dns-policies-overview)
with Puppet and Hiera: client subnets, zone scopes, their records, and query
resolution policies. It covers split-brain and location aware DNS, on writable
and read-only domain controllers.

## What goes where

| Object | Replicated by AD | Declare it on |
|---|---|---|
| Zone scopes and their records | yes | **one** writable DC |
| Client subnets | no | each server with policies |
| Query resolution policies | no | each server with policies |

An RODC only sees new zone scopes and policies after a restart of its DNS
service: set `restart_service: true` there.

## Usage

```puppet
include windows_dns_policy
```

Everything else is in Hiera. The hashes are deep merged across the levels, so a
node can add to the common data. To take something out for a node, prefix a value
of a list with `--` (`'--10.20.0.0/16'`), or set `ensure: absent` on an object.

On one writable domain controller:

```yaml
windows_dns_policy::zone_scopes:
  'contoso.com/vpn_scope':
    records:
      rodc01:
        data: '192.0.2.11'
      rodc02:
        data: '192.0.2.12'
```

Common to all the RODCs:

```yaml
windows_dns_policy::restart_service: true

windows_dns_policy::client_subnets:
  vpn_subnet:
    ipv4_subnet:
      - '10.10.0.0/16'
      - '10.20.0.0/16'

windows_dns_policy::query_resolution_policies:
  'contoso.com/vpn_policy':
    action: allow
    client_subnet: 'EQ,vpn_subnet'
    server_interface_ip: "EQ,%{facts.networking.ip}"
    zone_scope: 'vpn_scope,1'
```

`%{facts.networking.ip}` is the primary address of the node. If the DNS server
listens on another one, set `server_interface_ip` in the data of the node.

### Hiera keys

| Key | Default | |
|---|---|---|
| `zone_scopes` | `{}` | Keyed by `zone/scope`. `ensure`, `records` |
| `zone_scopes.*.records` | `{}` | Keyed by `name` (A record) or `name/type` (`A`, `AAAA`, `CNAME`). `data`, `ttl`, `ensure` |
| `client_subnets` | `{}` | Keyed by name. `ipv4_subnet`, `ipv6_subnet`, `ensure` |
| `query_resolution_policies` | `{}` | Keyed by `zone/policy`, or `policy` for a server level policy. See below |
| `restart_service` | `false` | Restart DNS when needed. For RODCs |
| `restart_min_uptime` | `14400` | Seconds between two restarts caused by a missing zone scope |

### Policy attributes

| Attribute | Default | |
|---|---|---|
| `action` | required | `allow`, `deny`, `ignore`. Server level policies cannot `allow` |
| `zone_scope` | none | `scope[,weight][;scope[,weight]...]` |
| `condition` | `and` | `and`, `or` |
| `processing_order` | not managed | The lowest is evaluated first |
| `enabled` | `true` | |
| `client_subnet`, `server_interface_ip`, `fqdn`, `qtype`, `transport_protocol`, `internet_protocol`, `time_of_day` | `any` | `EQ,value[,value...][;NE,value...]` |

## Examples

All of them are Hiera data for `include windows_dns_policy`, unless noted.

### RODCs listening on different addresses

Keep the policy in the common data, and override only the address in the data of
the node. The deep merge does the rest.

```yaml
# nodes/rodc02.contoso.com.yaml
windows_dns_policy::query_resolution_policies:
  'contoso.com/vpn_policy':
    server_interface_ip: 'EQ,192.0.2.12'
```

### Add or remove a network on one node

```yaml
# nodes/rodc02.contoso.com.yaml
windows_dns_policy::client_subnets:
  vpn_subnet:
    ipv4_subnet:
      - '10.30.0.0/16'      # added to the common list
      - '--10.20.0.0/16'    # removed from the common list
```

### Records: several values, IPv6, CNAME, TTL

```yaml
windows_dns_policy::zone_scopes:
  'contoso.com/vpn_scope':
    records:
      ldap:
        data: ['192.0.2.11', '192.0.2.12']
        ttl: 300
      ldap/AAAA:
        data: '2001:db8::11'
      login/CNAME:
        data: 'rodc01.contoso.com'
      '@':                    # contoso.com itself
        data: '192.0.2.11'
      old:
        ensure: absent
```

### Answer by location

Each site gets the addresses of its own scope. Other clients get the default
scope, meaning the normal content of the zone.

```yaml
windows_dns_policy::client_subnets:
  europe:
    ipv4_subnet: ['10.1.0.0/16']
    ipv6_subnet: ['2001:db8:1::/48']
  america:
    ipv4_subnet: ['10.2.0.0/16']

windows_dns_policy::query_resolution_policies:
  'contoso.com/europe':
    action: allow
    client_subnet: 'EQ,europe'
    zone_scope: 'europe_scope'
  'contoso.com/america':
    action: allow
    client_subnet: 'EQ,america'
    zone_scope: 'america_scope'
```

### Weighted load balancing

Three answers out of four come from `datacenter1`, for `www` only.

```yaml
windows_dns_policy::query_resolution_policies:
  'contoso.com/balance_www':
    action: allow
    fqdn: 'EQ,www.contoso.com'
    zone_scope: 'datacenter1,3;datacenter2,1'
```

### By time of day

Outside working hours, answer from another scope.

```yaml
windows_dns_policy::query_resolution_policies:
  'contoso.com/night':
    action: allow
    time_of_day: 'EQ,00:00-07:00,19:00-24:00'
    zone_scope: 'night_scope'
```

### Combine criteria, and order policies

The first matching policy wins. Here the VPN clients get the VPN scope, except
the guests, who are refused first.

```yaml
windows_dns_policy::query_resolution_policies:
  'contoso.com/refuse_guests':
    action: deny
    processing_order: 1
    client_subnet: 'EQ,guest_subnet'
  'contoso.com/vpn_policy':
    action: allow
    processing_order: 2
    client_subnet: 'EQ,vpn_subnet;NE,guest_subnet'
    qtype: 'EQ,A,AAAA'
    zone_scope: 'vpn_scope'
```

### Block a domain, or a type of query

Policies without a zone apply to the whole server. `ignore` does not answer at
all, `deny` answers with an error.

```yaml
windows_dns_policy::query_resolution_policies:
  block_malware:
    action: ignore
    fqdn: 'EQ,malware.example,*.malware.example'
  refuse_any:
    action: deny
    qtype: 'EQ,ANY'
```

### Disable, then remove

```yaml
windows_dns_policy::query_resolution_policies:
  'contoso.com/vpn_policy':
    action: allow
    client_subnet: 'EQ,vpn_subnet'
    zone_scope: 'vpn_scope'
    enabled: false
```

```yaml
windows_dns_policy::query_resolution_policies:
  'contoso.com/vpn_policy':
    ensure: absent
windows_dns_policy::client_subnets:
  vpn_subnet:
    ensure: absent
```

### Without Hiera

```puppet
windows_dns_client_subnet { 'vpn_subnet':
  ensure      => present,
  ipv4_subnet => ['10.10.0.0/16', '10.20.0.0/16'],
}

windows_dns_zone_scope { 'contoso.com/vpn_scope':
  ensure => present,
}

windows_dns_zone_scope_record { 'contoso.com/vpn_scope/rodc01/A':
  ensure => present,
  data   => '192.0.2.11',
}

windows_dns_query_resolution_policy { 'contoso.com/vpn_policy':
  ensure        => present,
  action        => 'allow',
  client_subnet => 'EQ,vpn_subnet',
  zone_scope    => 'vpn_scope',
}
```

The subnet and the scope are applied before the policy that uses them.

## Behaviour to know about

* Lists are authoritative: a network, record value or criterion that is not
  declared is removed from the object.
* Removing a key from Hiera does not remove the object from the server. Set
  `ensure: absent`, or purge (this removes **every** unmanaged policy):

  ```puppet
  resources { 'windows_dns_query_resolution_policy':
    purge => true,
  }
  ```

  Purging compares names exactly: use the same case as the server.
* Changing a policy, other than its position, removes and recreates it, because
  `Set-DnsServerQueryResolutionPolicy` cannot change everything. For a short
  time queries get the default answer. The previous policy is restored if the
  new one is refused.
* With `restart_service`, a zone scope that is used by a policy but not loaded
  causes a restart before the policies are applied. If it is still missing
  (not replicated yet, or misspelled) the policy fails with an explicit error,
  and the next restart waits for `restart_min_uptime`.

* `time_of_day` works in quarters of an hour, and a range cannot cross midnight:
  use `EQ,22:00-24:00,00:00-02:00`.

## Types

The class is a thin layer over native types, usable on their own:
`windows_dns_client_subnet`, `windows_dns_zone_scope`,
`windows_dns_zone_scope_record`, `windows_dns_query_resolution_policy` and
`windows_dns_reload`. To see the current state of a server:

```shell
puppet resource windows_dns_query_resolution_policy
```

## Limitations

* Windows Server 2016 or later, with the `DnsServer` PowerShell module.
* Zones are not created by this module.
* Recursion scopes and policies, and zone transfer policies, are not managed.

## Development

```shell
bundle install
bundle exec rspec spec/classes spec/unit
```

`spec/acceptance/acceptance.ps1` runs against a real DNS server, with a file
backed zone. The CI runs it on Windows Server 2022 and 2025. It is destructive:
only run it on a disposable machine. Active Directory replication and RODCs are
not covered by the CI.
