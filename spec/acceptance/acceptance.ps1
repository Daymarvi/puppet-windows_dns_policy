# End to end test on a real Windows DNS server. DESTRUCTIVE: run it on a
# disposable machine only. It installs the DNS role and creates a zone.
$ErrorActionPreference = 'Stop'
$zone = 'contoso.com'
$work = Join-Path ([IO.Path]::GetTempPath()) 'windows_dns_policy'
$modules = Join-Path $work 'modules'
$failures = 0

function Assert-Equal($Expected, $Actual, $Text) {
    if ("$Expected" -eq "$Actual") { Write-Host "  ok    $Text" }
    else { Write-Host "  FAIL  $Text - expected '$Expected', got '$Actual'"; $script:failures++ }
}

# Windows PowerShell turns the stderr of a program into errors: read it as text
function Invoke-Native([scriptblock] $Block) {
    $ErrorActionPreference = 'Continue'
    (& $Block 2>&1 | ForEach-Object { "$_" }) -join "`n"
}

# Apply the class with some Hiera data. Exit codes: 0 no change, 2 changes, 4 and 6 failures
function Invoke-Puppet($Data, $Expected, $Text) {
    Write-Host "== $Text"
    Set-Content -Path (Join-Path $work 'data.yaml') -Value $Data
    $script:output = Invoke-Native { puppet apply --modulepath $modules --hiera_config (Join-Path $work 'hiera.yaml') --detailed-exitcodes --color=false -e 'include windows_dns_policy' }
    $code = $LASTEXITCODE
    Write-Host $script:output
    Assert-Equal $Expected $code "$Text (exit code)"
}

function Resolve-A($Name) {
    Clear-DnsClientCache
    (Resolve-DnsName -Name "$Name.$zone" -Type A -Server 127.0.0.1 -DnsOnly | Sort-Object IPAddress).IPAddress -join ','
}

Install-WindowsFeature DNS -IncludeManagementTools | Out-Null
Import-Module DnsServer
Add-DnsServerPrimaryZone -Name $zone -ZoneFile "$zone.dns"
Add-DnsServerResourceRecord -ZoneName $zone -A -Name rodc01 -IPv4Address 198.51.100.1

New-Item -ItemType Directory -Force -Path (Join-Path $modules 'windows_dns_policy') | Out-Null
$root = Resolve-Path (Join-Path $PSScriptRoot '../..')
foreach ($item in 'lib', 'manifests', 'data', 'hiera.yaml', 'metadata.json') {
    Copy-Item -Recurse -Path (Join-Path $root $item) -Destination (Join-Path $modules 'windows_dns_policy')
}
Set-Content -Path (Join-Path $work 'hiera.yaml') -Value @"
version: 5
hierarchy:
  - name: data
    datadir: .
    path: data.yaml
"@

$scopes = @"
windows_dns_policy::zone_scopes:
  '$zone/vpn_scope':
    records:
      rodc01: { data: ['192.0.2.11', '192.0.2.12'] }
      ldap: { data: '192.0.2.13', ttl: 300 }
      rodc01/AAAA: { data: '2001:DB8::11' }
      login/CNAME: { data: 'rodc01.$zone.' }
"@
$subnets = @"
windows_dns_policy::client_subnets:
  vpn_subnet: { ipv4_subnet: ['127.0.0.0/8', '10.10.0.0/16'], ipv6_subnet: ['2001:db8:1::/48'] }
"@
$policy = @"
windows_dns_policy::query_resolution_policies:
  '$zone/vpn_policy':
    action: allow
    client_subnet: 'EQ,vpn_subnet'
    server_interface_ip: 'EQ,127.0.0.1'
    zone_scope: 'vpn_scope,1'
"@
# Every criterion, to check how each one is read back
$extra = @"
    fqdn: 'EQ,*.$zone;NE,no.$zone'
    qtype: 'EQ,A,AAAA'
    transport_protocol: 'EQ,UDP,TCP'
    internet_protocol: 'EQ,IPv4'
    time_of_day: 'EQ,00:00-12:15,12:15-24:00'
  '$zone/second': { action: deny, fqdn: 'EQ,denied.$zone', enabled: false }
  server_policy: { action: ignore, qtype: 'EQ,ANY', fqdn: 'EQ,*.blocked.example' }
"@

Assert-Equal '198.51.100.1' (Resolve-A rodc01) 'default scope answers without a policy'

Invoke-Puppet "$scopes`n$subnets`n$policy" 2 'create'
Assert-Equal '192.0.2.11,192.0.2.12' (Resolve-A rodc01) 'the policy answers from the scope'
Invoke-Puppet "$scopes`n$subnets`n$policy" 0 'create is idempotent'

Invoke-Puppet "$scopes`n$subnets`n$policy`n$extra" 2 'all the criteria'
Invoke-Puppet "$scopes`n$subnets`n$policy`n$extra" 0 'all the criteria are idempotent'
(Get-DnsServerQueryResolutionPolicy -ZoneName $zone -Name vpn_policy).Criteria | Format-Table CriteriaType, Criteria | Out-String | Write-Host

Invoke-Puppet "$scopes`n$subnets`n$policy" 2 'remove the criteria'
Assert-Equal 'ClientSubnet,ServerInterfaceIP' ((Get-DnsServerQueryResolutionPolicy -ZoneName $zone -Name vpn_policy).Criteria.CriteriaType -join ',') 'only the declared criteria are left'

$order = $policy + "`n    processing_order: 2"
Invoke-Puppet "$scopes`n$subnets`n$order" 2 'change the position'
Invoke-Puppet "$scopes`n$subnets`n$order" 0 'the position is idempotent'

$changedScopes = $scopes.Replace("'192.0.2.12'", "'192.0.2.99'").Replace('ttl: 300', 'ttl: 600')
$changedSubnets = $subnets.Replace('10.10.0.0/16', '10.99.0.0/16')
Invoke-Puppet "$changedScopes`n$changedSubnets`n$policy" 2 'change records and subnets'
Assert-Equal '192.0.2.11,192.0.2.99' (Resolve-A rodc01) 'the records changed'
Invoke-Puppet "$changedScopes`n$changedSubnets`n$policy" 0 'the changes are idempotent'

Write-Host '== puppet resource'
$listed = Invoke-Native { puppet resource windows_dns_query_resolution_policy --modulepath $modules --color=false }
Write-Host $listed
Assert-Equal $true ($listed -match "windows_dns_query_resolution_policy \{ '$([regex]::Escape($zone))/vpn_policy'") 'puppet resource lists the policy'

foreach ($type in 'client_subnet', 'zone_scope', 'zone_scope_record') {
    $listed = Invoke-Native { puppet resource "windows_dns_$type" --modulepath $modules --color=false }
    Write-Host $listed
    Assert-Equal $true ($listed -match "windows_dns_$type \{ '") "puppet resource lists windows_dns_$type"
}

# RODC behaviour: a missing scope restarts the service once, then fails clearly
$before = (Get-Process -Name dns).Id
$missing = $policy.Replace('vpn_scope,1', 'nowhere,1')
Invoke-Puppet "windows_dns_policy::restart_service: true`nwindows_dns_policy::restart_min_uptime: 0`n$changedSubnets`n$missing" 6 'missing scope'
Assert-Equal $true ($script:output -match "zone scope 'nowhere' is not loaded") 'the error is explicit'
Assert-Equal $true ((Get-Process -Name dns).Id -ne $before) 'the service was restarted'
Assert-Equal '192.0.2.11,192.0.2.99' (Resolve-A rodc01) 'the previous policy still works'

$before = (Get-Process -Name dns).Id
Invoke-Puppet "windows_dns_policy::restart_service: true`n$changedSubnets`n$missing" 6 'missing scope after a recent restart'
Assert-Equal $before (Get-Process -Name dns).Id 'the service was not restarted again'

$order = $policy.Replace('action: allow', 'action: deny').Replace("    zone_scope: 'vpn_scope,1'", '')
Invoke-Puppet "windows_dns_policy::restart_service: true`n$changedSubnets`n$order" 2 'policy change with restart_service'
Assert-Equal $true ((Get-Process -Name dns).Id -ne $before) 'the service was restarted by the change'
Invoke-Puppet "windows_dns_policy::restart_service: true`n$changedSubnets`n$order" 0 'no restart without a change'

Invoke-Puppet "$changedScopes`n$changedSubnets`n$policy" 2 'use the scope and the subnet again'
$absent = @"
windows_dns_policy::restart_service: true
windows_dns_policy::zone_scopes: { '$zone/vpn_scope': { ensure: absent } }
windows_dns_policy::client_subnets: { vpn_subnet: { ensure: absent } }
windows_dns_policy::query_resolution_policies:
  '$zone/vpn_policy': { ensure: absent }
  '$zone/second': { ensure: absent }
  server_policy: { ensure: absent }
"@
Invoke-Puppet $absent 2 'remove everything'
Invoke-Puppet $absent 0 'the removal is idempotent'
Assert-Equal '198.51.100.1' (Resolve-A rodc01) 'back to the default scope'

if ($failures) { Write-Host "$failures failure(s)"; exit 1 }
Write-Host 'All good'
exit 0
