# PowerShell bridge between Puppet and the DnsServer module.
#
# Usage: ps-bridge.ps1 <command> [<base64 encoded UTF-8 JSON payload>]
#
# The payload is base64 encoded so no value ever has to survive command line
# quoting. Commands that return data write one line of compressed JSON.
# On failure the message is written to the output and the exit code is 1.
param(
    [Parameter(Mandatory = $true)] [String] $Command,
    [String] $Payload
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false

function Write-Json($Items) {
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject @($Items) -Depth 5 -Compress))
}

# Zones that can hold scopes and policies, optionally limited to some names
function Get-Zone($Names) {
    Get-DnsServerZone | Where-Object {
        -not $_.IsAutoCreated -and
        @('Primary', 'Secondary') -contains $_.ZoneType -and
        ($null -eq $Names -or @($Names) -contains $_.ZoneName)
    }
}

# Every zone has a default scope named after the zone itself: it is not ours
function Get-Scope($ZoneName) {
    Get-DnsServerZoneScope -ZoneName $ZoneName | Where-Object { $_.ZoneScope -ne $ZoneName }
}

function Test-Scope($ZoneName, $Scope) {
    [bool](Get-Zone @($ZoneName)) -and
    ($Scope -eq $ZoneName -or @(Get-Scope $ZoneName | ForEach-Object { $_.ZoneScope }) -contains $Scope)
}

#region client subnets
function Get-ClientSubnet {
    Get-DnsServerClientSubnet | ForEach-Object {
        [pscustomobject]@{
            name        = [string]$_.Name
            ipv4_subnet = [string[]]@($_.IPV4Subnet | Where-Object { $_ })
            ipv6_subnet = [string[]]@($_.IPV6Subnet | Where-Object { $_ })
        }
    }
}

function Add-ClientSubnet($P) {
    $params = @{ Name = $P.name }
    if ($P.ipv4_subnet) { $params.IPv4Subnet = [string[]]$P.ipv4_subnet }
    if ($P.ipv6_subnet) { $params.IPv6Subnet = [string[]]$P.ipv6_subnet }
    Add-DnsServerClientSubnet @params
}

# add_*/remove_* are computed by the provider. Add first so that the subnet
# object is never empty.
function Update-ClientSubnet($P) {
    foreach ($action in 'ADD', 'REMOVE') {
        $params = @{}
        $v4 = $P."$($action.ToLower())_ipv4_subnet"
        $v6 = $P."$($action.ToLower())_ipv6_subnet"
        if ($v4) { $params.IPv4Subnet = [string[]]$v4 }
        if ($v6) { $params.IPv6Subnet = [string[]]$v6 }
        if ($params.Count) { Set-DnsServerClientSubnet -Name $P.name -Action $action @params }
    }
}
#endregion

#region zone scopes and their records
function Get-ZoneScope($P) {
    foreach ($zone in Get-Zone $P.zones) {
        foreach ($scope in Get-Scope $zone.ZoneName) {
            [pscustomobject]@{ name = "$($zone.ZoneName)/$($scope.ZoneScope)" }
        }
    }
}

function Get-RecordValue($Record) {
    switch ($Record.RecordType) {
        'A' { $Record.RecordData.IPv4Address.ToString() }
        'AAAA' { $Record.RecordData.IPv6Address.ToString() }
        'CNAME' { [string]$Record.RecordData.HostNameAlias }
    }
}

function Get-ScopeRecord($ZoneName, $Scope) {
    Get-DnsServerResourceRecord -ZoneName $ZoneName -ZoneScope $Scope |
        Where-Object { @('A', 'AAAA', 'CNAME') -contains $_.RecordType }
}

function Get-Record($P) {
    foreach ($zone in Get-Zone $P.zones) {
        foreach ($scope in Get-Scope $zone.ZoneName) {
            Get-ScopeRecord $zone.ZoneName $scope.ZoneScope | Group-Object HostName, RecordType | ForEach-Object {
                $first = $_.Group[0]
                [pscustomobject]@{
                    name = "$($zone.ZoneName)/$($scope.ZoneScope)/$($first.HostName)/$($first.RecordType)"
                    data = [string[]]@($_.Group | ForEach-Object { Get-RecordValue $_ })
                    ttl  = [int]$first.TimeToLive.TotalSeconds
                }
            }
        }
    }
}

function Add-RecordValue($P, $Value) {
    $params = @{ ZoneName = $P.zone; ZoneScope = $P.scope; Name = $P.record }
    if ($P.ttl) { $params.TimeToLive = New-TimeSpan -Seconds $P.ttl }
    switch ($P.type) {
        'A' { Add-DnsServerResourceRecord @params -A -IPv4Address $Value }
        'AAAA' { Add-DnsServerResourceRecord @params -AAAA -IPv6Address $Value }
        'CNAME' { Add-DnsServerResourceRecord @params -CName -HostNameAlias $Value }
    }
}

# Converge one record set on the wanted values. An empty list removes it.
function Set-Record($P) {
    if (-not (Test-Scope $P.zone $P.scope)) {
        throw "zone scope '$($P.scope)' does not exist in zone '$($P.zone)' on this server"
    }
    $wanted = @($P.data | Where-Object { $_ })
    $kept = @()
    $current = @(Get-ScopeRecord $P.zone $P.scope |
            Where-Object { $_.HostName -eq $P.record -and $_.RecordType -eq $P.type })
    foreach ($record in $current) {
        $value = (Get-RecordValue $record).TrimEnd('.')
        $sameTtl = -not $P.ttl -or [int]$record.TimeToLive.TotalSeconds -eq $P.ttl
        if ($wanted -contains $value -and $sameTtl) {
            $kept += $value
        } else {
            $record | Remove-DnsServerResourceRecord -ZoneName $P.zone -ZoneScope $P.scope -Force
        }
    }
    foreach ($value in $wanted) {
        if ($kept -notcontains $value) { Add-RecordValue $P $value }
    }
}
#endregion

#region query resolution policies
function Get-CriteriaName($Type) {
    switch -Regex ([string]$Type) {
        'subnet' { return 'client_subnet' }
        'transport' { return 'transport_protocol' }
        'internet|network' { return 'internet_protocol' }
        'interface' { return 'server_interface_ip' }
        'fqdn' { return 'fqdn' }
        'q.*type' { return 'qtype' }
        'time' { return 'time_of_day' }
    }
    throw "unknown DNS policy criteria type '$Type'"
}

function ConvertTo-PolicyHash($Policy, $ZoneName) {
    $title = if ($ZoneName) { "$ZoneName/$($Policy.Name)" } else { [string]$Policy.Name }
    $result = @{
        name             = $title
        action           = ([string]$Policy.Action).ToLower()
        condition        = ([string]$Policy.Condition).ToLower()
        processing_order = [int]$Policy.ProcessingOrder
        enabled          = [bool]$Policy.IsEnabled
        zone_scope       = @($Policy.Content | Where-Object { $_ } | ForEach-Object { "$($_.ScopeName),$($_.Weight)" }) -join ';'
    }
    foreach ($criteria in @($Policy.Criteria | Where-Object { $_ })) {
        $result[(Get-CriteriaName $criteria.CriteriaType)] = [string]$criteria.Criteria
    }
    [pscustomobject]$result
}

function Get-Policy($P) {
    # Recursion policies are server level policies too, but are not managed here
    if ($null -eq $P.zones -or $P.server) {
        Get-DnsServerQueryResolutionPolicy |
            Where-Object { [string]$_.AppliesOn -ne 'Recursion' } |
            ForEach-Object { ConvertTo-PolicyHash $_ $null }
    }
    foreach ($zone in Get-Zone $P.zones) {
        $zoneName = $zone.ZoneName
        Get-DnsServerQueryResolutionPolicy -ZoneName $zoneName | ForEach-Object { ConvertTo-PolicyHash $_ $zoneName }
    }
}

# Fail with a clear message, and before anything is removed, when an object the
# policy depends on is missing.
function Assert-PolicyDependency($P) {
    if ($P.zone -and -not (Get-Zone @($P.zone))) { throw "zone '$($P.zone)' does not exist on this server" }
    foreach ($scope in @($P.scopes | Where-Object { $_ })) {
        if (-not (Test-Scope $P.zone $scope)) {
            throw ("zone scope '$scope' is not loaded for zone '$($P.zone)' on this server. On a read-only domain " +
                'controller it must be replicated and the DNS service restarted (see restart_service)')
        }
    }
}

function Get-PolicyTarget($P) {
    $target = @{ Name = $P.name }
    if ($P.zone) { $target.ZoneName = $P.zone }
    $target
}

function Add-Policy($P) {
    Assert-PolicyDependency $P
    $params = Get-PolicyTarget $P
    foreach ($key in $P.arguments.PSObject.Properties.Name) { $params[$key] = $P.arguments.$key }
    if (-not $P.enabled) { $params.Disable = $true }
    Add-DnsServerQueryResolutionPolicy @params
}

# Set-DnsServerQueryResolutionPolicy can change neither the action nor the
# state, and only documents adding criteria. Only the order is changed in place,
# anything else recreates the policy, restoring the old one if that fails.
function Update-Policy($P) {
    $target = Get-PolicyTarget $P
    if ($P.order_only) {
        Set-DnsServerQueryResolutionPolicy @target -ProcessingOrder $P.arguments.ProcessingOrder
        return
    }
    Assert-PolicyDependency $P
    $old = Get-DnsServerQueryResolutionPolicy @target
    Remove-DnsServerQueryResolutionPolicy @target -Force
    try {
        Add-Policy $P
    } catch {
        $failure = $_
        $restore = @{ InputObject = $old }
        if ($P.zone) { $restore.ZoneName = $P.zone }
        try { Add-DnsServerQueryResolutionPolicy @restore } catch {
            throw "$failure (and the previous policy could not be restored: $_)"
        }
        throw "$failure (the previous policy was restored)"
    }
}
#endregion

#region DNS service
function Get-MissingScope($P) {
    foreach ($item in @($P.scopes | Where-Object { $_ })) {
        if (-not (Test-Scope $item.zone $item.scope)) { "$($item.zone)/$($item.scope)" }
    }
}

function Get-ServiceState($P) {
    $process = Get-Process -Name dns | Select-Object -First 1
    [pscustomobject]@{
        missing = [string[]]@(Get-MissingScope $P)
        uptime  = [int]((Get-Date) - $process.StartTime).TotalSeconds
    }
}

# Restart, then wait until the server answers and the scopes are loaded, so that
# the resources that follow do not race with the zone loading.
function Restart-Dns($P) {
    Restart-Service -Name DNS -Force
    $deadline = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Seconds 2
        try {
            Get-DnsServerZone | Out-Null
            $ready = $true
            if (-not @(Get-MissingScope $P)) { return }
        } catch { $ready = $false; $failure = $_ }
    } while ((Get-Date) -lt $deadline)
    if (-not $ready) { throw "the DNS service does not answer after its restart: $failure" }
}
#endregion

try {
    $data = if ($Payload) {
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload)) | ConvertFrom-Json
    } else { [pscustomobject]@{} }

    # The role may be installed later in the same Puppet run
    if (-not (Get-Module -ListAvailable -Name DnsServer)) {
        if ($Command -like 'list-*') { Write-Json @(); exit 0 }
        throw 'the DnsServer PowerShell module is not installed'
    }
    Import-Module DnsServer

    switch ($Command) {
        'list-subnets' { Write-Json @(Get-ClientSubnet) }
        'add-subnet' { Add-ClientSubnet $data }
        'update-subnet' { Update-ClientSubnet $data }
        'remove-subnet' { Remove-DnsServerClientSubnet -Name $data.name -Force }
        'list-scopes' { Write-Json @(Get-ZoneScope $data) }
        'add-scope' { Add-DnsServerZoneScope -ZoneName $data.zone -Name $data.scope }
        'remove-scope' { Remove-DnsServerZoneScope -ZoneName $data.zone -Name $data.scope -Force }
        'list-records' { Write-Json @(Get-Record $data) }
        'set-record' { Set-Record $data }
        'list-policies' { Write-Json @(Get-Policy $data) }
        'add-policy' { Add-Policy $data }
        'update-policy' { Update-Policy $data }
        'remove-policy' { $target = Get-PolicyTarget $data; Remove-DnsServerQueryResolutionPolicy @target -Force }
        'service-state' { Write-Json @(Get-ServiceState $data) }
        'restart-service' { Restart-Dns $data }
        default { throw "unknown command '$Command'" }
    }
    exit 0
} catch {
    [Console]::Out.WriteLine("$_")
    exit 1
}
