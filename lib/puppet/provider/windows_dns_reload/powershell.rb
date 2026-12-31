require_relative '../../../puppet_x/windows_dns_policy'

Puppet::Type.type(:windows_dns_reload).provide(:powershell) do
  desc 'Restart the DNS service with PowerShell'
  confine 'os.family' => :windows

  def zone_scopes_loaded
    return :true if resource.scopes.empty?
    state = PuppetX::WindowsDnsPolicy.query('service-state', scopes: resource.scopes).first
    missing = Array(state[:missing])
    return :true if missing.empty?
    if state[:uptime] < resource[:min_uptime]
      Puppet.warning("Zone scopes #{missing.join(', ')} are not loaded, but the DNS service started #{state[:uptime]}s ago: not restarting it again")
      return :true
    end
    Puppet.info("Zone scopes #{missing.join(', ')} are not loaded")
    :false
  end

  def zone_scopes_loaded=(_value)
    restart
  end

  def restart
    Puppet.notice('Restarting the DNS service')
    PuppetX::WindowsDnsPolicy.bridge('restart-service', scopes: resource.scopes)
  end
end
