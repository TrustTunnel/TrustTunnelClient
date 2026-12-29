Pod::Spec.new do |s|
  # Resolve the pod version: TT_CLIENT_VERSION env var -> git describe --tags
  # --match v* -> 0.0.0-git fallback. CI sets TT_CLIENT_VERSION for the release.
  version = ENV['TT_CLIENT_VERSION'].to_s.strip
  if version.empty?
    described = `git describe --tags --match 'v*' 2>/dev/null`.strip
    version = described.empty? ? '0.0.0-git' : described.sub(/^v/, '')
  end

  s.name         = "TrustTunnelClient"
  s.module_name  = "TrustTunnelClient"
  s.version      = version
  s.summary      = "TrustTunnelClient Apple adapter"
  s.description  = <<-DESC
                  TrustTunnelClient adapter for macOS and iOS
                   DESC
  s.homepage     = "https://adguard.com"
  s.license      = { :type => "Apache", :file => "LICENSE" }
  s.authors      = { "AdGuard Dev Team" => "devteam@adguard.com" }
  s.ios.deployment_target = '15.0'
  s.osx.deployment_target = '12.0'
  s.source       = { :path => "." }

  s.vendored_frameworks = ["Framework/TrustTunnelClient.xcframework", "Framework/VpnClientFramework.xcframework"]
end
