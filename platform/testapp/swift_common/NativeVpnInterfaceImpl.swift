import TrustTunnelClient
import VpnClientFramework
import Foundation

class NativeVpnInterfaceImpl : NativeVpnInterface {
    private let vpnManager: VpnManager
    init(callbacks: FlutterCallbacks) {
        self.vpnManager = VpnManager(
            bundleIdentifier: "com.trusttunnel.testapp.Network-Extension",
            appGroup: "group.com.adguard.testapp",
            stateChangeCallback: { state in
                DispatchQueue.main.async {
                    callbacks.onStateChanged(state: Int64(state)) { _ in }
                }
            },
            connectionInfoCallback: { info in
                DispatchQueue.main.async {
                    callbacks.onConnectionInfo(info: info) { _ in }
                }
            }
        )
    }
    func start(config: String) throws {
        self.vpnManager.start(config: config, fallIntoRecovery: false) { error in
            if let error {
                NSLog("Failed to start the tunnel: \(error.localizedDescription)")
            }
        }
    }
    func stop() throws {
        self.vpnManager.stop { error in
            if let error {
                NSLog("Failed to stop the tunnel: \(error.localizedDescription)")
            }
        }
    }
    func fetchAndApplySubscription(endpointToml: String) throws -> String {
        do {
            return try TrustTunnelSubscription.fetchAndApply(endpointToml)
        } catch let error as NSError {
            let code = error.userInfo[TrustTunnelSubscriptionErrorCodeKey] as? String ?? "internal_error"
            throw PigeonError(code: code, message: error.localizedDescription, details: nil)
        }
    }
    func exportLogs() throws -> [String] {
        return vpnManager.exportLogs()
    }
    func clearLogs() throws {
        _ = vpnManager.clearLogs()
    }
}
