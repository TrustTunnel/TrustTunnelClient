#pragma once

// D-Bus service, object path and interface identifiers
inline constexpr const char *BUS_NAME = "com.adguard.TrustTunnel";
inline constexpr const char *OBJECT_PATH = "/com/adguard/TrustTunnel";
inline constexpr const char *INTERFACE_NAME = "com.adguard.TrustTunnel.Vpn1";

// D-Bus method names
inline constexpr const char *METHOD_START = "Start";
inline constexpr const char *METHOD_STOP = "Stop";
inline constexpr const char *METHOD_GET_STATE = "GetState";

// D-Bus signal names
inline constexpr const char *SIGNAL_STATE_CHANGED = "StateChanged";
inline constexpr const char *SIGNAL_CONNECTION_INFO = "ConnectionInfo";

// D-Bus error names
inline constexpr const char *ERROR_INVALID_CONFIG = "com.adguard.TrustTunnel.Error.InvalidConfig";
inline constexpr const char *ERROR_ACCESS_DENIED = "com.adguard.TrustTunnel.Error.AccessDenied";
inline constexpr const char *ERROR_ALREADY_RUNNING = "com.adguard.TrustTunnel.Error.AlreadyRunning";
inline constexpr const char *ERROR_NOT_RUNNING = "com.adguard.TrustTunnel.Error.NotRunning";
inline constexpr const char *ERROR_FAILED = "com.adguard.TrustTunnel.Error.Failed";
