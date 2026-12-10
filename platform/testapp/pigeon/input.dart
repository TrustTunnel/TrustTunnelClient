import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(PigeonOptions(
  dartOut: 'lib/native_communication.dart',
  dartOptions: DartOptions(),
  kotlinOut:
  'android/app/src/main/kotlin/com/adguard/testapp/NativeCommunication.kt',
  kotlinOptions: KotlinOptions(),
  swiftOut: 'swift_common/generated/NativeCommunication.swift',
  swiftOptions: SwiftOptions(),
  cppHeaderOut: 'windows/runner/pigeon/native_communication.h',
  cppSourceOut: 'windows/runner/pigeon/native_communication.cpp',
  cppOptions: CppOptions(),
  dartPackageName: 'com_adguard_testapp',
))

@HostApi()
abstract class NativeVpnInterface {
  void start(String config);

  void stop();

  /// Fetch the subscription document from the URL in the `[endpoint.subscription]`
  /// table of the given `[endpoint]` TOML fragment and return the updated
  /// fragment. Blocks for the duration of the request.
  ///
  /// Throws a `PlatformException` whose `code` is a stable machine-readable
  /// failure code and whose `message` is a human-readable diagnostic. The code
  /// is one of `no_subscription`, `invalid_url`, `invalid_credentials`,
  /// `subscription_disabled`, `server_error`, `network_error`,
  /// `invalid_document`, `unsupported_version`, `invalid_config`, or
  /// `internal_error`; the message never contains the
  /// subscription URL or credentials.
  String fetchAndApplySubscription(String endpointToml);

  /// Export log files from the VPN process(es).
  ///
  /// Returns a list of absolute paths to snapshot files in a temporary
  /// directory. The caller is responsible for cleaning up these files.
  List<String> exportLogs();

  /// Clear all log files from the VPN process(es).
  void clearLogs();
}

@FlutterApi()
abstract class FlutterCallbacks {
  void onStateChanged(int state);
  void onConnectionInfo(String info);
}
