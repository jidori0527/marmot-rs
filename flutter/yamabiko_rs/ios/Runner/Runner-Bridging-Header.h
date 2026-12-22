#import "GeneratedPluginRegistrant.h"

// Derive the Argon2 PSK in the app's process: NetworkExtension's per-process
// limit cannot hold Argon2's 64 MiB working set.
const char *ym_derive_psk(const char *password);
