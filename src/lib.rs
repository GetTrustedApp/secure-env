// CROSS-PLATFORM COMPILATION: Original restriction commented out for development workflow
//
// Original animo restriction (kept for reference):
// #[cfg(not(any(target_os = "android", target_os = "ios")))]
// compile_error!("Only Android and iOS are supported targets");
//
// Why commented out:
// - UniFFI binding generation needs compilation on macOS host (only uses method signatures)
// - Cross-platform development workflow requires host compilation
// - Platform-specific dependencies are properly conditional via Cargo.toml
// - Runtime errors on unsupported platforms are more appropriate than compile-time blocks
//
// Functionality by platform:
// - Android: Full hardware security via JNI + Android Keystore/StrongBox  
// - iOS: Full hardware security via Security Framework + Secure Enclave
// - Other platforms: Methods compile but return runtime errors (no hardware access)

pub mod error;

mod key;
pub use key::*;

mod secure_environment;
pub use secure_environment::*;

#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "ios")]
pub use ios::*;

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::*;

#[cfg(target_os = "android")]
mod jni_tokens;
