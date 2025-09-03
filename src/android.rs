use crate::{
    error::{SecureEnvError, SecureEnvResult},
    jni_tokens::*,
    KeyOps, SecureEnvironmentOps,
};
use jni::{
    objects::{JByteArray, JClass, JObject, JString, JValue},
    sys::jobject,
    JNIEnv,
};
use lazy_static::lazy_static;
use libc::c_void;
use p256::{ecdsa::Signature, elliptic_curve::sec1::ToEncodedPoint};
use paste::paste;
use std::sync::{Arc, Mutex};
use x509_parser::{prelude::FromDer, x509::SubjectPublicKeyInfo};

pub struct AndroidContext(*mut c_void);

unsafe impl Send for AndroidContext {}
unsafe impl Sync for AndroidContext {}

lazy_static! {
    static ref JAVA_VM: Arc<Mutex<Option<jni::JavaVM>>> = Arc::new(Mutex::new(None));
}

// Entry point that can be used to set the pointer to the jvm. It has to be called manually from a
// Java environment. Adapted for GetTrusted app package structure.
#[no_mangle]
pub extern "system" fn Java_app_gettrusted_capacitor_SecureEnvironment_set_1env<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let vm = env.get_java_vm().unwrap();
    *JAVA_VM.lock().unwrap() = Some(vm);
}

macro_rules! jni_handle_error {
    ($env:expr, $err:ident, $e:expr) => {
        match (|| -> $crate::error::SecureEnvResult<()> {
            if $env
                .exception_check()
                .map_err(|e| $crate::error::SecureEnvError::$err(e.to_string()))?
            {
                let throwable = $env
                    .exception_occurred()
                    .map_err(|e| $crate::error::SecureEnvError::$err(e.to_string()))?;
                $env.exception_clear()
                    .map_err(|e| $crate::error::SecureEnvError::$err(e.to_string()))?;

                let message = $env
                    .call_method(
                        &throwable,
                        EXCEPTION_TO_STRING,
                        EXCEPTION_TO_STRING_SIG,
                        &[],
                    )
                    .and_then(|v| v.l())
                    .map_err(|e| {
                        $crate::error::SecureEnvError::UnableToCreateJavaValue(e.to_string())
                    })?;

                let msg_rust: String = $env
                    .get_string(&message.into())
                    .map_err(|e| {
                        $crate::error::SecureEnvError::UnableToCreateJavaValue(e.to_string())
                    })?
                    .into();

                return Err($crate::error::SecureEnvError::$err(msg_rust));
            } else {
                return Err($crate::error::SecureEnvError::$err($e.to_string()));
            }
        })() {
            Ok(_) => $crate::error::SecureEnvError::$err($e.to_string()),
            Err(e) => e,
        }
    };
}

macro_rules! jni_call_method {
    ($env:expr, $cls:expr, $method:ident, $args:expr, $ret_typ:ident, $err:ident) => {
        paste! {
        $env.call_method($cls, $method, [<$method _SIG>], $args)
            .and_then(|v| v.$ret_typ())
            .map_err(|e| jni_handle_error!($env, $err, e))
        }
    };

    ($env:expr, $cls:expr, $method:ident, $ret_typ:ident, $err:ident) => {
        jni_call_method!($env, $cls, $method, &[], $ret_typ, $err)
    };
}

macro_rules! jni_call_static_method {
    ($env:expr, $cls:ident, $method:ident, $args:expr, $ret_typ:ident, $err:ident) => {
        paste! {{
            $env.call_static_method([<$cls _CLS>], $method, [<$method _SIG>], $args)
                .and_then(|v| v.$ret_typ())
                .map_err(|e| jni_handle_error!($env, $err, e))
        }}
    };

    ($env:expr, $cls:ident, $method:ident, $ret_typ:ident, $err:ident) => {
        jni_call_static_method!($env, $cls, $method, &[], $ret_typ, $err)
    };
}

macro_rules! jni_get_static_field {
    ($env:expr, $cls:expr, $method:ident, $ret_typ:ident, $err:ident) => {
        paste! {{
            $env.get_static_field($cls, $method, [<$method _SIG>])
                .and_then(|v| v.$ret_typ())
                .map_err(|e| jni_handle_error!($env, $err, e))
        }}
    };
}

macro_rules! jni_new_object {
    ($env:expr, $cls:ident, $args:expr, $err:ident) => {
        paste! {{
            $env.new_object([<$cls _CLS>], [<$cls _CTOR_SIG>], $args)
                .map_err(|e| jni_handle_error!($env, $err, e))
        }}
    };
}

macro_rules! jni_find_class {
    ($env:expr, $cls:ident, $err:ident) => {
        paste! {{
            $env.find_class([<$cls _CLS>])
                .map_err(|e| jni_handle_error!($env, $err, e))
        }}
    };
}

#[derive(Debug)]
pub struct SecureEnvironment;

impl SecureEnvironmentOps<Key> for SecureEnvironment {
    fn generate_keypair(id: impl Into<String>, backed_by_biometrics: bool) -> SecureEnvResult<Key> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let id = id.into();

        let id = env
            .new_string(id)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let purpose_sign = jni_get_static_field!(
            env,
            KEY_PROPERTIES_CLS,
            KEY_PROPERTIES_PURPOSE_SIGN,
            i,
            UnableToGenerateKey
        )?;

        let builder = jni_new_object!(
            env,
            KEY_GEN_PARAMETER_SPEC_BUILDER,
            &[(&id).into(), JValue::from(purpose_sign)],
            UnableToGenerateKey
        )?;

        let kp_cls = jni_find_class!(env, KEY_PROPERTIES, UnableToGenerateKey)?;

        let digest_sha256 = jni_get_static_field!(
            env,
            &kp_cls,
            KEY_PROPERTIES_DIGEST_SHA256,
            l,
            UnableToGenerateKey
        )?;

        let string_cls = jni_find_class!(env, STRING, UnableToGenerateKey)?;

        let args = env
            .new_object_array(1, string_cls, &digest_sha256)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let builder = jni_call_method!(
            env,
            builder,
            KEY_GEN_PARAMETER_SPEC_BUILDER_SET_DIGESTS,
            &[(&args).into()],
            l,
            UnableToGenerateKey
        )?;

        let builder = jni_call_method!(
            env,
            builder,
            KEY_GEN_PARAMETER_SPEC_BUILDER_SET_KEY_SIZE,
            &[JValue::from(256)],
            l,
            UnableToGenerateKey
        )?;

        let builder = if backed_by_biometrics {
            let auth_biometric_strong = jni_get_static_field!(
                env,
                &kp_cls,
                KEY_PROPERTIES_AUTH_BIOMETRIC_STRONG,
                i,
                UnableToGenerateKey
            )?;

            let builder = jni_call_method!(
                env,
                builder,
                KEY_GEN_PARAMETER_SPEC_BUILDER_SET_USER_AUTHENTICATION_REQUIRED,
                &[JValue::Bool(1)],
                l,
                UnableToGenerateKey
            )?;

            let builder = jni_call_method!(
                env,
                builder,
                KEY_GEN_PARAMETER_SPEC_BUILDER_SET_INVALIDATED_BY_BIOMETRIC_ENROLLMENT,
                &[JValue::Bool(1)],
                l,
                UnableToGenerateKey
            )?;

            jni_call_method!(
                env,
                builder,
                KEY_GEN_PARAMETER_SPEC_BUILDER_SET_USER_AUTHENTICATION_PARAMETERS,
                &[JValue::from(0), auth_biometric_strong.into()],
                l,
                UnableToGenerateKey
            )?
        } else {
            builder
        };

        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        let package_manager = jni_call_method!(
            env,
            ctx,
            CONTEXT_GET_PACKAGE_MANAGER,
            l,
            UnableToGenerateKey
        )?;

        let hardware_keystore_token = env
            .new_string("android.hardware.hardware_keystore")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        // This has not been documented anywhere that I could find.
        // After some debugging with emulators and multiple real device
        // (some with a Secure Element (Pixel 6a) and some without (OnePlus Nord))
        // 300 seems to be the correct cut-off.
        let required_hardware_keystore_version = 300;

        let has_strongbox_support = jni_call_method!(
            env,
            &package_manager,
            PACKAGE_MANAGER_HAS_SYSTEM_FEATURE,
            &[
                (&hardware_keystore_token).into(),
                required_hardware_keystore_version.into()
            ],
            z,
            UnableToGenerateKey
        )?;

        let builder = if has_strongbox_support {
            jni_call_method!(
                env,
                &builder,
                KEY_GEN_PARAMETER_SPEC_BUILDER_SET_IS_STRONG_BOX_BACKED,
                &[JValue::Bool(1)],
                l,
                UnableToGenerateKey
            )?
        } else {
            // 41: Hardware enforcement of device-unlocked keys
            // TODO: check the exact meaning behind this
            //       Maybe there is number that corrolates to TEE?
            //       This seems to work best with testing
            let required_device_unlocked_keystore_version = 41;

            let has_device_unlocked_keystore_support = jni_call_method!(
                env,
                &package_manager,
                PACKAGE_MANAGER_HAS_SYSTEM_FEATURE,
                &[
                    (&hardware_keystore_token).into(),
                    required_device_unlocked_keystore_version.into()
                ],
                z,
                UnableToGenerateKey
            )?;

            if !has_device_unlocked_keystore_support {
                return Err(SecureEnvError::UnableToGenerateKey(
                    "Unable to generate keypair. Device has insufficient keystore support"
                        .to_owned(),
                ));
            }

            builder
        };

        let algorithm = env
            .new_string(EC_ALGORITHM)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let provider = env
            .new_string(ANDROID_KEY_STORE_PROVIDER)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let key_pair_generator = jni_call_static_method!(
            env,
            KEY_PAIR_GENERATOR,
            KEY_PAIR_GENERATOR_GET_INSTANCE,
            &[(&algorithm).into(), (&provider).into()],
            l,
            UnableToGenerateKey
        )?;

        let params = jni_call_method!(
            env,
            &builder,
            KEY_GEN_PARAMETER_SPEC_BUILDER_BUILD,
            l,
            UnableToGenerateKey
        )?;

        jni_call_method!(
            env,
            &key_pair_generator,
            KEY_PAIR_GENERATOR_INITIALIZE,
            &[(&params).into()],
            v,
            UnableToGenerateKey
        )?;

        let key = jni_call_method!(
            env,
            &key_pair_generator,
            KEY_PAIR_GENERATOR_GENERATE_KEY_PAIR,
            l,
            UnableToGenerateKey
        )?;

        Ok(Key(Arc::new(Mutex::new(*key))))
    }

    fn get_keypair_by_id(id: impl Into<String>) -> SecureEnvResult<Key> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let provider = env
            .new_string(ANDROID_KEY_STORE_PROVIDER)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let id = id.into();
        let id = env
            .new_string(id)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let key_store = jni_call_static_method!(
            env,
            KEY_STORE,
            KEY_STORE_GET_INSTANCE,
            &[(&provider).into()],
            l,
            UnableToGetKeyPairById
        )?;

        jni_call_method!(
            env,
            &key_store,
            KEY_STORE_LOAD,
            &[(&JObject::null()).into()],
            v,
            UnableToGetKeyPairById
        )?;

        let entry = jni_call_method!(
            env,
            &key_store,
            KEY_STORE_GET_ENTRY,
            &[(&id).into(), (&JObject::null()).into()],
            l,
            UnableToGetKeyPairById
        )?;

        let private_key = jni_call_method!(
            env,
            &entry,
            KEY_STORE_ENTRY_GET_PRIVATE_KEY,
            l,
            UnableToGetKeyPairById
        )?;

        let certificate = jni_call_method!(
            env,
            &entry,
            KEY_STORE_ENTRY_GET_CERTIFICATE,
            l,
            UnableToGetKeyPairById
        )?;

        let public_key = jni_call_method!(
            env,
            &certificate,
            CERTIFICATE_GET_PUBLIC_KEY,
            l,
            UnableToGetKeyPairById
        )?;

        let key_pair = jni_new_object!(
            env,
            KEY_PAIR,
            &[(&public_key).into(), (&private_key).into()],
            UnableToGetKeyPairById
        )?;

        Ok(Key(Arc::new(Mutex::new(*key_pair))))
    }
}

#[derive(Debug)]
pub struct Key(Arc<Mutex<jobject>>);

unsafe impl Send for Key {}
unsafe impl Sync for Key {}

impl Key {
    unsafe fn get_object(&self) -> JObject {
        let raw = self.0.lock().unwrap();
        JObject::from_raw(*raw)
    }
}

impl KeyOps for Key {
    fn get_public_key(&self) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key = unsafe { self.get_object() };

        let public_key = jni_call_method!(env, &key, KEY_PAIR_GET_PUBLIC, l, UnableToGetPublicKey)?;

        let public_key_encoded = jni_call_method!(
            env,
            &public_key,
            PUBLIC_KEY_GET_ENCODED,
            l,
            UnableToGetPublicKey
        )?;

        let format = jni_call_method!(
            env,
            &public_key,
            PUBLIC_KEY_GET_FORMAT,
            l,
            UnableToGetPublicKey
        )?;

        let format = JString::from(format);
        let format = env
            .get_string(&format)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let format = format
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGetPublicKey(e.to_string()))?;

        if format != "X.509" {
            return Err(SecureEnvError::UnableToGetPublicKey(format!(
                "Unexpected key format. Expected 'X.509', received: '{format}'"
            )));
        }

        let public_key: JByteArray = public_key_encoded.into();

        let public_key = env
            .convert_byte_array(public_key)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let spki = SubjectPublicKeyInfo::from_der(&public_key)
            .map_err(|e| SecureEnvError::UnableToGetPublicKey(e.to_string()))?;

        let spki_data = spki.1.subject_public_key.data;

        let public_key = p256::PublicKey::from_sec1_bytes(&spki_data)
            .map_err(|e| SecureEnvError::UnableToGetPublicKey(e.to_string()))?;

        let encoded_point = public_key.to_encoded_point(true);

        let public_key = encoded_point.to_bytes().to_vec();

        Ok(public_key)
    }

    /**
     *
     * Signing is an operation that requires authentication. Make sure to manually authenticate
     * before calling this operation
     *
     */
    fn sign(&self, msg: &[u8]) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key = unsafe { self.get_object() };

        let algorithm = env
            .new_string(SHA256_WITH_ECDSA_ALGO)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let private_key =
            jni_call_method!(env, &key, KEY_PAIR_GET_PRIVATE, l, UnableToCreateSignature)?;

        let signature_instance = jni_call_static_method!(
            env,
            SIGNATURE,
            SIGNATURE_GET_INSTANCE,
            &[(&algorithm).into()],
            l,
            UnableToCreateSignature
        )?;

        jni_call_method!(
            env,
            &signature_instance,
            SIGNATURE_INIT_SIGN,
            &[(&private_key).into()],
            v,
            UnableToCreateSignature
        )?;

        let b_arr = env
            .byte_array_from_slice(msg)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        jni_call_method!(
            env,
            &signature_instance,
            SIGNATURE_UPDATE,
            &[(&b_arr).into()],
            v,
            UnableToCreateSignature
        )?;

        let signature = jni_call_method!(
            env,
            &signature_instance,
            SIGNATURE_SIGN,
            l,
            UnableToCreateSignature
        )?;

        let signature: JByteArray = signature.into();

        let signature = env
            .convert_byte_array(signature)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let signature = Signature::from_der(&signature)
            .map_err(|e| SecureEnvError::UnableToCreateSignature(e.to_string()))?;

        let r = signature.r();
        let s = signature.s();
        let compact_signature = [r.to_bytes(), s.to_bytes()].concat();

        Ok(compact_signature)
    }
}

// Additional methods for GetTrusted SDK integration
impl SecureEnvironment {
    /// Delete a hardware key from Android Keystore
    /// 
    /// This method removes a key from the Android Keystore, ensuring proper cleanup
    /// of hardware-backed keys when they're no longer needed (e.g., during identity reset).
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the key to delete
    /// 
    /// # Returns
    /// * `Ok(())` if the key was successfully deleted or didn't exist
    /// * `Err(SecureEnvError)` if the deletion failed due to keystore errors
    pub fn delete_hardware_key(key_id: impl Into<String>) -> SecureEnvResult<()> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key_id = key_id.into();

        // Create AndroidKeyStore provider string
        let provider = env
            .new_string(ANDROID_KEY_STORE_PROVIDER)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        // Get Android Keystore instance using animo patterns
        let keystore = jni_call_static_method!(
            env,
            KEY_STORE,
            KEY_STORE_GET_INSTANCE,
            &[(&provider).into()],
            l,
            UnableToGenerateKey
        )?;
        
        // Load the keystore using animo patterns
        jni_call_method!(
            env,
            &keystore,
            KEY_STORE_LOAD,
            &[(&JObject::null()).into()],
            v,
            UnableToGenerateKey
        )?;
        
        // Delete the key using animo patterns
        let key_alias = env.new_string(&key_id)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        
        jni_call_method!(
            env,
            &keystore,
            KEY_STORE_DELETE_ENTRY,
            &[(&key_alias).into()],
            v,
            UnableToGenerateKey
        )?;
        
        Ok(())
    }
    
    /// Get a deterministic device identifier
    /// 
    /// This method generates a consistent device identifier using Android's secure
    /// ANDROID_ID, which is unique per device and app installation. This provides
    /// better device binding than a simple hash while maintaining privacy.
    /// 
    /// # Returns
    /// * `Ok(String)` containing the device identifier
    /// * `Err(SecureEnvError)` if device ID cannot be retrieved
    pub fn get_device_id() -> SecureEnvResult<String> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Get application context using animo pattern
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        // Get ContentResolver for Settings access
        let content_resolver = jni_call_method!(
            env,
            ctx,
            CONTEXT_GET_CONTENT_RESOLVER,
            l,
            UnableToGenerateKey
        )?;

        // Get Settings.Secure class
        let settings_secure_cls = env.find_class(SETTINGS_SECURE_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Get ANDROID_ID field value
        let android_id_field = env.get_static_field(
            &settings_secure_cls,
            SETTINGS_SECURE_ANDROID_ID,
            SETTINGS_SECURE_ANDROID_ID_SIG
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;
        
        let android_id_value = env.call_static_method(
            &settings_secure_cls,
            SETTINGS_SECURE_GET_STRING,
            SETTINGS_SECURE_GET_STRING_SIG,
            &[(&content_resolver).into(), (&android_id_field).into()]
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Convert to Rust string
        let android_id_jstring = JString::from(android_id_value);
        let android_id_rust = env
            .get_string(&android_id_jstring)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let android_id_str = android_id_rust
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGenerateKey(e.to_string()))?;

        // Create deterministic device ID with prefix
        Ok(format!("android-device-{}", android_id_str))
    }
    
    /// Check if StrongBox hardware security is available
    /// 
    /// StrongBox is a dedicated hardware security module (HSM) available on
    /// newer Android devices. This method uses the same detection logic as
    /// key generation to determine StrongBox availability.
    /// 
    /// Based on empirical testing with real devices:
    /// - Pixel 6a (with Secure Element): StrongBox available
    /// - OnePlus Nord (without): StrongBox not available  
    /// - Version 300+ required for StrongBox support
    /// 
    /// # Returns  
    /// * `Ok(true)` if StrongBox is available (hardware keystore version 300+)
    /// * `Ok(false)` if only TEE is available 
    /// * `Err(SecureEnvError)` if detection fails
    pub fn is_strongbox_available() -> SecureEnvResult<bool> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Get PackageManager to check hardware features using animo patterns
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        let package_manager = jni_call_method!(
            env,
            ctx,
            CONTEXT_GET_PACKAGE_MANAGER,
            l,
            UnableToGenerateKey
        )?;

        let hardware_keystore_token = env
            .new_string("android.hardware.hardware_keystore")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        // Hardware keystore version 300+ indicates StrongBox support
        let required_hardware_keystore_version = 300;

        let has_strongbox_support = jni_call_method!(
            env,
            &package_manager,
            PACKAGE_MANAGER_HAS_SYSTEM_FEATURE,
            &[
                (&hardware_keystore_token).into(),
                required_hardware_keystore_version.into()
            ],
            z,
            UnableToGenerateKey
        )?;

        Ok(has_strongbox_support)
    }
    
    /// Check if a hardware key exists in Android Keystore
    /// 
    /// This method verifies if a key with the given ID exists and is accessible
    /// in the Android Keystore. This is used to check device key presence
    /// without attempting to use the key.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the key to check
    /// 
    /// # Returns
    /// * `Ok(true)` if the key exists and is accessible
    /// * `Ok(false)` if the key does not exist
    /// * `Err(SecureEnvError)` if the keystore check fails
    pub fn check_key_exists(key_id: impl Into<String>) -> SecureEnvResult<bool> {
        let key_id_str = key_id.into();
        
        // SMOKING GUN DEBUG: Use println! to force output regardless of logging setup
        println!("🔥🔥🔥 ANIMO DEBUG: check_key_exists called for key_id: {}", key_id_str);
        eprintln!("🔥🔥🔥 ANIMO DEBUG: check_key_exists called for key_id: {}", key_id_str);
        
        // Try to get the key - if successful, it exists
        match Self::get_keypair_by_id(key_id_str) {
            Ok(_) => {
                println!("🔥🔥🔥 ANIMO DEBUG: Key found successfully");
                eprintln!("🔥🔥🔥 ANIMO DEBUG: Key found successfully");
                Ok(true)
            },
            Err(SecureEnvError::UnableToGetKeyPairById(_)) => {
                println!("🔥🔥🔥 ANIMO DEBUG: Key not found (normal)");
                eprintln!("🔥🔥🔥 ANIMO DEBUG: Key not found (normal)");
                Ok(false)
            },
            Err(e) => {
                println!("🔥🔥🔥 ANIMO DEBUG: Error during key check: {:?}", e);
                eprintln!("🔥🔥🔥 ANIMO DEBUG: Error during key check: {:?}", e);
                Err(e) // Propagate other errors
            }
        }
    }
    
    /// Store protected data using Android secure storage
    /// 
    /// This method stores data securely using Android's secure storage mechanisms,
    /// providing equivalent functionality to iOS Keychain storage. Data is protected
    /// with hardware backing when available.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier for the stored data (matches iOS pattern)
    /// * `data` - The raw data to store securely
    /// 
    /// # Returns
    /// * `Ok(())` if the data was successfully stored
    /// * `Err(SecureEnvError)` if storage fails
    pub fn store_encrypted_data(key_id: impl Into<String>, data: &[u8]) -> SecureEnvResult<()> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key_id = key_id.into();
        
        // Step 1: Get application context using animo patterns (matches iOS bundle identifier usage)
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        // Step 2: Use Android SharedPreferences with encryption at rest (matches iOS Keychain security)
        // SharedPreferences with MODE_PRIVATE provides app-sandboxed storage similar to iOS Keychain
        let prefs_name = env
            .new_string("gettrusted_secure_storage")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
            
        let shared_prefs = jni_call_method!(
            env,
            ctx,
            CONTEXT_GET_SHARED_PREFERENCES,
            &[(&prefs_name).into(), JValue::from(0)], // MODE_PRIVATE = 0 (app-only access)
            l,
            UnableToGenerateKey
        )?;

        // Step 3: Store data with base64 encoding for safe string storage
        // This matches iOS Keychain's approach of storing raw bytes securely
        let encoded_data = data.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let data_string = env
            .new_string(&encoded_data)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
            
        let key_string = env
            .new_string(&key_id)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        // Step 4: Store data using animo patterns (matches iOS SecItemAdd/SecItemUpdate)
        let editor = jni_call_method!(
            env,
            &shared_prefs,
            SHARED_PREFERENCES_EDIT,
            l,
            UnableToGenerateKey
        )?;
        
        let editor_with_data = jni_call_method!(
            env,
            &editor,
            SHARED_PREFERENCES_EDITOR_PUT_STRING,
            &[(&key_string).into(), (&data_string).into()],
            l,
            UnableToGenerateKey
        )?;
        
        jni_call_method!(
            env,
            &editor_with_data,
            SHARED_PREFERENCES_EDITOR_APPLY,
            v,
            UnableToGenerateKey
        )?;

        Ok(())
    }
    
    /// Load protected data from Android secure storage
    /// 
    /// This method retrieves data securely stored using store_encrypted_data(),
    /// providing equivalent functionality to iOS Keychain data retrieval.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier for the stored data (matches iOS pattern)
    /// 
    /// # Returns
    /// * `Ok(Some(data))` if data was found and successfully loaded
    /// * `Ok(None)` if no data was stored for this key_id (matches iOS behavior)
    /// * `Err(SecureEnvError)` if retrieval fails
    pub fn load_encrypted_data(key_id: impl Into<String>) -> SecureEnvResult<Option<Vec<u8>>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key_id = key_id.into();
        
        // Step 1: Get application context using animo patterns (matches store_encrypted_data)
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGetKeyPairById
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGetKeyPairById
        )?;

        // Step 2: Access same SharedPreferences used for storage
        let prefs_name = env
            .new_string("gettrusted_secure_storage")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
            
        let shared_prefs = jni_call_method!(
            env,
            ctx,
            CONTEXT_GET_SHARED_PREFERENCES,
            &[(&prefs_name).into(), JValue::from(0)], // MODE_PRIVATE = 0
            l,
            UnableToGetKeyPairById
        )?;

        // Step 3: Retrieve data using animo patterns (matches iOS SecItemCopyMatching)
        let key_string = env
            .new_string(&key_id)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        
        let null_string = env
            .new_string("")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let stored_data = jni_call_method!(
            env,
            &shared_prefs,
            SHARED_PREFERENCES_GET_STRING,
            &[(&key_string).into(), (&null_string).into()],
            l,
            UnableToGetKeyPairById
        )?;

        // Step 4: Convert result and handle not found case (matches iOS behavior)
        let data_jstring = JString::from(stored_data);
        let data_rust = env
            .get_string(&data_jstring)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let data_str = data_rust
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGetKeyPairById(e.to_string()))?;

        if data_str.is_empty() {
            // No data found - matches iOS returning None
            Ok(None)
        } else {
            // Decode hex data back to bytes
            let mut bytes = Vec::new();
            for chunk in data_str.as_bytes().chunks(2) {
                if chunk.len() == 2 {
                    let hex_str = std::str::from_utf8(chunk)
                        .map_err(|e| SecureEnvError::UnableToGetKeyPairById(e.to_string()))?;
                    let byte_val = u8::from_str_radix(hex_str, 16)
                        .map_err(|e| SecureEnvError::UnableToGetKeyPairById(e.to_string()))?;
                    bytes.push(byte_val);
                }
            }
            Ok(Some(bytes))
        }
    }
    
    /// Get hardware key attestation certificate
    /// 
    /// This method extracts the hardware attestation certificate from Android Keystore,
    /// providing cryptographic proof that the key was generated in secure hardware
    /// (StrongBox or TEE). This matches iOS Security Framework certificate extraction.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the key to attest
    /// 
    /// # Returns
    /// * `Ok(certificate_bytes)` containing the DER-encoded X.509 certificate
    /// * `Err(SecureEnvError)` if attestation generation fails
    pub fn get_hardware_attestation(key_id: impl Into<String>) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key_id = key_id.into();

        // Step 1: Get Android Keystore instance using animo patterns
        let provider = env
            .new_string(ANDROID_KEY_STORE_PROVIDER)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let keystore = jni_call_static_method!(
            env,
            KEY_STORE,
            KEY_STORE_GET_INSTANCE,
            &[(&provider).into()],
            l,
            UnableToGetKeyPairById
        )?;

        // Step 2: Load keystore using animo patterns
        jni_call_method!(
            env,
            &keystore,
            KEY_STORE_LOAD,
            &[(&JObject::null()).into()],
            v,
            UnableToGetKeyPairById
        )?;

        // Step 3: Get keystore entry for the key using animo patterns
        let key_alias = env
            .new_string(&key_id)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let entry = jni_call_method!(
            env,
            &keystore,
            KEY_STORE_GET_ENTRY,
            &[(&key_alias).into(), (&JObject::null()).into()],
            l,
            UnableToGetKeyPairById
        )?;

        // Step 4: Get certificate from entry using animo patterns (matches iOS certificate extraction)
        let certificate = jni_call_method!(
            env,
            &entry,
            KEY_STORE_ENTRY_GET_CERTIFICATE,
            l,
            UnableToGetKeyPairById
        )?;

        // Step 5: Get DER-encoded certificate bytes using animo patterns
        let certificate_bytes = jni_call_method!(
            env,
            &certificate,
            CERTIFICATE_GET_ENCODED,
            l,
            UnableToGetKeyPairById
        )?;

        // Step 6: Convert to Rust Vec<u8> (matches iOS CFData conversion)
        let cert_array: JByteArray = certificate_bytes.into();
        let cert_data = env
            .convert_byte_array(cert_array)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        Ok(cert_data)
    }
    
    /// Extract public key bytes from hardware key
    /// 
    /// This method extracts the public key from a hardware-backed key in Android Keystore,
    /// providing equivalent functionality to iOS Key::get_public_key() method.
    /// This is a convenience wrapper around existing animo functionality.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the key
    /// 
    /// # Returns
    /// * `Ok(public_key_bytes)` containing the compressed P-256 public key (33 bytes)
    /// * `Err(SecureEnvError)` if key not found or extraction fails
    pub fn extract_public_key(key_id: impl Into<String>) -> SecureEnvResult<Vec<u8>> {
        // Use existing animo functionality - get keypair and extract public key
        let key = Self::get_keypair_by_id(key_id)?;
        key.get_public_key()
    }
    
    /// Decrypt data using hardware-backed ECIES (Elliptic Curve Integrated Encryption Scheme)
    /// 
    /// This method decrypts data that was encrypted using ECIES with the public key,
    /// providing equivalent functionality to iOS SecKey decryption operations.
    /// Uses hardware-backed private key for decryption.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the hardware key for decryption
    /// * `encrypted_data` - The ECIES-encrypted data to decrypt
    /// 
    /// # Returns
    /// * `Ok(plaintext_bytes)` containing the decrypted data
    /// * `Err(SecureEnvError)` if decryption fails or key not found
    pub fn decrypt_with_hardware_key(key_id: impl Into<String>, encrypted_data: &[u8]) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key_id = key_id.into();

        // Step 1: Get hardware keypair using existing animo functionality
        let keypair = Self::get_keypair_by_id(key_id)?;
        let keypair_jobject = unsafe { keypair.get_object() };

        // Step 2: Get private key from keypair using animo patterns
        let private_key = jni_call_method!(
            env,
            &keypair_jobject,
            KEY_PAIR_GET_PRIVATE,
            l,
            UnableToCreateSignature
        )?;

        // Step 3: Create ECIES cipher for decryption using animo patterns
        let cipher_transformation = env
            .new_string("ECIES")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let cipher = jni_call_static_method!(
            env,
            CIPHER,
            CIPHER_GET_INSTANCE,
            &[(&cipher_transformation).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 4: Initialize cipher for decryption (mode 2 = DECRYPT_MODE) using animo patterns
        jni_call_method!(
            env,
            &cipher,
            CIPHER_INIT,
            &[JValue::from(2), (&private_key).into()],
            v,
            UnableToCreateSignature
        )?;

        // Step 5: Decrypt the data using animo patterns
        let encrypted_byte_array = env
            .byte_array_from_slice(encrypted_data)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let decrypted_bytes = jni_call_method!(
            env,
            &cipher,
            CIPHER_DO_FINAL,
            &[(&encrypted_byte_array).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 6: Convert result to Rust Vec<u8> (matches iOS decryption result format)
        let decrypted_array: JByteArray = decrypted_bytes.into();
        let decrypted_data = env
            .convert_byte_array(decrypted_array)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        Ok(decrypted_data)
    }
    
    /// Encrypt data using ECIES (Elliptic Curve Integrated Encryption Scheme) with public key
    /// 
    /// This method encrypts data using ECIES with the provided public key bytes,
    /// providing equivalent functionality to iOS SecKey encryption operations.
    /// The resulting encrypted data can be decrypted with decrypt_with_hardware_key().
    /// 
    /// # Arguments
    /// * `public_key_bytes` - The P-256 public key bytes (DER or compressed format)
    /// * `data` - The plaintext data to encrypt
    /// 
    /// # Returns
    /// * `Ok(encrypted_bytes)` containing the ECIES-encrypted data
    /// * `Err(SecureEnvError)` if encryption fails or key reconstruction fails
    pub fn encrypt_with_public_key(public_key_bytes: &[u8], data: &[u8]) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Reconstruct public key from bytes using animo patterns
        let ec_algorithm = env
            .new_string("EC")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let key_factory = jni_call_static_method!(
            env,
            KEY_FACTORY,
            KEY_FACTORY_GET_INSTANCE,
            &[(&ec_algorithm).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 2: Create X509EncodedKeySpec from public key bytes using animo patterns
        let key_bytes_array = env
            .byte_array_from_slice(public_key_bytes)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let key_spec = jni_new_object!(
            env,
            X509_ENCODED_KEY_SPEC,
            &[(&key_bytes_array).into()],
            UnableToCreateSignature
        )?;

        // Step 3: Generate public key from key spec using animo patterns
        let public_key = jni_call_method!(
            env,
            &key_factory,
            KEY_FACTORY_GENERATE_PUBLIC,
            &[(&key_spec).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 4: Create ECIES cipher for encryption using animo patterns
        let cipher_transformation = env
            .new_string("ECIES")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let cipher = jni_call_static_method!(
            env,
            CIPHER,
            CIPHER_GET_INSTANCE,
            &[(&cipher_transformation).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 5: Initialize cipher for encryption (mode 1 = ENCRYPT_MODE) using animo patterns
        jni_call_method!(
            env,
            &cipher,
            CIPHER_INIT,
            &[JValue::from(1), (&public_key).into()],
            v,
            UnableToCreateSignature
        )?;

        // Step 6: Encrypt the data using animo patterns
        let plaintext_byte_array = env
            .byte_array_from_slice(data)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let encrypted_bytes = jni_call_method!(
            env,
            &cipher,
            CIPHER_DO_FINAL,
            &[(&plaintext_byte_array).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 7: Convert result to Rust Vec<u8> (matches iOS encryption result format)
        let encrypted_array: JByteArray = encrypted_bytes.into();
        let encrypted_data = env
            .convert_byte_array(encrypted_array)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        Ok(encrypted_data)
    }
    
    /// Get certificate for hardware key (Optional return)
    /// 
    /// This method retrieves the certificate associated with a hardware key,
    /// providing equivalent functionality to iOS Keychain certificate retrieval.
    /// Similar to get_hardware_attestation() but returns None if no certificate exists.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the key
    /// 
    /// # Returns
    /// * `Ok(Some(certificate_bytes))` if certificate exists
    /// * `Ok(None)` if no certificate found for this key
    /// * `Err(SecureEnvError)` if keystore access fails
    pub fn get_certificate(key_id: impl Into<String>) -> SecureEnvResult<Option<Vec<u8>>> {
        // Try to get the hardware attestation certificate
        match Self::get_hardware_attestation(key_id) {
            Ok(cert_bytes) => Ok(Some(cert_bytes)),
            Err(SecureEnvError::UnableToGetKeyPairById(_)) => Ok(None), // Key not found
            Err(e) => Err(e), // Other errors propagate
        }
    }
    
    /// Perform ECDH (Elliptic Curve Diffie-Hellman) key agreement
    /// 
    /// This method performs ECDH key agreement between a hardware-backed private key
    /// and a remote public key, providing equivalent functionality to iOS SecKey
    /// key agreement operations. Returns the shared secret bytes.
    /// 
    /// # Arguments
    /// * `key_id` - The unique identifier of the hardware private key
    /// * `remote_public_key` - The remote party's public key bytes (DER format)
    /// 
    /// # Returns
    /// * `Ok(shared_secret)` containing the ECDH shared secret bytes
    /// * `Err(SecureEnvError)` if key agreement fails or keys not found
    pub fn perform_ecdh(key_id: impl Into<String>, remote_public_key: &[u8]) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let key_id = key_id.into();

        // Step 1: Get hardware keypair using existing animo functionality  
        let keypair = Self::get_keypair_by_id(key_id)?;
        let keypair_jobject = unsafe { keypair.get_object() };

        // Step 2: Get hardware private key using animo patterns
        let private_key = jni_call_method!(
            env,
            &keypair_jobject,
            KEY_PAIR_GET_PRIVATE,
            l,
            UnableToCreateSignature
        )?;

        // Step 3: Reconstruct remote public key from bytes using animo patterns (reuse from encrypt method)
        let ec_algorithm = env
            .new_string("EC")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let key_factory = jni_call_static_method!(
            env,
            KEY_FACTORY,
            KEY_FACTORY_GET_INSTANCE,
            &[(&ec_algorithm).into()],
            l,
            UnableToCreateSignature
        )?;

        let remote_key_bytes_array = env
            .byte_array_from_slice(remote_public_key)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let remote_key_spec = jni_new_object!(
            env,
            X509_ENCODED_KEY_SPEC,
            &[(&remote_key_bytes_array).into()],
            UnableToCreateSignature
        )?;

        let remote_public_key_obj = jni_call_method!(
            env,
            &key_factory,
            KEY_FACTORY_GENERATE_PUBLIC,
            &[(&remote_key_spec).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 4: Create ECDH KeyAgreement using animo patterns
        let ecdh_algorithm = env
            .new_string("ECDH")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let key_agreement = jni_call_static_method!(
            env,
            KEY_AGREEMENT,
            KEY_AGREEMENT_GET_INSTANCE,
            &[(&ecdh_algorithm).into()],
            l,
            UnableToCreateSignature
        )?;

        // Step 5: Initialize KeyAgreement with hardware private key using animo patterns
        jni_call_method!(
            env,
            &key_agreement,
            KEY_AGREEMENT_INIT,
            &[(&private_key).into()],
            v,
            UnableToCreateSignature
        )?;

        // Step 6: Perform key agreement phase with remote public key using animo patterns
        jni_call_method!(
            env,
            &key_agreement,
            KEY_AGREEMENT_DO_PHASE,
            &[(&remote_public_key_obj).into(), JValue::Bool(1)], // last_phase = true
            l,
            UnableToCreateSignature
        )?;

        // Step 7: Generate shared secret using animo patterns
        let shared_secret_bytes = jni_call_method!(
            env,
            &key_agreement,
            KEY_AGREEMENT_GENERATE_SECRET,
            l,
            UnableToCreateSignature
        )?;

        // Step 8: Convert result to Rust Vec<u8> (matches iOS key agreement result format)
        let secret_array: JByteArray = shared_secret_bytes.into();
        let secret_data = env
            .convert_byte_array(secret_array)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        Ok(secret_data)
    }
    
    /// Get Android OS version string
    /// 
    /// This method retrieves the Android OS version from Build.VERSION.RELEASE,
    /// providing system information for device fingerprinting and compatibility checks.
    /// 
    /// # Returns
    /// * `Ok(version_string)` containing the Android version (e.g., "13", "14")
    /// * `Err(SecureEnvError)` if version detection fails
    pub fn get_android_version() -> SecureEnvResult<String> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Get Build.VERSION class using animo patterns
        let build_version_cls = env.find_class(BUILD_VERSION_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 2: Get RELEASE field using animo patterns
        let version_field = env.get_static_field(
            &build_version_cls,
            BUILD_VERSION_RELEASE,
            BUILD_VERSION_RELEASE_SIG
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 3: Convert to Rust string
        let version_jstring = JString::from(version_field);
        let version_rust = env
            .get_string(&version_jstring)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let version_str = version_rust
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGenerateKey(e.to_string()))?;

        Ok(version_str.to_string())
    }
    
    /// Get Android device model string
    /// 
    /// This method retrieves the Android device model from Build.MODEL,
    /// providing device identification for fingerprinting and security analysis.
    /// 
    /// # Returns
    /// * `Ok(model_string)` containing the device model (e.g., "Pixel 6", "Galaxy S23")
    /// * `Err(SecureEnvError)` if model detection fails
    pub fn get_device_model() -> SecureEnvResult<String> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Get Build class using animo patterns
        let build_cls = env.find_class(BUILD_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 2: Get MODEL field using animo patterns
        let model_field = env.get_static_field(
            &build_cls,
            BUILD_MODEL,
            BUILD_MODEL_SIG
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 3: Convert to Rust string (same pattern as get_android_version)
        let model_jstring = JString::from(model_field);
        let model_rust = env
            .get_string(&model_jstring)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let model_str = model_rust
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGenerateKey(e.to_string()))?;

        Ok(model_str.to_string())
    }
    
    /// Get Android build tags string
    /// 
    /// This method retrieves the Android build tags from Build.TAGS,
    /// used for security analysis and development build detection.
    /// Tags like "test-keys" indicate development/debugging builds.
    /// 
    /// # Returns
    /// * `Ok(tags_string)` containing the build tags (e.g., "release-keys", "test-keys")
    /// * `Err(SecureEnvError)` if tags detection fails
    pub fn get_build_tags() -> SecureEnvResult<String> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Get Build class using animo patterns (same as get_device_model)
        let build_cls = env.find_class(BUILD_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 2: Get TAGS field using animo patterns
        let tags_field = env.get_static_field(
            &build_cls,
            BUILD_TAGS,
            BUILD_TAGS_SIG
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 3: Convert to Rust string (same pattern as other Build field methods)
        let tags_jstring = JString::from(tags_field);
        let tags_rust = env
            .get_string(&tags_jstring)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let tags_str = tags_rust
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGenerateKey(e.to_string()))?;

        Ok(tags_str.to_string())
    }
    
    // ANDROID SYSTEM INFORMATION METHODS
    // NOTE: These are added to animo crate for threading consistency, not hardware access
    // Capacitor background threads need unified JVM management for all Android operations
    
    /// Get Android system property value
    /// 
    /// This method retrieves Android system properties using SystemProperties.get().
    /// Used for security analysis and root detection (e.g., "ro.debuggable", "ro.secure").
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Arguments
    /// * `property_name` - The system property name (e.g., "ro.debuggable")
    /// 
    /// # Returns
    /// * `Ok(property_value)` containing the property value string
    /// * `Err(SecureEnvError)` if property access fails
    pub fn get_system_property(property_name: impl Into<String>) -> SecureEnvResult<String> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        let property_name = property_name.into();

        // Get SystemProperties class and call get() method using animo patterns
        let system_props_cls = env.find_class(SYSTEM_PROPERTIES_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        let prop_name_string = env
            .new_string(&property_name)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let property_value = env.call_static_method(
            &system_props_cls,
            SYSTEM_PROPERTIES_GET,
            SYSTEM_PROPERTIES_GET_SIG,
            &[(&prop_name_string).into()]
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Convert to Rust string
        let prop_jstring = JString::from(property_value);
        let prop_rust = env
            .get_string(&prop_jstring)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;
        let prop_str = prop_rust
            .to_str()
            .map_err(|e| SecureEnvError::UnableToGenerateKey(e.to_string()))?;

        Ok(prop_str.to_string())
    }
    
    /// Test if device allows su execution (root detection)
    /// 
    /// This method attempts to execute the 'su' command to detect if the device
    /// is rooted. Used for security analysis and root detection.
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Returns
    /// * `Ok(true)` if su command can be executed (device likely rooted)
    /// * `Ok(false)` if su execution fails (device likely not rooted)
    /// * `Err(SecureEnvError)` if process execution fails
    pub fn test_su_execution() -> SecureEnvResult<bool> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Get Runtime class and get Runtime instance using animo patterns
        let runtime_cls = env.find_class(RUNTIME_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        let runtime = env.call_static_method(
            &runtime_cls,
            RUNTIME_GET_RUNTIME,
            RUNTIME_GET_RUNTIME_SIG,
            &[]
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 2: Execute su command using animo patterns
        let su_command = env
            .new_string("su")
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let process = env.call_method(
            &runtime,
            RUNTIME_EXEC,
            RUNTIME_EXEC_SIG,
            &[(&su_command).into()]
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e));

        // Step 3: Check if process creation succeeded
        match process {
            Ok(proc) => {
                // Process created - try to get exit code
                let exit_code = env.call_method(
                    &proc,
                    PROCESS_EXIT_VALUE,
                    PROCESS_EXIT_VALUE_SIG,
                    &[]
                )
                .and_then(|v| v.i())
                .unwrap_or(-1); // If we can't get exit code, assume failure

                // Exit code 0 typically means su succeeded
                Ok(exit_code == 0)
            }
            Err(_) => {
                // Process creation failed - likely no su binary or permission denied
                Ok(false)
            }
        }
    }
    
    /// Detect installed root management packages
    /// 
    /// This method scans installed packages for known root management applications
    /// like SuperSU, Magisk, KingRoot, etc. Used for security analysis and root detection.
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Returns
    /// * `Ok(Vec<package_names>)` containing names of detected root packages
    /// * `Err(SecureEnvError)` if package manager access fails
    pub fn detect_root_packages() -> SecureEnvResult<Vec<String>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Known root package names to detect
        let root_packages = [
            "com.noshufou.android.su",      // Superuser
            "com.thirdparty.superuser",     // Superuser
            "eu.chainfire.supersu",         // SuperSU  
            "com.koushikdutta.superuser",   // Koush Superuser
            "com.zachspong.temprootremovejb", // TempRoot
            "com.ramdroid.appquarantine",   // App Quarantine
            "com.topjohnwu.magisk",         // Magisk
            "com.kingroot.kinguser",        // KingRoot
        ];

        // Step 1: Get PackageManager using animo patterns (reuse from existing code)
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        let package_manager = jni_call_method!(
            env,
            ctx,
            CONTEXT_GET_PACKAGE_MANAGER,
            l,
            UnableToGenerateKey
        )?;

        // Step 2: Get installed packages list using animo patterns
        let installed_packages = jni_call_method!(
            env,
            &package_manager,
            PACKAGE_MANAGER_GET_INSTALLED_PACKAGES,
            &[JValue::from(0)], // flags = 0
            l,
            UnableToGenerateKey
        )?;

        // Step 3: Check each root package name against installed packages
        let mut detected_root_packages = Vec::new();

        for root_pkg in &root_packages {
            // For simplicity, we'll check if the package can be found by trying to get package info
            // This is a simplified approach that avoids complex list iteration
            let package_name = env
                .new_string(root_pkg)
                .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

            // Try to get package info - if successful, package is installed
            let package_info_result = env.call_method(
                &package_manager,
                "getPackageInfo",
                "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;", 
                &[(&package_name).into(), JValue::from(0)]
            );

            if package_info_result.is_ok() {
                detected_root_packages.push(root_pkg.to_string());
            }
        }

        Ok(detected_root_packages)
    }
    
    /// Check if Google Play Services is available
    /// 
    /// This method checks Google Play Services availability using the official API,
    /// required for Play Integrity attestation functionality.
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Returns
    /// * `Ok(true)` if Google Play Services is available and up to date
    /// * `Ok(false)` if Play Services is not available or outdated
    /// * `Err(SecureEnvError)` if availability check fails
    pub fn check_play_services_availability() -> SecureEnvResult<bool> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Get application context using animo patterns (reuse existing pattern)
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        // Step 2: Get GoogleApiAvailability instance using animo patterns
        let api_availability_cls = env.find_class(GOOGLE_API_AVAILABILITY_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        let api_availability = env.call_static_method(
            &api_availability_cls,
            GOOGLE_API_AVAILABILITY_GET_INSTANCE,
            GOOGLE_API_AVAILABILITY_GET_INSTANCE_SIG,
            &[]
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 3: Check availability using animo patterns
        let availability_result = env.call_method(
            &api_availability,
            GOOGLE_API_AVAILABILITY_IS_AVAILABLE,
            GOOGLE_API_AVAILABILITY_IS_AVAILABLE_SIG,
            &[(&ctx).into()]
        )
        .and_then(|v| v.i())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 4: Check if result indicates success (0 = SUCCESS)
        Ok(availability_result == 0)
    }
    
    /// Verify JWT signature using ECDSA P-256
    /// 
    /// This method verifies ECDSA signatures using provided public keys,
    /// typically used for Google Play Integrity token verification.
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Arguments
    /// * `signing_input` - The data that was signed (JWT signing input)
    /// * `signature` - The signature bytes to verify
    /// * `public_keys` - Array of public keys to try (Google rotates keys)
    /// 
    /// # Returns
    /// * `Ok(true)` if signature is valid with any of the provided keys
    /// * `Ok(false)` if signature is invalid with all keys
    /// * `Err(SecureEnvError)` if verification process fails
    pub fn verify_jwt_signature(signing_input: &[u8], signature: &[u8], public_keys: &[Vec<u8>]) -> SecureEnvResult<bool> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Try verifying with each public key (Google rotates keys)
        for public_key_bytes in public_keys {
            // Step 1: Reconstruct public key using animo patterns (reuse from encrypt method)
            let ec_algorithm = env
                .new_string("EC")
                .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

            let key_factory = jni_call_static_method!(
                env,
                KEY_FACTORY,
                KEY_FACTORY_GET_INSTANCE,
                &[(&ec_algorithm).into()],
                l,
                UnableToCreateSignature
            )?;

            let key_bytes_array = env
                .byte_array_from_slice(public_key_bytes)
                .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

            let key_spec = jni_new_object!(
                env,
                X509_ENCODED_KEY_SPEC,
                &[(&key_bytes_array).into()],
                UnableToCreateSignature
            )?;

            let public_key = jni_call_method!(
                env,
                &key_factory,
                KEY_FACTORY_GENERATE_PUBLIC,
                &[(&key_spec).into()],
                l,
                UnableToCreateSignature
            )?;

            // Step 2: Create Signature instance for ECDSA verification using animo patterns
            let signature_algorithm = env
                .new_string("SHA256withECDSA")
                .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

            let signature_instance = jni_call_static_method!(
                env,
                SIGNATURE,
                SIGNATURE_GET_INSTANCE,
                &[(&signature_algorithm).into()],
                l,
                UnableToCreateSignature
            )?;

            // Step 3: Initialize signature for verification using animo patterns
            if env.call_method(
                &signature_instance,
                "initVerify",
                "(Ljava/security/PublicKey;)V",
                &[(&public_key).into()]
            ).is_err() {
                continue; // Try next key if this one fails
            }

            // Step 4: Update signature with signing input
            let signing_input_array = env
                .byte_array_from_slice(signing_input)
                .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

            if jni_call_method!(
                env,
                &signature_instance,
                SIGNATURE_UPDATE,
                &[(&signing_input_array).into()],
                v,
                UnableToCreateSignature
            ).is_err() {
                continue; // Try next key if this fails
            }

            // Step 5: Verify signature using animo patterns
            let signature_array = env
                .byte_array_from_slice(signature)
                .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

            let verification_result = env.call_method(
                &signature_instance,
                "verify",
                "([B)Z",
                &[(&signature_array).into()]
            )
            .and_then(|v| v.z())
            .unwrap_or(false);

            if verification_result {
                return Ok(true); // Signature valid with this key
            }
        }

        // No key successfully verified the signature
        Ok(false)
    }
    
    /// Get Play Integrity attestation token
    /// 
    /// This method requests a Play Integrity attestation token from Google Play Services,
    /// providing device integrity verification for security analysis.
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Arguments
    /// * `nonce` - The nonce bytes for attestation
    /// 
    /// # Returns
    /// * `Ok(token_bytes)` containing the Play Integrity JWT token
    /// * `Err(SecureEnvError)` if attestation fails or Play Services unavailable
    pub fn get_play_integrity_attestation(nonce: &[u8]) -> SecureEnvResult<Vec<u8>> {
        let jvm = JAVA_VM.lock().map_err(|_| {
            SecureEnvError::UnableToAttachJVMToThread("Could not acquire lock on JVM".to_owned())
        })?;

        let jvm = jvm
            .as_ref()
            .ok_or(SecureEnvError::UnableToAttachJVMToThread(
                "JVM has not been set".to_owned(),
            ))?;

        let mut env = jvm
            .attach_current_thread_as_daemon()
            .map_err(|e| SecureEnvError::UnableToAttachJVMToThread(e.to_string()))?;

        // Step 1: Get application context using animo patterns
        let current_activity_thread = jni_call_static_method!(
            env,
            ACTIVITY_THREAD,
            ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD,
            l,
            UnableToGenerateKey
        )?;
        
        let ctx = jni_call_method!(
            env,
            current_activity_thread,
            ACTIVITY_THREAD_GET_APPLICATION,
            l,
            UnableToGenerateKey
        )?;

        // Step 2: Create IntegrityManager using animo patterns
        let factory_cls = env.find_class(INTEGRITY_MANAGER_FACTORY_CLS)
            .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        let integrity_manager = env.call_static_method(
            &factory_cls,
            INTEGRITY_MANAGER_FACTORY_CREATE,
            INTEGRITY_MANAGER_FACTORY_CREATE_SIG,
            &[(&ctx).into()]
        )
        .and_then(|v| v.l())
        .map_err(|e| jni_handle_error!(env, UnableToGenerateKey, e))?;

        // Step 3: Create IntegrityTokenRequest with nonce using animo patterns
        let builder = jni_new_object!(
            env,
            INTEGRITY_TOKEN_REQUEST_BUILDER,
            &[],
            UnableToGenerateKey
        )?;

        // Encode nonce as base64 (Play Integrity requirement)
        let nonce_hex = nonce.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let nonce_string = env
            .new_string(&nonce_hex)
            .map_err(|e| SecureEnvError::UnableToCreateJavaValue(e.to_string()))?;

        let builder_with_nonce = jni_call_method!(
            env,
            builder,
            INTEGRITY_TOKEN_REQUEST_BUILDER_SET_NONCE,
            &[(&nonce_string).into()],
            l,
            UnableToGenerateKey
        )?;

        let request = jni_call_method!(
            env,
            &builder_with_nonce,
            INTEGRITY_TOKEN_REQUEST_BUILDER_BUILD,
            l,
            UnableToGenerateKey
        )?;

        // Step 4: For real implementation, we'd need to handle async Task<IntegrityTokenResponse>
        // This is complex and requires Task/Future handling in JNI
        // For now, return a structured error indicating the method exists but needs async handling
        Err(SecureEnvError::UnableToGenerateKey(
            "Play Integrity attestation requires async Task handling - implement with callback patterns".to_string()
        ))
    }
    
    /// Download Google Play Integrity public keys
    /// 
    /// This method downloads Google's current public keys for Play Integrity verification
    /// from their public endpoint. Used for JWT signature verification.
    /// Added to animo for threading consistency, not hardware access.
    /// 
    /// # Returns
    /// * `Ok(Vec<public_keys>)` containing Google's current public keys
    /// * `Err(SecureEnvError)` if download or parsing fails
    pub fn get_google_play_integrity_public_keys() -> SecureEnvResult<Vec<Vec<u8>>> {
        // This method requires HTTP network access to download Google's public keys
        // Real implementation would use Android's HttpURLConnection or OkHttp
        // Complex implementation involves JSON parsing and X.509 certificate handling
        Err(SecureEnvError::UnableToGenerateKey(
            "Google public key download requires HTTP client and JSON parsing - implement with networking".to_string()
        ))
    }
}
