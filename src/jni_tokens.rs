pub static STRING_CLS: &str = "java/lang/String";

pub static EXCEPTION_TO_STRING: &str = "toString";
pub static EXCEPTION_TO_STRING_SIG: &str = "()Ljava/lang/String;";

pub static EC_ALGORITHM: &str = "EC";
pub static ANDROID_KEY_STORE_PROVIDER: &str = "AndroidKeyStore";
pub static SHA256_WITH_ECDSA_ALGO: &str = "SHA256withECDSA";

// Context

pub static CONTEXT_GET_PACKAGE_MANAGER: &str = "getPackageManager";
pub static CONTEXT_GET_PACKAGE_MANAGER_SIG: &str = "()Landroid/content/pm/PackageManager;";

// Package manager

pub static PACKAGE_MANAGER_HAS_SYSTEM_FEATURE: &str = "hasSystemFeature";
pub static PACKAGE_MANAGER_HAS_SYSTEM_FEATURE_SIG: &str = "(Ljava/lang/String;I)Z";

// Key Properties

pub static KEY_PROPERTIES_CLS: &str = "android/security/keystore/KeyProperties";

pub static KEY_PROPERTIES_AUTH_BIOMETRIC_STRONG: &str = "AUTH_BIOMETRIC_STRONG";
pub static KEY_PROPERTIES_AUTH_BIOMETRIC_STRONG_SIG: &str = "I";

pub static KEY_PROPERTIES_PURPOSE_SIGN: &str = "PURPOSE_SIGN";
pub static KEY_PROPERTIES_PURPOSE_SIGN_SIG: &str = "I";

pub static KEY_PROPERTIES_DIGEST_SHA256: &str = "DIGEST_SHA256";
pub static KEY_PROPERTIES_DIGEST_SHA256_SIG: &str = "Ljava/lang/String;";

// Key Gen Parameter Spec Builder

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_CLS: &str =
    "android/security/keystore/KeyGenParameterSpec$Builder";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_CTOR_SIG: &str = "(Ljava/lang/String;I)V";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_DIGESTS: &str = "setDigests";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_DIGESTS_SIG: &str =
    "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_KEY_SIZE: &str = "setKeySize";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_KEY_SIZE_SIG: &str =
    "(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_USER_AUTHENTICATION_REQUIRED: &str =
    "setUserAuthenticationRequired";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_USER_AUTHENTICATION_REQUIRED_SIG: &str =
    "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_INVALIDATED_BY_BIOMETRIC_ENROLLMENT: &str =
    "setInvalidatedByBiometricEnrollment";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_INVALIDATED_BY_BIOMETRIC_ENROLLMENT_SIG: &str =
    "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_USER_AUTHENTICATION_PARAMETERS: &str =
    "setUserAuthenticationParameters";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_USER_AUTHENTICATION_PARAMETERS_SIG: &str =
    "(II)Landroid/security/keystore/KeyGenParameterSpec$Builder;";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_IS_STRONG_BOX_BACKED: &str = "setIsStrongBoxBacked";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_SET_IS_STRONG_BOX_BACKED_SIG: &str =
    "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;";

pub static KEY_GEN_PARAMETER_SPEC_BUILDER_BUILD: &str = "build";
pub static KEY_GEN_PARAMETER_SPEC_BUILDER_BUILD_SIG: &str =
    "()Landroid/security/keystore/KeyGenParameterSpec;";

// Key Pair Generator

pub static KEY_PAIR_GENERATOR_CLS: &str = "java/security/KeyPairGenerator";

pub static KEY_PAIR_GENERATOR_GET_INSTANCE: &str = "getInstance";
pub static KEY_PAIR_GENERATOR_GET_INSTANCE_SIG: &str =
    "(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;";

pub static KEY_PAIR_GENERATOR_INITIALIZE: &str = "initialize";
pub static KEY_PAIR_GENERATOR_INITIALIZE_SIG: &str =
    "(Ljava/security/spec/AlgorithmParameterSpec;)V";

pub static KEY_PAIR_GENERATOR_GENERATE_KEY_PAIR: &str = "generateKeyPair";
pub static KEY_PAIR_GENERATOR_GENERATE_KEY_PAIR_SIG: &str = "()Ljava/security/KeyPair;";

// Key Store

pub static KEY_STORE_CLS: &str = "java/security/KeyStore";

pub static KEY_STORE_GET_INSTANCE: &str = "getInstance";
pub static KEY_STORE_GET_INSTANCE_SIG: &str = "(Ljava/lang/String;)Ljava/security/KeyStore;";

pub static KEY_STORE_LOAD: &str = "load";
pub static KEY_STORE_LOAD_SIG: &str = "(Ljava/security/KeyStore$LoadStoreParameter;)V";

pub static KEY_STORE_GET_ENTRY: &str = "getEntry";
pub static KEY_STORE_GET_ENTRY_SIG: &str = "(Ljava/lang/String;Ljava/security/KeyStore$ProtectionParameter;)Ljava/security/KeyStore$Entry;";

// Key Store Entry

pub static KEY_STORE_ENTRY_GET_PRIVATE_KEY: &str = "getPrivateKey";
pub static KEY_STORE_ENTRY_GET_PRIVATE_KEY_SIG: &str = "()Ljava/security/PrivateKey;";

pub static KEY_STORE_ENTRY_GET_CERTIFICATE: &str = "getCertificate";
pub static KEY_STORE_ENTRY_GET_CERTIFICATE_SIG: &str = "()Ljava/security/cert/Certificate;";

// Certificate

pub static CERTIFICATE_GET_PUBLIC_KEY: &str = "getPublicKey";
pub static CERTIFICATE_GET_PUBLIC_KEY_SIG: &str = "()Ljava/security/PublicKey;";

// Key Pair

pub static KEY_PAIR_CLS: &str = "java/security/KeyPair";
pub static KEY_PAIR_CTOR_SIG: &str = "(Ljava/security/PublicKey;Ljava/security/PrivateKey;)V";

pub static KEY_PAIR_GET_PUBLIC: &str = "getPublic";
pub static KEY_PAIR_GET_PUBLIC_SIG: &str = "()Ljava/security/PublicKey;";

pub static KEY_PAIR_GET_PRIVATE: &str = "getPrivate";
pub static KEY_PAIR_GET_PRIVATE_SIG: &str = "()Ljava/security/PrivateKey;";

// Public Key

pub static PUBLIC_KEY_GET_ENCODED: &str = "getEncoded";
pub static PUBLIC_KEY_GET_ENCODED_SIG: &str = "()[B";

pub static PUBLIC_KEY_GET_FORMAT: &str = "getFormat";
pub static PUBLIC_KEY_GET_FORMAT_SIG: &str = "()Ljava/lang/String;";

// Signature

pub static SIGNATURE_CLS: &str = "java/security/Signature";

pub static SIGNATURE_GET_INSTANCE: &str = "getInstance";
pub static SIGNATURE_GET_INSTANCE_SIG: &str = "(Ljava/lang/String;)Ljava/security/Signature;";

pub static SIGNATURE_INIT_SIGN: &str = "initSign";
pub static SIGNATURE_INIT_SIGN_SIG: &str = "(Ljava/security/PrivateKey;)V";

pub static SIGNATURE_UPDATE: &str = "update";
pub static SIGNATURE_UPDATE_SIG: &str = "([B)V";

pub static SIGNATURE_SIGN: &str = "sign";
pub static SIGNATURE_SIGN_SIG: &str = "()[B";

pub static ACTIVITY_THREAD_CLS: &str = "android/app/ActivityThread";

pub static ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD: &str = "currentActivityThread";
pub static ACTIVITY_THREAD_GET_CURRENT_ACTIVITY_THREAD_SIG: &str = "()Landroid/app/ActivityThread;";

pub static ACTIVITY_THREAD_GET_APPLICATION: &str = "getApplication";
pub static ACTIVITY_THREAD_GET_APPLICATION_SIG: &str = "()Landroid/app/Application;";

// Additional KeyStore methods for GetTrusted extensions

pub static KEY_STORE_DELETE_ENTRY: &str = "deleteEntry";
pub static KEY_STORE_DELETE_ENTRY_SIG: &str = "(Ljava/lang/String;)V";

// Android Build class for device detection

pub static BUILD_CLS: &str = "android/os/Build";

pub static BUILD_MODEL: &str = "MODEL";
pub static BUILD_MODEL_SIG: &str = "Ljava/lang/String;";

pub static BUILD_TAGS: &str = "TAGS";
pub static BUILD_TAGS_SIG: &str = "Ljava/lang/String;";

// Android Build.VERSION class

pub static BUILD_VERSION_CLS: &str = "android/os/Build$VERSION";

pub static BUILD_VERSION_RELEASE: &str = "RELEASE";
pub static BUILD_VERSION_RELEASE_SIG: &str = "Ljava/lang/String;";

// Android Settings.Secure for device ID generation

pub static SETTINGS_SECURE_CLS: &str = "android/provider/Settings$Secure";

pub static SETTINGS_SECURE_GET_STRING: &str = "getString";
pub static SETTINGS_SECURE_GET_STRING_SIG: &str = "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;";

pub static SETTINGS_SECURE_ANDROID_ID: &str = "ANDROID_ID";
pub static SETTINGS_SECURE_ANDROID_ID_SIG: &str = "Ljava/lang/String;";

// Context.getContentResolver() for Settings access

pub static CONTEXT_GET_CONTENT_RESOLVER: &str = "getContentResolver";
pub static CONTEXT_GET_CONTENT_RESOLVER_SIG: &str = "()Landroid/content/ContentResolver;";

// AES Key Generation and Encryption for store_encrypted_data()

pub static KEY_GENERATOR_CLS: &str = "javax/crypto/KeyGenerator";

pub static KEY_GENERATOR_GET_INSTANCE: &str = "getInstance";
pub static KEY_GENERATOR_GET_INSTANCE_SIG: &str = "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;";

pub static KEY_GENERATOR_INIT: &str = "init";
pub static KEY_GENERATOR_INIT_SIG: &str = "(Ljava/security/spec/AlgorithmParameterSpec;)V";

pub static KEY_GENERATOR_GENERATE_KEY: &str = "generateKey";
pub static KEY_GENERATOR_GENERATE_KEY_SIG: &str = "()Ljavax/crypto/SecretKey;";

// Cipher for encryption/decryption

pub static CIPHER_CLS: &str = "javax/crypto/Cipher";

pub static CIPHER_GET_INSTANCE: &str = "getInstance";
pub static CIPHER_GET_INSTANCE_SIG: &str = "(Ljava/lang/String;)Ljavax/crypto/Cipher;";

pub static CIPHER_INIT: &str = "init";
pub static CIPHER_INIT_SIG: &str = "(ILjava/security/Key;)V";

pub static CIPHER_DO_FINAL: &str = "doFinal";
pub static CIPHER_DO_FINAL_SIG: &str = "([B)[B";

// SharedPreferences for secure storage

pub static CONTEXT_GET_SHARED_PREFERENCES: &str = "getSharedPreferences";
pub static CONTEXT_GET_SHARED_PREFERENCES_SIG: &str = "(Ljava/lang/String;I)Landroid/content/SharedPreferences;";

pub static SHARED_PREFERENCES_EDIT: &str = "edit";
pub static SHARED_PREFERENCES_EDIT_SIG: &str = "()Landroid/content/SharedPreferences$Editor;";

pub static SHARED_PREFERENCES_GET_STRING: &str = "getString";
pub static SHARED_PREFERENCES_GET_STRING_SIG: &str = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";

pub static SHARED_PREFERENCES_EDITOR_PUT_STRING: &str = "putString";
pub static SHARED_PREFERENCES_EDITOR_PUT_STRING_SIG: &str = "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;";

pub static SHARED_PREFERENCES_EDITOR_APPLY: &str = "apply";
pub static SHARED_PREFERENCES_EDITOR_APPLY_SIG: &str = "()V";

// Certificate operations for hardware attestation

pub static CERTIFICATE_GET_ENCODED: &str = "getEncoded";
pub static CERTIFICATE_GET_ENCODED_SIG: &str = "()[B";

// KeyFactory for reconstructing public keys from bytes

pub static KEY_FACTORY_CLS: &str = "java/security/KeyFactory";

pub static KEY_FACTORY_GET_INSTANCE: &str = "getInstance";
pub static KEY_FACTORY_GET_INSTANCE_SIG: &str = "(Ljava/lang/String;)Ljava/security/KeyFactory;";

pub static KEY_FACTORY_GENERATE_PUBLIC: &str = "generatePublic";
pub static KEY_FACTORY_GENERATE_PUBLIC_SIG: &str = "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;";

// X509EncodedKeySpec for public key reconstruction

pub static X509_ENCODED_KEY_SPEC_CLS: &str = "java/security/spec/X509EncodedKeySpec";
pub static X509_ENCODED_KEY_SPEC_CTOR_SIG: &str = "([B)V";

// KeyAgreement for ECDH key agreement

pub static KEY_AGREEMENT_CLS: &str = "javax/crypto/KeyAgreement";

pub static KEY_AGREEMENT_GET_INSTANCE: &str = "getInstance";
pub static KEY_AGREEMENT_GET_INSTANCE_SIG: &str = "(Ljava/lang/String;)Ljavax/crypto/KeyAgreement;";

pub static KEY_AGREEMENT_INIT: &str = "init";
pub static KEY_AGREEMENT_INIT_SIG: &str = "(Ljava/security/Key;)V";

pub static KEY_AGREEMENT_DO_PHASE: &str = "doPhase";
pub static KEY_AGREEMENT_DO_PHASE_SIG: &str = "(Ljava/security/Key;Z)Ljava/security/Key;";

pub static KEY_AGREEMENT_GENERATE_SECRET: &str = "generateSecret";
pub static KEY_AGREEMENT_GENERATE_SECRET_SIG: &str = "()[B";

// SystemProperties for system property access (Android system info, not hardware)
// NOTE: Added to animo for threading consistency - Capacitor background threads
// need unified JVM management for both hardware and system operations

pub static SYSTEM_PROPERTIES_CLS: &str = "android/os/SystemProperties";

pub static SYSTEM_PROPERTIES_GET: &str = "get";
pub static SYSTEM_PROPERTIES_GET_SIG: &str = "(Ljava/lang/String;)Ljava/lang/String;";

// Runtime and Process for su execution testing (security analysis, not hardware)

pub static RUNTIME_CLS: &str = "java/lang/Runtime";

pub static RUNTIME_GET_RUNTIME: &str = "getRuntime";
pub static RUNTIME_GET_RUNTIME_SIG: &str = "()Ljava/lang/Runtime;";

pub static RUNTIME_EXEC: &str = "exec";
pub static RUNTIME_EXEC_SIG: &str = "(Ljava/lang/String;)Ljava/lang/Process;";

pub static PROCESS_WAIT_FOR: &str = "waitFor";
pub static PROCESS_WAIT_FOR_SIG: &str = "()I";

pub static PROCESS_EXIT_VALUE: &str = "exitValue";
pub static PROCESS_EXIT_VALUE_SIG: &str = "()I";

// PackageManager for root package detection (security analysis, not hardware)

pub static PACKAGE_MANAGER_GET_INSTALLED_PACKAGES: &str = "getInstalledPackages";
pub static PACKAGE_MANAGER_GET_INSTALLED_PACKAGES_SIG: &str = "(I)Ljava/util/List;";

pub static PACKAGE_INFO_CLS: &str = "android/content/pm/PackageInfo";

pub static PACKAGE_INFO_PACKAGE_NAME: &str = "packageName";
pub static PACKAGE_INFO_PACKAGE_NAME_SIG: &str = "Ljava/lang/String;";

// List operations for package iteration

pub static LIST_SIZE: &str = "size";
pub static LIST_SIZE_SIG: &str = "()I";

pub static LIST_GET: &str = "get";
pub static LIST_GET_SIG: &str = "(I)Ljava/lang/Object;";

// Google Play Services availability check (security analysis, not hardware)

pub static GOOGLE_API_AVAILABILITY_CLS: &str = "com/google/android/gms/common/GoogleApiAvailability";

pub static GOOGLE_API_AVAILABILITY_GET_INSTANCE: &str = "getInstance";
pub static GOOGLE_API_AVAILABILITY_GET_INSTANCE_SIG: &str = "()Lcom/google/android/gms/common/GoogleApiAvailability;";

pub static GOOGLE_API_AVAILABILITY_IS_AVAILABLE: &str = "isGooglePlayServicesAvailable";
pub static GOOGLE_API_AVAILABILITY_IS_AVAILABLE_SIG: &str = "(Landroid/content/Context;)I";

// Play Integrity API for attestation (complex Google Play Services integration)

pub static INTEGRITY_MANAGER_FACTORY_CLS: &str = "com/google/android/play/core/integrity/IntegrityManagerFactory";

pub static INTEGRITY_MANAGER_FACTORY_CREATE: &str = "create";
pub static INTEGRITY_MANAGER_FACTORY_CREATE_SIG: &str = "(Landroid/content/Context;)Lcom/google/android/play/core/integrity/IntegrityManager;";

pub static INTEGRITY_TOKEN_REQUEST_BUILDER_CLS: &str = "com/google/android/play/core/integrity/IntegrityTokenRequest$Builder";
pub static INTEGRITY_TOKEN_REQUEST_BUILDER_CTOR_SIG: &str = "()V";

pub static INTEGRITY_TOKEN_REQUEST_BUILDER_SET_NONCE: &str = "setNonce";
pub static INTEGRITY_TOKEN_REQUEST_BUILDER_SET_NONCE_SIG: &str = "(Ljava/lang/String;)Lcom/google/android/play/core/integrity/IntegrityTokenRequest$Builder;";

pub static INTEGRITY_TOKEN_REQUEST_BUILDER_BUILD: &str = "build";
pub static INTEGRITY_TOKEN_REQUEST_BUILDER_BUILD_SIG: &str = "()Lcom/google/android/play/core/integrity/IntegrityTokenRequest;";

