//! Windows Data Protection API (DPAPI) wrapper for sealing the local master key.
//!
//! On non-Windows targets (e.g. headless Ubuntu 24 server), callers rely on strict
//! POSIX `0600`/`0700` filesystem permissions enforced by [`crate::security::acl`].

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize as _, Zeroizing};

    use crate::error::CoreError;

    const DPAPI_ENTROPY: &[u8] = b"RivalsRevive.DPAPI.v1";

    struct LocalAllocGuard {
        ptr: *mut u8,
        len: usize,
        zeroize_on_drop: bool,
    }

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `ptr` was returned by Windows DPAPI (`CryptProtectData` or
                // `CryptUnprotectData`) and is valid for `len` writable bytes.
                unsafe {
                    if self.zeroize_on_drop {
                        let slice = std::slice::from_raw_parts_mut(self.ptr, self.len);
                        slice.zeroize();
                    }
                    LocalFree(self.ptr.cast());
                }
            }
        }
    }

    fn make_blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, CoreError> {
        let cb_data =
            u32::try_from(bytes.len()).map_err(|_| CoreError::Crypto("DPAPI input too large"))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: cb_data,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let input = make_blob(plaintext)?;
        let entropy = make_blob(DPAPI_ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: All input blobs remain valid for the duration of the synchronous FFI call;
        // output buffer ownership is immediately wrapped in `LocalAllocGuard`.
        let status = unsafe {
            CryptProtectData(
                &raw const input,
                ptr::null(),
                &raw const entropy,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        };
        if status == 0 || output.pbData.is_null() {
            return Err(CoreError::Crypto("CryptProtectData failed"));
        }

        let len = usize::try_from(output.cbData)
            .map_err(|_| CoreError::Crypto("DPAPI output length overflow"))?;
        let guard = LocalAllocGuard {
            ptr: output.pbData,
            len,
            zeroize_on_drop: false,
        };
        // SAFETY: `guard.ptr` points to `len` initialized bytes owned by us until `guard` drops.
        let bytes = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec();
        Ok(bytes)
    }

    pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let input = make_blob(ciphertext)?;
        let entropy = make_blob(DPAPI_ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: All input blobs remain valid for the duration of the synchronous FFI call;
        // output buffer is wiped and freed by `LocalAllocGuard`.
        let status = unsafe {
            CryptUnprotectData(
                &raw const input,
                ptr::null_mut(),
                &raw const entropy,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        };
        if status == 0 || output.pbData.is_null() {
            return Err(CoreError::DecryptionFailed);
        }

        let len = usize::try_from(output.cbData)
            .map_err(|_| CoreError::Crypto("DPAPI output length overflow"))?;
        let guard = LocalAllocGuard {
            ptr: output.pbData,
            len,
            zeroize_on_drop: true,
        };
        // SAFETY: `guard.ptr` points to `len` initialized bytes owned by us until `guard` drops.
        let plain =
            Zeroizing::new(unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec());
        Ok(plain)
    }
}

/// Protects `plaintext` with the current Windows user's DPAPI key.
///
/// # Errors
/// Returns [`CoreError::Crypto`] if DPAPI encryption fails.
#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, crate::error::CoreError> {
    platform::dpapi_protect(plaintext)
}

/// Unprotects a blob previously sealed with [`dpapi_protect`].
///
/// # Errors
/// Returns [`CoreError::DecryptionFailed`] if the blob is invalid, corrupted, or belongs
/// to a different Windows user.
#[cfg(windows)]
pub fn dpapi_unprotect(
    ciphertext: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::error::CoreError> {
    platform::dpapi_unprotect(ciphertext)
}
