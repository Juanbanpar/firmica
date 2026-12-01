//! OpenSSL SafeBag declarations and ownership of stacks returned by unpacking.

use super::{ffi, Error};
use std::{
    ffi::{c_char, c_int, c_void},
    ptr::NonNull,
};

pub(super) enum Bag {}

unsafe extern "C" {
    pub(super) fn PKCS12_mac_present(pfx: *const ffi::PKCS12) -> c_int;
    pub(super) fn PKCS12_verify_mac(
        pfx: *mut ffi::PKCS12,
        password: *const c_char,
        len: c_int,
    ) -> c_int;
    pub(super) fn PKCS12_unpack_authsafes(pfx: *const ffi::PKCS12) -> *mut ffi::OPENSSL_STACK;
    pub(super) fn PKCS12_unpack_p7data(safe: *mut ffi::PKCS7) -> *mut ffi::OPENSSL_STACK;
    pub(super) fn PKCS12_unpack_p7encdata(
        safe: *mut ffi::PKCS7,
        password: *const c_char,
        len: c_int,
    ) -> *mut ffi::OPENSSL_STACK;
    pub(super) fn PKCS12_SAFEBAG_free(bag: *mut Bag);
    pub(super) fn PKCS12_SAFEBAG_get_nid(bag: *const Bag) -> c_int;
    pub(super) fn PKCS12_SAFEBAG_get_bag_nid(bag: *const Bag) -> c_int;
    pub(super) fn PKCS12_SAFEBAG_get0_safes(bag: *const Bag) -> *const ffi::OPENSSL_STACK;
    pub(super) fn PKCS12_SAFEBAG_get0_p8inf(bag: *const Bag) -> *const ffi::PKCS8_PRIV_KEY_INFO;
    pub(super) fn PKCS12_SAFEBAG_get1_cert(bag: *const Bag) -> *mut ffi::X509;
    pub(super) fn PKCS12_SAFEBAG_get0_attrs(bag: *const Bag) -> *const ffi::OPENSSL_STACK;
    pub(super) fn PKCS12_decrypt_skey(
        bag: *const Bag,
        password: *const c_char,
        len: c_int,
    ) -> *mut ffi::PKCS8_PRIV_KEY_INFO;
}

// OpenSSL owns the objects in these two stack types. Borrowed nested stacks
// belong to their containing bag and are never freed independently.
pub(super) struct OwnedStack {
    pub(super) ptr: NonNull<ffi::OPENSSL_STACK>,
    free: unsafe extern "C" fn(*mut c_void),
}

impl OwnedStack {
    pub(super) fn new(
        ptr: *mut ffi::OPENSSL_STACK,
        free: unsafe extern "C" fn(*mut c_void),
    ) -> Option<Self> {
        Some(Self {
            ptr: NonNull::new(ptr)?,
            free,
        })
    }
}

impl Drop for OwnedStack {
    fn drop(&mut self) {
        unsafe { ffi::OPENSSL_sk_pop_free(self.ptr.as_ptr(), Some(self.free)) };
    }
}

pub(super) unsafe extern "C" fn free_safe(safe: *mut c_void) {
    unsafe { ffi::PKCS7_free(safe.cast()) };
}

pub(super) unsafe extern "C" fn free_bag(bag: *mut c_void) {
    unsafe { PKCS12_SAFEBAG_free(bag.cast()) };
}

pub(super) fn stack_len(stack: *const ffi::OPENSSL_STACK) -> Result<usize, Error> {
    if stack.is_null() {
        return Err(Error::InvalidContainer);
    }
    usize::try_from(unsafe { ffi::OPENSSL_sk_num(stack) }).map_err(|_| Error::InvalidContainer)
}

pub(super) fn at<T>(stack: *const ffi::OPENSSL_STACK, index: usize) -> Result<NonNull<T>, Error> {
    NonNull::new(unsafe { ffi::OPENSSL_sk_value(stack, index as c_int) }.cast())
        .ok_or(Error::InvalidContainer)
}
