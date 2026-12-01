use super::{ffi, Bag, Error, Pkcs12};
use crate::pbe::{Algorithm, Pbes2, Pbkdf2, PBES2, PBKDF2};
use der::{
    asn1::{ObjectIdentifier, OctetStringRef},
    Decode, Sequence,
};
use foreign_types::ForeignType;
use std::ptr::{self, NonNull};

const MAX_ITERATIONS: u64 = 1_000_000;
const MAX_TOTAL_ITERATIONS: u64 = 4 * MAX_ITERATIONS;
const MAX_SALT_BYTES: usize = 1024;
const MAX_ALGORITHM_BYTES: usize = 4096;

const PBMAC1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.14");
const CLASSIC_MAC: [ObjectIdentifier; 7] = [
    ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.5"),
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.6"),
];
const LEGACY_PBE: [ObjectIdentifier; 12] = [
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.1"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.2"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.4"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.5"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.6"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.1"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.3"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.4"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.6"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.10"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.11"),
];

enum X509Sig {}

unsafe extern "C" {
    fn PKCS12_get0_mac(
        mac: *mut *const ffi::ASN1_OCTET_STRING,
        algorithm: *mut *const ffi::X509_ALGOR,
        salt: *mut *const ffi::ASN1_OCTET_STRING,
        iterations: *mut *const ffi::ASN1_INTEGER,
        pfx: *const ffi::PKCS12,
    );
    fn ASN1_INTEGER_get_uint64(value: *mut u64, integer: *const ffi::ASN1_INTEGER) -> i32;
    fn PKCS12_SAFEBAG_get0_pkcs8(bag: *const Bag) -> *const X509Sig;
    fn X509_SIG_get0(
        sig: *const X509Sig,
        algorithm: *mut *const ffi::X509_ALGOR,
        digest: *mut *const ffi::ASN1_OCTET_STRING,
    );
    fn i2d_X509_ALGOR(
        algorithm: *const ffi::X509_ALGOR,
        output: *mut *mut std::ffi::c_uchar,
    ) -> i32;
}

// This supplements the worker deadline by bounding format-controlled KDF work.
// OpenSSL still selects the implementation and can reject unsupported algorithms.
#[derive(Default)]
pub(super) struct Budget(u64);

impl Budget {
    fn charge(&mut self, iterations: u64, attempts: u64) -> Result<(), Error> {
        if !(1..=MAX_ITERATIONS).contains(&iterations) {
            return Err(Error::InvalidContainer);
        }
        let total = self.0 + iterations * attempts;
        if total > MAX_TOTAL_ITERATIONS {
            return Err(Error::InvalidContainer);
        }
        self.0 = total;
        Ok(())
    }

    pub(super) fn mac(&mut self, pfx: &Pkcs12, attempts: u64) -> Result<(), Error> {
        if unsafe { super::PKCS12_mac_present(pfx.as_ptr()) } == 0 {
            return Ok(());
        }
        let mut algorithm = ptr::null();
        let mut salt = ptr::null();
        let mut iterations = ptr::null();
        let mut count = 1; // RFC 7292's default when the integer is absent.
                           // SAFETY: pfx owns all borrowed outputs, which are inspected before it is dropped.
        unsafe {
            PKCS12_get0_mac(
                ptr::null_mut(),
                &mut algorithm,
                &mut salt,
                &mut iterations,
                pfx.as_ptr(),
            );
            if salt.is_null()
                || ffi::ASN1_STRING_length(salt.cast()) as usize > MAX_SALT_BYTES
                || (!iterations.is_null() && ASN1_INTEGER_get_uint64(&mut count, iterations) != 1)
            {
                return Err(Error::InvalidContainer);
            }
        }
        let encoded = algorithm_der(algorithm)?;
        let algorithm = Algorithm::from_der(&encoded).map_err(|_| Error::InvalidContainer)?;
        if algorithm.oid == PBMAC1 {
            // PBMAC1 derives the key using its own parameters, not the
            // surrounding MacData iteration and salt fields.
            let parameters = algorithm.parameters.ok_or(Error::InvalidContainer)?;
            let parameters: Pbes2<'_> = parameters
                .decode_as()
                .map_err(|_| Error::InvalidContainer)?;
            let iterations =
                pbkdf2_iterations(parameters.derivation).map_err(|_| Error::InvalidContainer)?;
            return self.charge(iterations, attempts);
        }
        if !CLASSIC_MAC.contains(&algorithm.oid) {
            return Err(Error::InvalidContainer);
        }
        self.charge(count, attempts)
    }

    pub(super) fn encrypted_safe(&mut self, safe: NonNull<ffi::PKCS7>) -> Result<(), Error> {
        // SAFETY: the owner keeps PKCS7 alive. The caller checked the encrypted
        // content type before selecting this union member.
        let algorithm = unsafe {
            safe.as_ref()
                .d
                .encrypted
                .as_ref()
                .and_then(|value| value.enc_data.as_ref())
                .map(|value| value.algorithm)
                .ok_or(Error::InvalidContainer)?
        };
        self.encryption(algorithm)
    }

    pub(super) fn shrouded_key(&mut self, bag: NonNull<Bag>) -> Result<(), Error> {
        let mut algorithm = ptr::null();
        // SAFETY: the owning stack keeps this shrouded-key bag and its X509_SIG
        // alive during inspection. X509_SIG_get0 only lends its fields.
        unsafe {
            let protected = PKCS12_SAFEBAG_get0_pkcs8(bag.as_ptr());
            if protected.is_null() {
                return Err(Error::InvalidContainer);
            }
            X509_SIG_get0(protected, &mut algorithm, ptr::null_mut());
        }
        self.encryption(algorithm)
    }

    fn encryption(&mut self, algorithm: *const ffi::X509_ALGOR) -> Result<(), Error> {
        let encoded = algorithm_der(algorithm)?;
        let iterations = encryption_iterations(&encoded).map_err(|_| Error::InvalidContainer)?;
        self.charge(iterations, 1)
    }
}

fn algorithm_der(algorithm: *const ffi::X509_ALGOR) -> Result<Vec<u8>, Error> {
    if algorithm.is_null() {
        return Err(Error::InvalidContainer);
    }
    // SAFETY: callers supply a live, borrowed X509_ALGOR. The null output
    // queries the size, then the second call writes into an equally sized buffer.
    let length = unsafe { i2d_X509_ALGOR(algorithm, ptr::null_mut()) };
    let length = usize::try_from(length).map_err(|_| Error::InvalidContainer)?;
    if length == 0 || length > MAX_ALGORITHM_BYTES {
        return Err(Error::InvalidContainer);
    }
    let mut der = vec![0; length];
    let mut output = der.as_mut_ptr();
    if unsafe { i2d_X509_ALGOR(algorithm, &mut output) } != length as i32 {
        return Err(Error::InvalidContainer);
    }
    Ok(der)
}

#[derive(Sequence)]
struct LegacyPbe<'a> {
    salt: OctetStringRef<'a>,
    iterations: u64,
}

fn valid_salt(length: usize) -> bool {
    (1..=MAX_SALT_BYTES).contains(&length)
}

fn encryption_iterations(bytes: &[u8]) -> Result<u64, der::Error> {
    let invalid = || der::Tag::Sequence.value_error();
    let algorithm = Algorithm::from_der(bytes)?;
    let parameters = algorithm.parameters.ok_or_else(invalid)?;
    if algorithm.oid == PBES2 {
        let parameters: Pbes2<'_> = parameters.decode_as()?;
        pbkdf2_iterations(parameters.derivation)
    } else if LEGACY_PBE.contains(&algorithm.oid) {
        let legacy: LegacyPbe<'_> = parameters.decode_as()?;
        if !valid_salt(legacy.salt.as_bytes().len()) {
            return Err(invalid());
        }
        Ok(legacy.iterations)
    } else {
        Err(invalid())
    }
}

fn pbkdf2_iterations(kdf: Algorithm<'_>) -> Result<u64, der::Error> {
    let invalid = || der::Tag::Sequence.value_error();
    if kdf.oid != PBKDF2 {
        return Err(invalid());
    }
    let pbkdf2: Pbkdf2<'_> = kdf.parameters.ok_or_else(invalid)?.decode_as()?;
    if !valid_salt(pbkdf2.salt.as_bytes().len())
        || pbkdf2
            .key_length
            .is_some_and(|length| !(1..=64).contains(&length))
    {
        return Err(invalid());
    }
    Ok(u64::from(pbkdf2.iterations))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{asn1::AnyRef, Encode};

    fn legacy(iterations: u64) -> Vec<u8> {
        let parameters = LegacyPbe {
            salt: OctetStringRef::new(b"synthetic").unwrap(),
            iterations,
        }
        .to_der()
        .unwrap();
        Algorithm {
            oid: LEGACY_PBE[2],
            parameters: Some(AnyRef::from_der(&parameters).unwrap()),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn enforces_per_operation_and_cumulative_limits() {
        let mut budget = Budget::default();
        for rejected in [0, MAX_ITERATIONS + 1] {
            let count = encryption_iterations(&legacy(rejected)).unwrap();
            assert!(matches!(
                budget.charge(count, 1),
                Err(Error::InvalidContainer)
            ));
        }
        let count = encryption_iterations(&legacy(MAX_ITERATIONS)).unwrap();
        budget.charge(count, 2).unwrap();
        budget.charge(count, 2).unwrap();
        assert!(matches!(budget.charge(1, 1), Err(Error::InvalidContainer)));
    }
}
