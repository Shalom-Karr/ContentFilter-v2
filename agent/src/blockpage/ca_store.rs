//! The list of certificate authorities Windows trusts, and our entry in it.

use windows::core::{w, Error, HSTRING};
use windows::Win32::Foundation::{CRYPT_E_EXISTS, FILETIME};
use windows::Win32::Security::Cryptography::*;

use super::tls::CA_CN;

pub struct CaStore(HCERTSTORE);

impl CaStore {
    /// The PC's own list, which every user and browser on it follows.
    pub fn trusted_roots() -> Result<Self, Error> {
        let flags = CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE);
        let name = w!("ROOT").as_ptr().cast();
        let store = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, CERT_QUERY_ENCODING_TYPE(0), HCRYPTPROV_LEGACY::default(), flags, Some(name))? };
        Ok(Self(store))
    }

    /// Adds this certificate if it is missing, then removes older ones of ours.
    pub fn install(&self, der: &[u8]) -> Result<(), Error> {
        match unsafe { CertAddEncodedCertificateToStore(self.0, X509_ASN_ENCODING, der, CERT_STORE_ADD_NEW, None) } {
            Err(e) if e.code() != CRYPT_E_EXISTS => Err(e),
            _ => self.remove_except(Some(der)),
        }
    }

    pub fn remove_ours(&self) -> Result<(), Error> {
        self.remove_except(None)
    }

    fn remove_except(&self, keep: Option<&[u8]>) -> Result<(), Error> {
        let name = HSTRING::from(CA_CN);
        let mut result = Ok(());
        let mut found: *mut CERT_CONTEXT = std::ptr::null_mut();
        unsafe {
            loop {
                let name = Some(name.as_ptr().cast());
                // Also frees the previous one.
                found = CertFindCertificateInStore(self.0, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, name, Some(found));
                let Some(cert) = found.as_ref() else { return result };
                if keep != Some(std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize)) {
                    // Deleting frees what it is given, and the search still needs its own.
                    result = CertDeleteCertificateFromStore(CertDuplicateCertificateContext(Some(found))).and(result);
                }
            }
        }
    }
}

impl Drop for CaStore {
    fn drop(&mut self) {
        let _ = unsafe { CertCloseStore(self.0, 0) };
    }
}

/// First and last second a certificate is good for, since 1970. None if it cannot be read.
pub fn validity(der: &[u8]) -> Option<(i64, i64)> {
    let unix = |t: FILETIME| ((i64::from(t.dwHighDateTime) << 32) | i64::from(t.dwLowDateTime)) / 10_000_000 - 11_644_473_600;
    unsafe {
        let cert = CertCreateCertificateContext(X509_ASN_ENCODING, der);
        let info = cert.as_ref()?.pCertInfo;
        let period = (unix((*info).NotBefore), unix((*info).NotAfter));
        let _ = CertFreeCertificateContext(Some(cert));
        Some(period)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tls::CaAuthority;
    use super::*;

    /// A list in memory only. Nothing here touches the PC's own.
    fn in_memory() -> CaStore {
        let none = (CERT_QUERY_ENCODING_TYPE(0), HCRYPTPROV_LEGACY::default(), CERT_OPEN_STORE_FLAGS(0));
        CaStore(unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, none.0, none.1, none.2, None).unwrap() })
    }

    fn contents(store: &CaStore) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        let mut next: *mut CERT_CONTEXT = std::ptr::null_mut();
        unsafe {
            loop {
                next = CertEnumCertificatesInStore(store.0, Some(next));
                let Some(cert) = next.as_ref() else { return all };
                all.push(std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize).to_vec());
            }
        }
    }

    #[test]
    fn a_new_certificate_replaces_ours_and_leaves_others() {
        let store = in_memory();
        let other = rcgen::generate_simple_self_signed(["other.example".to_string()]).unwrap().cert.der().to_vec();
        unsafe { CertAddEncodedCertificateToStore(store.0, X509_ASN_ENCODING, &other, CERT_STORE_ADD_NEW, None).unwrap() };
        let (old, new) = (CaAuthority::generate().unwrap(), CaAuthority::generate().unwrap());

        store.install(old.cert_der()).unwrap();
        store.install(old.cert_der()).unwrap();
        assert_eq!(contents(&store).len(), 2, "installing twice adds it once");
        store.install(new.cert_der()).unwrap();
        let now = contents(&store);
        assert!(now.len() == 2 && now.contains(&other) && now.contains(&new.cert_der().to_vec()));
        store.remove_ours().unwrap();
        assert_eq!(contents(&store), [other]);
    }
}
