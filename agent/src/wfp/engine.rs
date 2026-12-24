use std::net::IpAddr;
use windows::core::{Error, GUID, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

pub const CONTENT_FILTER_SUBLAYER_KEY: GUID = GUID::from_values(
    0xA1B2C3D4,
    0xE5F6,
    0x7890,
    [0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89],
);

const ADDRESS_GATE_SUBLAYER_KEY: GUID = GUID::from_values(
    0x5D0C7A31,
    0x9E42,
    0x4B6F,
    [0x8A, 0x17, 0x3C, 0xD2, 0x60, 0xB9, 0x4E, 0xF5],
);

fn win32_ok(code: u32) -> Result<(), Error> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::from_hresult(HRESULT::from_win32(code)))
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The far end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remote {
    AnyV4,
    AnyV6,
    /// An address and how many of its first bits count.
    Net(IpAddr, u8),
}

impl Remote {
    pub fn host(ip: IpAddr) -> Self {
        Remote::Net(ip, if ip.is_ipv4() { 32 } else { 128 })
    }

    fn layer(self) -> GUID {
        match self {
            Remote::AnyV4 | Remote::Net(IpAddr::V4(_), _) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Remote::AnyV6 | Remote::Net(IpAddr::V6(_), _) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        }
    }
}

/// A rule for outgoing connections. None means any.
pub struct Outbound<'a> {
    pub name: &'a str,
    pub action: FWP_ACTION_TYPE,
    pub weight: u8,
    pub remote: Remote,
    pub port: Option<u16>,
    pub protocol: Option<u8>,
    /// From `get_app_id`.
    pub app: Option<*mut FWP_BYTE_BLOB>,
    pub persistent: bool,
}

/// Where the address of a condition lives: Windows takes a pointer to it.
#[derive(Default)]
struct Address {
    v4: FWP_V4_ADDR_AND_MASK,
    v6: FWP_V6_ADDR_AND_MASK,
}

fn is(field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
    }
}

/// The result points into `address`.
fn conditions(rule: &Outbound, address: &mut Address) -> Vec<FWPM_FILTER_CONDITION0> {
    let mut all = Vec::new();
    if let Some(port) = rule.port {
        all.push(is(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port }));
    }
    if let Some(protocol) = rule.protocol {
        all.push(is(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: protocol }));
    }
    match rule.remote {
        Remote::AnyV4 | Remote::AnyV6 => {}
        Remote::Net(IpAddr::V4(ip), prefix) => {
            address.v4.addr = u32::from(ip);
            address.v4.mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            let value = FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut address.v4 };
            all.push(is(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, value));
        }
        Remote::Net(IpAddr::V6(ip), prefix) => {
            address.v6 = FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: prefix };
            let value = FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut address.v6 };
            all.push(is(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, value));
        }
    }
    if let Some(app) = rule.app {
        all.push(is(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: app }));
    }
    all
}

pub struct WfpEngine {
    handle: HANDLE,
    sublayer: GUID,
}

unsafe impl Send for WfpEngine {}
unsafe impl Sync for WfpEngine {}

impl WfpEngine {
    pub fn open() -> Result<Self, Error> {
        Self::open_session(None, CONTENT_FILTER_SUBLAYER_KEY)
    }

    /// Windows removes everything added through this engine when it closes.
    pub fn open_temporary() -> Result<Self, Error> {
        let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        Self::open_session(Some(&session), ADDRESS_GATE_SUBLAYER_KEY)
    }

    fn open_session(session: Option<*const FWPM_SESSION0>, sublayer: GUID) -> Result<Self, Error> {
        let mut handle = HANDLE::default();
        unsafe {
            win32_ok(FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT, // 0 means no authentication, which Windows refuses here
                None,
                session,
                &mut handle,
            ))?;
        }
        Ok(Self { handle, sublayer })
    }

    pub fn transaction_begin(&self) -> Result<(), Error> {
        unsafe { win32_ok(FwpmTransactionBegin0(self.handle, 0)) }
    }

    pub fn transaction_commit(&self) -> Result<(), Error> {
        unsafe { win32_ok(FwpmTransactionCommit0(self.handle)) }
    }

    pub fn transaction_abort(&self) -> Result<(), Error> {
        unsafe { win32_ok(FwpmTransactionAbort0(self.handle)) }
    }

    pub fn add_sublayer(&self, name: &str, weight: u16, persistent: bool) -> Result<(), Error> {
        let name_w = to_wide(name);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: self.sublayer,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_ptr() as *mut _),
                description: PWSTR::null(),
            },
            flags: if persistent { FWPM_SUBLAYER_FLAG_PERSISTENT } else { 0 },
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB::default(),
            weight,
        };
        unsafe { win32_ok(FwpmSubLayerAdd0(self.handle, &sublayer, None)) }
    }

    pub fn delete_sublayer(&self) -> Result<(), Error> {
        unsafe { win32_ok(FwpmSubLayerDeleteByKey0(self.handle, &self.sublayer)) }
    }

    pub fn delete_filter(&self, id: u64) -> Result<(), Error> {
        unsafe { win32_ok(FwpmFilterDeleteById0(self.handle, id)) }
    }

    /// Every filter in our sublayer, including ones left by a crashed run.
    pub fn our_filters(&self) -> Result<Vec<u64>, Error> {
        const BATCH: u32 = 512;
        let mut ids = Vec::new();
        unsafe {
            let mut enum_handle = HANDLE::default();
            win32_ok(FwpmFilterCreateEnumHandle0(self.handle, None, &mut enum_handle))?;
            let result = loop {
                let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                let mut count = 0u32;
                if let Err(e) = win32_ok(FwpmFilterEnum0(self.handle, enum_handle, BATCH, &mut entries, &mut count)) {
                    break Err(e);
                }
                if !entries.is_null() {
                    for &filter in std::slice::from_raw_parts(entries, count as usize) {
                        if (*filter).subLayerKey == self.sublayer {
                            ids.push((*filter).filterId);
                        }
                    }
                    FwpmFreeMemory0(&mut (entries as *mut std::ffi::c_void));
                }
                if count < BATCH {
                    break Ok(());
                }
            };
            let _ = win32_ok(FwpmFilterDestroyEnumHandle0(self.handle, enum_handle));
            result?;
        }
        Ok(ids)
    }

    pub fn delete_all_filters(&self) -> Result<(), Error> {
        self.our_filters()?.into_iter().try_for_each(|id| self.delete_filter(id))
    }

    pub fn get_app_id(&self, path: &str) -> Result<*mut FWP_BYTE_BLOB, Error> {
        let path_w = to_wide(path);
        let mut blob_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        unsafe {
            win32_ok(FwpmGetAppIdFromFileName0(
                PCWSTR(path_w.as_ptr()),
                &mut blob_ptr,
            ))?;
        }
        Ok(blob_ptr)
    }

    /// Free a blob returned by get_app_id.
    ///
    /// # Safety
    /// blob_ptr must have been returned by get_app_id and not yet freed.
    pub unsafe fn free_app_id(blob_ptr: *mut FWP_BYTE_BLOB) {
        if !blob_ptr.is_null() {
            FwpmFreeMemory0(&mut (blob_ptr as *mut std::ffi::c_void));
        }
    }

    /// Returns the filter's id.
    pub fn add_outbound(&self, rule: &Outbound) -> Result<u64, Error> {
        let name_w = to_wide(rule.name);
        let mut address = Address::default();
        let mut conditions = conditions(rule, &mut address);
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_ptr() as *mut _),
                description: PWSTR::null(),
            },
            layerKey: rule.remote.layer(),
            subLayerKey: self.sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: rule.weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: rule.action,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            flags: if rule.persistent { FWPM_FILTER_FLAG_PERSISTENT } else { FWPM_FILTER_FLAGS(0) },
            ..Default::default()
        };

        let mut id = 0u64;
        unsafe { win32_ok(FwpmFilterAdd0(self.handle, &filter, None, Some(&mut id)))? };
        Ok(id)
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                FwpmEngineClose0(self.handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_becomes_the_same_conditions_for_both_kinds_of_address() {
        let rule = |remote, app| Outbound {
            name: "",
            action: FWP_ACTION_BLOCK,
            weight: 1,
            remote,
            port: Some(443),
            protocol: Some(6),
            app,
            persistent: false,
        };
        let mut address = Address::default();
        for (remote, layer) in [(Remote::AnyV4, FWPM_LAYER_ALE_AUTH_CONNECT_V4), (Remote::AnyV6, FWPM_LAYER_ALE_AUTH_CONNECT_V6)] {
            let found = conditions(&rule(remote, None), &mut address);
            assert_eq!(remote.layer(), layer);
            assert_eq!(found.len(), 2);
            assert_eq!((found[0].fieldKey, unsafe { found[0].conditionValue.Anonymous.uint16 }), (FWPM_CONDITION_IP_REMOTE_PORT, 443));
            assert_eq!((found[1].fieldKey, unsafe { found[1].conditionValue.Anonymous.uint8 }), (FWPM_CONDITION_IP_PROTOCOL, 6));
        }

        for (prefix, mask) in [(32, u32::MAX), (12, 0xFFF0_0000), (0, 0)] {
            let net = Remote::Net("172.16.0.0".parse().unwrap(), prefix);
            assert_eq!(net.layer(), FWPM_LAYER_ALE_AUTH_CONNECT_V4);
            let found = conditions(&rule(net, None), &mut address);
            let value = unsafe { *found[2].conditionValue.Anonymous.v4AddrMask };
            assert_eq!((found[2].conditionValue.r#type, value.addr, value.mask), (FWP_V4_ADDR_MASK, 0xAC10_0000, mask));
        }

        let host = Remote::host("2001:db8::1".parse().unwrap());
        assert_eq!(host.layer(), FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        let mut app = FWP_BYTE_BLOB::default();
        let found = conditions(&rule(host, Some(&mut app)), &mut address);
        let value = unsafe { *found[2].conditionValue.Anonymous.v6AddrMask };
        assert_eq!((found[2].conditionValue.r#type, value.addr[15], value.prefixLength), (FWP_V6_ADDR_MASK, 1, 128));
        assert_eq!((found.len(), found[3].fieldKey), (4, FWPM_CONDITION_ALE_APP_ID));
    }
}
