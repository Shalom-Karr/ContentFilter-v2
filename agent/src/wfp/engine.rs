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

/// An address and how many of its first bits count.
pub type Net = (IpAddr, u8);

pub fn host(ip: IpAddr) -> Net {
    (ip, if ip.is_ipv4() { 32 } else { 128 })
}

/// Who began the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    Out,
    In,
    /// Neither: this PC passes it on, for a virtual machine or a hotspot.
    Through,
}

fn layer(way: Way, v6: bool) -> GUID {
    match (way, v6) {
        (Way::Out, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (Way::Out, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (Way::In, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (Way::In, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        (Way::Through, false) => FWPM_LAYER_IPFORWARD_V4,
        (Way::Through, true) => FWPM_LAYER_IPFORWARD_V6,
    }
}

/// One rule for one kind of address. An empty list or None means any.
pub struct Filter<'a> {
    pub name: &'a str,
    pub action: FWP_ACTION_TYPE,
    pub weight: u8,
    pub way: Way,
    pub v6: bool,
    /// All of the kind that `v6` says.
    pub nets: &'a [Net],
    pub ports: &'a [u16],
    /// For ICMP this is the type of message.
    pub local_ports: &'a [u16],
    pub protocol: Option<u8>,
    /// From `get_app_id`.
    pub apps: &'a [*mut FWP_BYTE_BLOB],
    pub persistent: bool,
}

/// Where the addresses of the conditions live: Windows takes pointers to them.
#[derive(Default)]
struct Addresses {
    v4: Vec<FWP_V4_ADDR_AND_MASK>,
    v6: Vec<FWP_V6_ADDR_AND_MASK>,
}

fn is(field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
    }
}

/// The result points into `addresses`. Of several conditions on the same field, Windows wants one to match.
fn conditions(rule: &Filter, addresses: &mut Addresses) -> Vec<FWPM_FILTER_CONDITION0> {
    let mut all = Vec::new();
    for &port in rule.ports {
        all.push(is(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port }));
    }
    for &port in rule.local_ports {
        all.push(is(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port }));
    }
    if let Some(protocol) = rule.protocol {
        all.push(is(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: protocol }));
    }
    *addresses = Addresses::default();
    for &(ip, prefix) in rule.nets {
        match ip {
            IpAddr::V4(ip) => {
                let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
                addresses.v4.push(FWP_V4_ADDR_AND_MASK { addr: u32::from(ip), mask });
            }
            IpAddr::V6(ip) => addresses.v6.push(FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: prefix }),
        }
    }
    // Only now, because a growing list moves.
    for v4 in &mut addresses.v4 {
        all.push(is(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: v4 }));
    }
    for v6 in &mut addresses.v6 {
        all.push(is(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: v6 }));
    }
    for &app in rule.apps {
        all.push(is(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: app }));
    }
    all
}

pub struct WfpEngine {
    handle: HANDLE,
}

unsafe impl Send for WfpEngine {}
unsafe impl Sync for WfpEngine {}

impl WfpEngine {
    pub fn open() -> Result<Self, Error> {
        Self::open_session(None)
    }

    /// Windows removes everything added through this engine when it closes.
    pub fn open_temporary() -> Result<Self, Error> {
        let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        Self::open_session(Some(&session))
    }

    fn open_session(session: Option<*const FWPM_SESSION0>) -> Result<Self, Error> {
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
        Ok(Self { handle })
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

    /// Fails when it is already there.
    pub fn add_sublayer(&self) -> Result<(), Error> {
        let name_w = to_wide("ShalomKarr Filter");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: CONTENT_FILTER_SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_ptr() as *mut _),
                description: PWSTR::null(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB::default(),
            weight: 0x8000,
        };
        unsafe { win32_ok(FwpmSubLayerAdd0(self.handle, &sublayer, None)) }
    }

    pub fn delete_sublayer(&self) -> Result<(), Error> {
        unsafe { win32_ok(FwpmSubLayerDeleteByKey0(self.handle, &CONTENT_FILTER_SUBLAYER_KEY)) }
    }

    pub fn delete_filter(&self, id: u64) -> Result<(), Error> {
        unsafe { win32_ok(FwpmFilterDeleteById0(self.handle, id)) }
    }

    /// The filters in our sublayer: those that stay without the agent, or those that go when it ends.
    pub fn our_filters(&self, persistent: bool) -> Result<Vec<u64>, Error> {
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
                        let stays = (*filter).flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 != 0;
                        if (*filter).subLayerKey == CONTENT_FILTER_SUBLAYER_KEY && stays == persistent {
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

    pub fn delete_filters(&self, persistent: bool) -> Result<(), Error> {
        self.our_filters(persistent)?.into_iter().try_for_each(|id| self.delete_filter(id))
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
    pub fn add_filter(&self, rule: &Filter) -> Result<u64, Error> {
        let name_w = to_wide(rule.name);
        let mut addresses = Addresses::default();
        let mut conditions = conditions(rule, &mut addresses);
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_ptr() as *mut _),
                description: PWSTR::null(),
            },
            layerKey: layer(rule.way, rule.v6),
            subLayerKey: CONTENT_FILTER_SUBLAYER_KEY,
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
        fn rule<'a>(nets: &'a [Net], apps: &'a [*mut FWP_BYTE_BLOB]) -> Filter<'a> {
            Filter {
                name: "",
                action: FWP_ACTION_BLOCK,
                weight: 1,
                way: Way::Out,
                v6: false,
                nets,
                ports: &[443],
                local_ports: &[],
                protocol: Some(6),
                apps,
                persistent: false,
            }
        }
        let mut address = Addresses::default();
        for (v6, connect, accept) in [
            (false, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            (true, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
        ] {
            let found = conditions(&rule(&[], &[]), &mut address);
            assert_eq!((layer(Way::Out, v6), layer(Way::In, v6)), (connect, accept));
            assert_eq!(found.len(), 2);
            assert_eq!((found[0].fieldKey, unsafe { found[0].conditionValue.Anonymous.uint16 }), (FWPM_CONDITION_IP_REMOTE_PORT, 443));
            assert_eq!((found[1].fieldKey, unsafe { found[1].conditionValue.Anonymous.uint8 }), (FWPM_CONDITION_IP_PROTOCOL, 6));
        }

        for (prefix, mask) in [(32, u32::MAX), (12, 0xFFF0_0000), (0, 0)] {
            let found = conditions(&rule(&[("172.16.0.0".parse().unwrap(), prefix)], &[]), &mut address);
            let value = unsafe { *found[2].conditionValue.Anonymous.v4AddrMask };
            assert_eq!((found[2].conditionValue.r#type, value.addr, value.mask), (FWP_V4_ADDR_MASK, 0xAC10_0000, mask));
        }

        let mut app = FWP_BYTE_BLOB::default();
        let found = conditions(&rule(&[host("2001:db8::1".parse().unwrap())], &[&mut app]), &mut address);
        let value = unsafe { *found[2].conditionValue.Anonymous.v6AddrMask };
        assert_eq!((found[2].conditionValue.r#type, value.addr[15], value.prefixLength), (FWP_V6_ADDR_MASK, 1, 128));
        assert_eq!((found.len(), found[3].fieldKey), (4, FWPM_CONDITION_ALE_APP_ID));

        let nets = ["10.0.0.0", "172.16.0.0", "192.168.0.0"].map(|ip| (ip.parse().unwrap(), 16));
        let several = Filter { ports: &[], local_ports: &[134, 135], ..rule(&nets, &[]) };
        let found = conditions(&several, &mut address);
        assert_eq!((found[0].fieldKey, found[1].fieldKey), (FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_LOCAL_PORT));
        let firsts = found[3..].iter().map(|c| unsafe { (*c.conditionValue.Anonymous.v4AddrMask).addr >> 24 });
        assert_eq!(firsts.collect::<Vec<_>>(), [10, 172, 192]);
    }
}
