use std::net::{Ipv4Addr, Ipv6Addr};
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

    /// Add an outbound IPv4 filter. Returns the filter ID.
    pub fn add_outbound_filter(
        &self,
        name: &str,
        action: FWP_ACTION_TYPE,
        weight: u8,
        ip: Option<(Ipv4Addr, u8)>,
        port: Option<u16>,
        protocol: Option<u8>,
        app_blob: Option<*mut FWP_BYTE_BLOB>,
        persistent: bool,
    ) -> Result<u64, Error> {
        let name_w = to_wide(name);

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut address = FWP_V4_ADDR_AND_MASK::default();

        if let Some(port_val) = port {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port_val },
                },
            });
        }

        if let Some(proto) = protocol {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            });
        }

        if let Some((addr, prefix)) = ip {
            address.addr = u32::from(addr);
            address.mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut address },
                },
            });
        }

        if let Some(blob) = app_blob {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: blob,
                    },
                },
            });
        }

        let mut flags = FWPM_FILTER_FLAGS(0);
        if persistent {
            flags = FWPM_FILTER_FLAG_PERSISTENT;
        }

        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_ptr() as *mut _),
                description: PWSTR::null(),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: self.sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: action,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            flags,
            ..Default::default()
        };

        let mut id = 0u64;
        unsafe {
            win32_ok(FwpmFilterAdd0(
                self.handle,
                &filter,
                None,
                Some(&mut id),
            ))?;
        }
        Ok(id)
    }

    /// Add an outbound IPv6 filter. Returns the filter ID.
    pub fn add_outbound_filter_v6(
        &self,
        name: &str,
        action: FWP_ACTION_TYPE,
        weight: u8,
        ip: Option<(Ipv6Addr, u8)>,
        port: Option<u16>,
        protocol: Option<u8>,
        app_blob: Option<*mut FWP_BYTE_BLOB>,
        persistent: bool,
    ) -> Result<u64, Error> {
        let name_w = to_wide(name);

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let mut address = FWP_V6_ADDR_AND_MASK::default();

        if let Some(port_val) = port {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port_val },
                },
            });
        }

        if let Some(proto) = protocol {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            });
        }

        if let Some((addr, prefix)) = ip {
            address.addr = addr.octets();
            address.prefixLength = prefix;
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut address },
                },
            });
        }

        if let Some(blob) = app_blob {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: blob,
                    },
                },
            });
        }

        let mut flags = FWPM_FILTER_FLAGS(0);
        if persistent {
            flags = FWPM_FILTER_FLAG_PERSISTENT;
        }

        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_ptr() as *mut _),
                description: PWSTR::null(),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            subLayerKey: self.sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: action,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            flags,
            ..Default::default()
        };

        let mut id = 0u64;
        unsafe {
            win32_ok(FwpmFilterAdd0(
                self.handle,
                &filter,
                None,
                Some(&mut id),
            ))?;
        }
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
