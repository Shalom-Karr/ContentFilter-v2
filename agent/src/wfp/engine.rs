use std::collections::BTreeMap;
use std::net::IpAddr;
use windows::core::{Error, GUID, HRESULT, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

pub const CONTENT_FILTER_SUBLAYER_KEY: GUID = GUID::from_values(
    0xA1B2C3D4,
    0xE5F6,
    0x7890,
    [0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89],
);

/// A layer of its own for the rules of `programs`. A connection must pass both, and neither can open what the other blocks.
pub const PROGRAMS_SUBLAYER_KEY: GUID = GUID::from_values(
    0x5B7D2E61,
    0x0C3F,
    0x4A98,
    [0x9E, 0x14, 0x6D, 0x82, 0xF1, 0x57, 0x3A, 0xC4],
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
    pub protocols: &'a [u8],
    /// From `get_app_id`.
    pub apps: &'a [*mut FWP_BYTE_BLOB],
    pub persistent: bool,
}

/// Where a rule belongs, and for whom it is.
struct Place<'a> {
    sublayer: GUID,
    /// A security descriptor. The rule counts for accounts to which it gives access.
    accounts: Option<&'a mut FWP_BYTE_BLOB>,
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
    for &protocol in rule.protocols {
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

/// Filters as Windows has them: the number that Windows gave each one, and what it does.
pub type Installed = BTreeMap<u64, Vec<u8>>;

/// All that decides what a filter does, to compare it with what it was before.
unsafe fn describe(filter: &FWPM_FILTER0) -> Vec<u8> {
    // Windows adds other flags by itself.
    let flags = filter.flags.0
        & (FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_BOOTTIME.0 | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0 | FWPM_FILTER_FLAG_DISABLED.0);
    let weight = if filter.weight.r#type == FWP_UINT8 { filter.weight.Anonymous.uint8 } else { u8::MAX };
    let mut all = Vec::new();
    for key in [filter.filterKey, filter.layerKey, filter.subLayerKey] {
        all.extend(key.to_u128().to_le_bytes());
    }
    all.extend([flags, filter.action.r#type.0, filter.weight.r#type.0 as u32, weight as u32].map(u32::to_le_bytes).concat());
    let conditions: &[FWPM_FILTER_CONDITION0] = match filter.numFilterConditions {
        0 => &[],
        count => std::slice::from_raw_parts(filter.filterCondition, count as usize),
    };
    for condition in conditions {
        let (kind, value) = (condition.conditionValue.r#type, condition.conditionValue.Anonymous);
        all.extend(condition.fieldKey.to_u128().to_le_bytes());
        all.extend([condition.matchType.0, kind.0].map(i32::to_le_bytes).concat());
        match kind {
            FWP_UINT8 => all.push(value.uint8),
            FWP_UINT16 => all.extend(value.uint16.to_le_bytes()),
            FWP_V4_ADDR_MASK => all.extend([(*value.v4AddrMask).addr, (*value.v4AddrMask).mask].map(u32::to_le_bytes).concat()),
            FWP_V6_ADDR_MASK => {
                all.extend((*value.v6AddrMask).addr);
                all.push((*value.v6AddrMask).prefixLength);
            }
            // Windows keeps a security descriptor in the same form.
            FWP_BYTE_BLOB_TYPE | FWP_SECURITY_DESCRIPTOR_TYPE => {
                let blob = &*value.byteBlob;
                all.extend(blob.size.to_le_bytes());
                all.extend((0..blob.size as usize).map(|n| *blob.data.add(n)));
            }
            // We make no others, so a filter that has one is not ours and its number says so.
            _ => {}
        }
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
        self.add_sublayer_named(CONTENT_FILTER_SUBLAYER_KEY, "ShalomKarr Filter")
    }

    /// Fails when it is already there.
    pub fn add_sublayer_named(&self, key: GUID, name: &str) -> Result<(), Error> {
        let name_w = to_wide(name);
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key,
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

    pub fn delete_sublayer(&self, key: GUID) -> Result<(), Error> {
        unsafe { win32_ok(FwpmSubLayerDeleteByKey0(self.handle, &key)) }
    }

    pub fn delete_filter(&self, id: u64) -> Result<(), Error> {
        unsafe { win32_ok(FwpmFilterDeleteById0(self.handle, id)) }
    }

    /// The filters in our sublayer: those that stay without the agent, or those that go when it ends.
    /// Also those that someone else put there.
    pub fn our_filters(&self, persistent: bool) -> Result<Installed, Error> {
        self.filters_in(CONTENT_FILTER_SUBLAYER_KEY, persistent)
    }

    pub fn filters_in(&self, sublayer: GUID, persistent: bool) -> Result<Installed, Error> {
        self.filters(|filter| {
            let stays = filter.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0 != 0;
            filter.subLayerKey == sublayer && stays == persistent
        })
    }

    fn filters(&self, wanted: impl Fn(&FWPM_FILTER0) -> bool) -> Result<Installed, Error> {
        const BATCH: u32 = 512;
        let mut found = Installed::new();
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
                        if wanted(&*filter) {
                            found.insert((*filter).filterId, describe(&*filter));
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
        Ok(found)
    }

    pub fn delete_filters(&self, persistent: bool) -> Result<(), Error> {
        self.our_filters(persistent)?.into_keys().try_for_each(|id| self.delete_filter(id))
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
        self.add_filter_in(Place { sublayer: CONTENT_FILTER_SUBLAYER_KEY, accounts: None }, rule)
    }

    /// The same among the rules of `programs`. With `accounts` it counts only for those.
    pub fn add_program_filter(&self, rule: &Filter, accounts: Option<&mut Accounts>) -> Result<u64, Error> {
        self.add_filter_in(Place { sublayer: PROGRAMS_SUBLAYER_KEY, accounts: accounts.map(|accounts| &mut accounts.blob) }, rule)
    }

    fn add_filter_in(&self, place: Place, rule: &Filter) -> Result<u64, Error> {
        let mut id = 0u64;
        with_filter(rule, place, |filter| unsafe { win32_ok(FwpmFilterAdd0(self.handle, filter, None, Some(&mut id))) })?;
        Ok(id)
    }
}

/// A security descriptor in the form that a rule takes.
pub struct Accounts {
    blob: FWP_BYTE_BLOB,
    descriptor: PSECURITY_DESCRIPTOR,
}

impl Accounts {
    pub fn new(sddl: &str) -> Result<Self, Error> {
        let (mut descriptor, mut size) = (PSECURITY_DESCRIPTOR::default(), 0);
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut descriptor, Some(&mut size))? };
        Ok(Self { blob: FWP_BYTE_BLOB { size, data: descriptor.0.cast() }, descriptor })
    }
}

impl Drop for Accounts {
    fn drop(&mut self) {
        let _ = unsafe { LocalFree(HLOCAL(self.descriptor.0)) };
    }
}

/// A connection that Windows refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The number of the filter that did.
    pub filter: u64,
    /// The program, as the firewall writes it.
    pub program: String,
}

type Tell = Box<dyn Fn(Refused) + Send + Sync>;

/// Tells about refused connections until it is dropped.
pub struct RefusedConnections {
    engine: WfpEngine,
    events: HANDLE,
    /// Windows has a pointer to it.
    tell: *mut Tell,
}

unsafe impl Send for RefusedConnections {}
unsafe impl Sync for RefusedConnections {}

impl RefusedConnections {
    /// `tell` runs on a thread of Windows and must not wait.
    pub fn follow(tell: impl Fn(Refused) + Send + Sync + 'static) -> Result<Self, Error> {
        let engine = WfpEngine::open()?;
        let tell: *mut Tell = Box::into_raw(Box::new(Box::new(tell)));
        let (what, mut events) = (FWPM_NET_EVENT_SUBSCRIPTION0::default(), HANDLE::default());
        let result = unsafe { win32_ok(FwpmNetEventSubscribe1(engine.handle, &what, Some(on_event), Some(tell.cast_const().cast()), &mut events)) };
        if let Err(e) = result {
            drop(unsafe { Box::from_raw(tell) });
            return Err(e);
        }
        Ok(Self { engine, events, tell })
    }
}

impl Drop for RefusedConnections {
    fn drop(&mut self) {
        unsafe {
            // Waits for a call that is under way. If it fails, the little memory stays, because Windows may still call.
            if win32_ok(FwpmNetEventUnsubscribe0(self.engine.handle, self.events)).is_ok() {
                drop(Box::from_raw(self.tell));
            }
        }
    }
}

unsafe extern "system" fn on_event(context: *mut std::ffi::c_void, event: *const FWPM_NET_EVENT2) {
    if let Some(refused) = event.as_ref().and_then(|event| refused(event)) {
        (*context.cast::<Tell>())(refused);
    }
}

unsafe fn refused(event: &FWPM_NET_EVENT2) -> Option<Refused> {
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || event.header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET == 0 {
        return None;
    }
    let drop = event.Anonymous.classifyDrop.as_ref()?;
    Some(Refused { filter: drop.filterId, program: program_text(&event.header.appId)? })
}

unsafe fn program_text(app: &FWP_BYTE_BLOB) -> Option<String> {
    if app.data.is_null() {
        return None;
    }
    let bytes = std::slice::from_raw_parts(app.data, app.size as usize);
    let text: Vec<u16> = bytes.as_chunks().0.iter().map(|two| u16::from_le_bytes(*two)).collect();
    let text = String::from_utf16(&text).ok()?.trim_end_matches('\0').to_string();
    (!text.is_empty()).then_some(text)
}

/// The bytes that `get_app_id` would give for a program, from its name as Windows itself writes it.
pub fn app_id(name: &str) -> Vec<u8> {
    to_wide(name).into_iter().flat_map(u16::to_le_bytes).collect()
}

/// Windows' form of a rule. It points to things that live only during `then`.
fn with_filter<T>(rule: &Filter, place: Place, then: impl FnOnce(&FWPM_FILTER0) -> T) -> T {
    let name_w = to_wide(rule.name);
    let mut addresses = Addresses::default();
    let mut conditions = conditions(rule, &mut addresses);
    if let Some(accounts) = place.accounts {
        conditions.push(is(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_CONDITION_VALUE0_0 { sd: accounts }));
    }
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_ptr() as *mut _),
            description: PWSTR::null(),
        },
        layerKey: layer(rule.way, rule.v6),
        subLayerKey: place.sublayer,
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
    then(&filter)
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
    fn a_changed_rule_is_noticed_and_an_unchanged_one_is_not() {
        let mut program = *b"browser";
        let mut other_program = *b"another";
        let mut app = FWP_BYTE_BLOB { size: 7, data: program.as_mut_ptr() };
        let mut other_app = FWP_BYTE_BLOB { size: 7, data: other_program.as_mut_ptr() };
        let (apps, other_apps) = ([&mut app as *mut _], [&mut other_app as *mut _]);
        let nets = ["203.0.113.7", "203.0.113.8"].map(|ip| [host(ip.parse().unwrap())]);
        let nets_v6 = [120, 128].map(|prefix| [("2001:db8::7".parse().unwrap(), prefix)]);
        let rule = || Filter {
            name: "",
            action: FWP_ACTION_BLOCK,
            weight: 5,
            way: Way::Out,
            v6: false,
            nets: &nets[0],
            ports: &[443],
            local_ports: &[],
            protocols: &[6],
            apps: &apps,
            persistent: true,
        };
        let ours = || Place { sublayer: CONTENT_FILTER_SUBLAYER_KEY, accounts: None };
        let is = |rule: &Filter| with_filter(rule, ours(), |filter| unsafe { describe(filter) });
        assert_eq!(is(&rule()), is(&Filter { name: "only the name", ..rule() }));
        let others = [
            rule(),
            Filter { action: FWP_ACTION_PERMIT, ..rule() },
            Filter { weight: 6, ..rule() },
            Filter { way: Way::In, ..rule() },
            Filter { nets: &nets[1], ..rule() },
            Filter { nets: &[], ..rule() },
            Filter { v6: true, nets: &nets_v6[0], ..rule() },
            Filter { v6: true, nets: &nets_v6[1], ..rule() },
            Filter { ports: &[80], ..rule() },
            Filter { ports: &[], local_ports: &[443], ..rule() },
            Filter { protocols: &[17], ..rule() },
            Filter { apps: &other_apps, ..rule() },
            Filter { persistent: false, ..rule() },
        ];
        let mut different: std::collections::BTreeSet<_> = others.iter().map(is).collect();
        assert_eq!(different.len(), others.len());
        let mut accounts = Accounts::new("O:SYG:SYD:(A;;CC;;;SY)").unwrap();
        different.insert(with_filter(&rule(), Place { accounts: Some(&mut accounts.blob), ..ours() }, |filter| unsafe { describe(filter) }));
        different.insert(with_filter(&rule(), Place { sublayer: PROGRAMS_SUBLAYER_KEY, accounts: None }, |filter| unsafe { describe(filter) }));
        assert_eq!(different.len(), others.len() + 2);
    }

    #[test]
    fn a_program_is_written_as_windows_writes_it() {
        let engine = WfpEngine { handle: HANDLE::default() };
        let drive = crate::process::online::windows_drive().unwrap();
        for path in [r"\Windows\explorer.exe", r"\Windows\System32\svchost.exe"] {
            // Asks for the name of a file, and does not touch the firewall.
            let blob = engine.get_app_id(&format!("C:{path}")).unwrap();
            let theirs = unsafe { std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec() };
            let text = unsafe { program_text(&*blob) }.unwrap();
            unsafe { WfpEngine::free_app_id(blob) };
            assert_eq!(app_id(&format!("{drive}{path}").to_lowercase()), theirs, "{text}");
            assert_eq!(text, format!("{drive}{path}").to_lowercase());
        }
        std::mem::forget(engine);
    }

    #[test]
    fn a_refused_connection_names_the_rule_and_the_program() {
        let mut name = app_id(r"\device\harddiskvolume3\users\avery\mine.exe");
        let mut drop = FWPM_NET_EVENT_CLASSIFY_DROP2 { filterId: 77, ..Default::default() };
        let mut event = FWPM_NET_EVENT2 {
            r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP,
            Anonymous: FWPM_NET_EVENT2_0 { classifyDrop: &mut drop },
            ..Default::default()
        };
        event.header.appId = FWP_BYTE_BLOB { size: name.len() as u32, data: name.as_mut_ptr() };
        assert_eq!(unsafe { refused(&event) }, None, "the name does not count until Windows says it is there");
        event.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET;
        let found = unsafe { refused(&event) }.unwrap();
        assert_eq!(found, Refused { filter: 77, program: r"\device\harddiskvolume3\users\avery\mine.exe".into() });
        event.r#type = FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE;
        assert_eq!(unsafe { refused(&event) }, None);
    }

    /// Only reads. If an unchanged filter looked different each time, the rules would be put back again and again.
    #[test]
    fn filters_of_this_pc_look_the_same_twice() {
        // Without administrator rights Windows may refuse.
        let Ok(first) = WfpEngine::open().and_then(|engine| engine.filters(|_| true)) else { return };
        let started = std::time::Instant::now();
        let again = WfpEngine::open().unwrap().filters(|_| true).unwrap();
        println!("{} filters read in {:?}", again.len(), started.elapsed());
        let both: Vec<_> = first.iter().filter(|(id, _)| again.contains_key(id)).collect();
        assert!(!both.is_empty() && both.iter().all(|(id, what)| again[id] == **what));
    }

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
                protocols: &[6],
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
