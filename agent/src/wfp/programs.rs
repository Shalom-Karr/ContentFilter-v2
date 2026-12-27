//! "Only installed programs can go online". Everything is refused, also inside the house and on this PC itself, and
//! then opened again for Windows' own accounts and for each program that `process::online` calls installed. What is not
//! known yet is refused, so whatever goes wrong here closes and does not open.
//!
//! These rules are in a sublayer of their own: a connection must pass them and the rules for addresses. Those for
//! installed programs stay when the agent ends. Those for programs in a personal folder do not, because only while the
//! agent holds the file is it sure that nobody puts another one in its place.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use windows::core::Error;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::{app_id, Accounts, Filter, Installed, Refused, RefusedConnections, Way, WfpEngine, PROGRAMS_SUBLAYER_KEY};
use crate::config::{FilterConfig, OnlineProgram};
use crate::dns::port;
use crate::inspect;
use crate::process::monitor::{running, Found};
use crate::process::identity::{self, Image, Runs};
use crate::process::online;
use crate::process::online::{Answer, Refusal, Rules};
use crate::shared_config::{Problem, SharedConfig};

const LOOK: Duration = Duration::from_secs(2);
/// How often the rules are compared with what they should be, in looks.
const VERIFY_EVERY: u32 = 8;
/// How often the rights of every known program are read again, in looks.
const JUDGE_AGAIN_EVERY: u32 = 300;
/// Then the rules are checked and new settings are read.
const LONGEST_LOOK: Duration = Duration::from_secs(1);
const MOST_SIGNATURES: usize = 4;
const MOST_WAITING: usize = 1000;
/// A program that is refused tries again and again.
const LOOK_AGAIN: Duration = Duration::from_secs(10);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// The manager sees each program once a day, and not more than this many.
const MOST_REFUSALS: usize = 30;
/// Installed programs seen before, so that they are open at once after a restart of the agent.
const KNOWN: &str = r"C:\ProgramData\ContentFilter\known-programs.json";

/// Windows, its services, and what an administrator started with the Windows prompt. A standard user is none of these.
/// `CC` is the right that the firewall asks for.
const TRUSTED_ACCOUNTS: &str = "O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)(A;;CC;;;SU)(A;;CC;;;BA)";

const REFUSED: u8 = 1;
const OPENED: u8 = 5;
/// Above every opening. Windows' core sends the pings of all programs, so the firewall cannot tell whose they are, and a
/// tunnel can hide in them.
const NO_PING: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Who<'a> {
    Everyone,
    TrustedAccounts,
    /// As the firewall writes it.
    Program(&'a str),
}

struct Rule<'a> {
    who: Who<'a>,
    way: Way,
    v6: bool,
    protocols: &'static [u8],
    icmp_types: &'static [u16],
}

const EACH_WAY: [(Way, bool); 4] = [(Way::Out, false), (Way::Out, true), (Way::In, false), (Way::In, true)];

impl Rule<'_> {
    fn weight(&self) -> u8 {
        match (self.who, self.icmp_types) {
            (Who::Everyone, []) => REFUSED,
            (Who::Everyone, _) => NO_PING,
            _ => OPENED,
        }
    }
}

/// Refuses TCP and UDP of what is not opened below, and pings of everyone. A standard user can open nothing else, and
/// the network needs the rest.
fn refusing() -> Vec<Rule<'static>> {
    let rule = |way, v6, protocols, icmp_types| Rule { who: Who::Everyone, way, v6, protocols, icmp_types };
    let mut rules: Vec<_> = EACH_WAY.map(|(way, v6)| rule(way, v6, &[6, 17], &[])).into();
    rules.extend([rule(Way::Out, false, &[1], &[8]), rule(Way::Out, true, &[58], &[128])]);
    rules
}

fn opening(who: Who) -> [Rule; 4] {
    EACH_WAY.map(|(way, v6)| Rule { who, way, v6, protocols: &[], icmp_types: &[] })
}

fn add(engine: &WfpEngine, rule: &Rule, accounts: &mut Accounts, persistent: bool) -> Result<u64, Error> {
    let mut id = if let Who::Program(name) = rule.who { app_id(name) } else { Vec::new() };
    let mut blob = FWP_BYTE_BLOB { size: id.len() as u32, data: id.as_mut_ptr() };
    let app = [&mut blob as *mut _];
    let refuses = rule.who == Who::Everyone;
    engine.add_program_filter(
        &Filter {
            name: if refuses { "Refuse programs that are not installed" } else { "Permit installed program" },
            action: if refuses { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT },
            weight: rule.weight(),
            way: rule.way,
            v6: rule.v6,
            nets: &[],
            ports: &[],
            local_ports: rule.icmp_types,
            protocols: rule.protocols,
            apps: if matches!(rule.who, Who::Program(_)) { &app } else { &[] },
            persistent,
        },
        (rule.who == Who::TrustedAccounts).then_some(accounts),
    )
}

/// All of it or nothing.
fn in_one_step<T>(engine: &WfpEngine, change: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    engine.transaction_begin()?;
    change().and_then(|done| engine.transaction_commit().map(|()| done)).inspect_err(|_| {
        let _ = engine.transaction_abort();
    })
}

fn add_sublayer(engine: &WfpEngine) -> Result<(), Error> {
    engine.add_sublayer_named(PROGRAMS_SUBLAYER_KEY, "ShalomKarr Filter, programs")
}

/// Takes all of these rules away. Returns true if there were some. Also for uninstall, and for an update that is
/// undone: an older version does not know these rules and would leave new programs offline for good.
pub fn remove() -> Result<bool, Error> {
    let engine = WfpEngine::open()?;
    let mut ids = engine.filters_in(PROGRAMS_SUBLAYER_KEY, true)?;
    ids.extend(engine.filters_in(PROGRAMS_SUBLAYER_KEY, false)?);
    if !ids.is_empty() {
        in_one_step(&engine, || ids.keys().try_for_each(|id| engine.delete_filter(*id)))?;
    }
    let _ = engine.delete_sublayer(PROGRAMS_SUBLAYER_KEY);
    Ok(!ids.is_empty())
}

/// The rules of installed programs.
#[derive(Default)]
struct Kept {
    /// What Windows should have.
    expected: Installed,
    /// Those that refuse.
    refusing: BTreeSet<u64>,
    open: BTreeSet<String>,
}

impl Kept {
    fn is_intact(&self) -> Result<bool, Error> {
        Ok(!self.expected.is_empty() && WfpEngine::open()?.filters_in(PROGRAMS_SUBLAYER_KEY, true)? == self.expected)
    }

    fn install(programs: &BTreeSet<String>) -> Result<Self, Error> {
        let (engine, mut accounts) = (WfpEngine::open()?, Accounts::new(TRUSTED_ACCOUNTS)?);
        // It may already be there.
        let _ = add_sublayer(&engine);
        let (refusing, opened) = in_one_step(&engine, || {
            for id in engine.filters_in(PROGRAMS_SUBLAYER_KEY, true)?.into_keys() {
                engine.delete_filter(id)?;
            }
            let mut ids = |rules: &mut dyn Iterator<Item = Rule>| rules.map(|rule| add(&engine, &rule, &mut accounts, true)).collect::<Result<BTreeSet<_>, _>>();
            // `System` is the core of Windows itself: shared folders and printers.
            let opened = [Who::TrustedAccounts, Who::Program("System")].into_iter().chain(programs.iter().map(|name| Who::Program(name)));
            Ok((ids(&mut refusing().into_iter())?, ids(&mut opened.flat_map(opening))?))
        })?;
        let mut kept = Self { refusing, open: programs.clone(), ..Self::default() };
        kept.read_back(&engine, &(&opened | &kept.refusing))?;
        Ok(kept)
    }

    fn open(&mut self, new: &BTreeSet<String>) -> Result<(), Error> {
        let (engine, mut accounts) = (WfpEngine::open()?, Accounts::new(TRUSTED_ACCOUNTS)?);
        let mut ids: BTreeSet<u64> = in_one_step(&engine, || {
            new.iter().flat_map(|name| opening(Who::Program(name))).map(|rule| add(&engine, &rule, &mut accounts, true)).collect()
        })?;
        ids.extend(self.expected.keys());
        self.open.extend(new.iter().cloned());
        self.read_back(&engine, &ids)
    }

    /// As Windows gives them back, and only ours: one that someone added just now is noticed the next time.
    fn read_back(&mut self, engine: &WfpEngine, ours: &BTreeSet<u64>) -> Result<(), Error> {
        self.expected = engine.filters_in(PROGRAMS_SUBLAYER_KEY, true)?;
        self.expected.retain(|id, _| ours.contains(id));
        Ok(())
    }
}

/// Whether every running program that was started under this name really is the file. One could have been started from
/// another file that stood there before. Must be asked after the file was opened, and for a personal folder held.
/// False too if none is running: then the name is one that Windows and we do not write in the same way.
/// `closed` says that nobody but an administrator could ever put a file there. Then none has to run: some tools end right
/// after the first refusal, and whoever may start the program could open it at any time anyway. And then a process that Windows does not tell
/// about is one of its own protected ones, as some of `svchost.exe` are. Elsewhere it counts as another program.
fn all_run_from(name: &str, file: &File, running: &[(u32, String)], closed: bool) -> bool {
    let short = name.rsplit('\\').next().unwrap_or_default();
    let mut seen = false;
    running.iter().all(|(pid, exe)| match identity::started_from(*pid) {
        Some(from) if from.to_lowercase() == name => {
            let answer = identity::what_runs(*pid, file);
            seen |= answer == Runs::This;
            matches!(answer, Runs::This | Runs::Ended) || answer == Runs::NotTold && closed
        }
        Some(_) => true,
        None => closed || !exe.eq_ignore_ascii_case(short),
    }) && (seen || closed)
}

/// A program in a personal folder that the manager allowed.
struct Held {
    ids: Vec<u64>,
    image: Image,
    allowed: OnlineProgram,
}

/// What to tell the manager, without a flood of it.
#[derive(Default)]
struct Told {
    since: Option<Instant>,
    names: BTreeSet<String>,
}

#[derive(Debug, PartialEq)]
enum Tell {
    Nothing,
    This,
    ThatThereAreMore,
}

impl Told {
    /// Whether `about` would have something to say.
    fn has_room_for(&self, name: &str, now: Instant) -> bool {
        self.since.is_none_or(|since| now.duration_since(since) >= DAY) || self.names.len() <= MOST_REFUSALS && !self.names.contains(name)
    }

    fn about(&mut self, name: &str, now: Instant) -> Tell {
        if self.since.is_none_or(|since| now.duration_since(since) >= DAY) {
            *self = Self { since: Some(now), names: BTreeSet::new() };
        }
        if self.names.len() > MOST_REFUSALS || !self.names.insert(name.to_string()) {
            return Tell::Nothing;
        }
        if self.names.len() > MOST_REFUSALS { Tell::ThatThereAreMore } else { Tell::This }
    }
}

fn details(name: &str, refusal: &Refusal) -> String {
    // Only the file name: the folders tell the name of the person.
    let app: String = name.rsplit('\\').next().unwrap_or_default().chars().take(100).collect();
    let mut details = serde_json::json!({ "app": app, "reason": refusal.reason });
    if let Some(OnlineProgram { program, publisher }) = &refusal.allow {
        details["program"] = program.as_str().into();
        details["publisher"] = publisher.as_str().into();
    }
    details.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
enum Mode {
    #[default]
    Off,
    /// Watch-only mode: say what would be refused, and refuse nothing.
    Watch,
    On,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct Options {
    mode: Mode,
    allowed: Vec<OnlineProgram>,
    work_tools: bool,
}

impl Options {
    /// A pause changes nothing here: it opens sites, not programs.
    fn new(config: &FilterConfig) -> Self {
        let mode = match (config.only_installed, config.watch_only) {
            (false, _) => Mode::Off,
            (true, true) => Mode::Watch,
            (true, false) => Mode::On,
        };
        Self { mode, allowed: config.online_programs.clone(), work_tools: config.allow_work_tools }
    }
}

struct Programs {
    drive: String,
    options: Options,
    /// Installed programs, as the firewall writes them.
    known: BTreeSet<String>,
    kept: Kept,
    /// Windows removes the rules of this session when the agent ends.
    session: Option<WfpEngine>,
    held: HashMap<String, Held>,
    /// Something else ran under the name of one of these while the real file was held. Not opened again, wherever it is,
    /// until the settings change.
    swapped: Vec<OnlineProgram>,
    /// What runs: when each began, because numbers are used again, and what it was started from.
    running: HashMap<u32, (Option<u64>, String)>,
    /// New ones that no look had time for yet.
    waiting: Vec<(u32, String)>,
    signers: Found<Option<String>>,
    refused: HashMap<String, Instant>,
    told: Told,
    events: Option<RefusedConnections>,
}

impl Programs {
    fn new(drive: String, known: BTreeSet<String>) -> Self {
        Self {
            drive, known, options: Options::default(), kept: Kept::default(), session: None, held: HashMap::new(), swapped: Vec::new(), running: HashMap::new(), waiting: Vec::new(),
            signers: Found::new(), refused: HashMap::new(), told: Told::default(), events: None,
        }
    }

    /// Which programs the manager allowed, without those that something else was put in the place of.
    fn allowed(&self) -> Vec<OnlineProgram> {
        self.options.allowed.iter().filter(|program| !self.swapped.contains(program)).cloned().collect()
    }

    fn judge_file(&self, name: &str, image: &Image, signer: &dyn Fn(&Image) -> Option<String>) -> Answer {
        online::judge(name, image, &self.drive, &Rules { allowed: &self.allowed(), work_tools: self.options.work_tools }, signer)
    }

    /// A first answer, and the file it is about. That a maker is allowed must be asked again of the held file. Without
    /// `read_signature` the maker counts as unknown.
    fn judge(&self, name: &str, read_signature: bool) -> (Answer, Option<Image>) {
        let read = |image: &Image| self.signers.get(image, || Some(identity::verified_signer(&image.path))).flatten();
        let signer = |image: &Image| read_signature.then(|| read(image)).flatten();
        match online::exact_path(name, &self.drive).map(Image::open) {
            Some(Ok(image)) => (self.judge_file(name, &image, &signer), Some(image)),
            Some(Err(_)) => (Answer::Refused(Refusal { reason: "its file cannot be opened", allow: None }), None),
            None => (Answer::Refused(Refusal { reason: "not on the drive of Windows", allow: None }), None),
        }
    }

    /// Whether this program can be one that the manager allowed, and only its signature says so.
    fn needs_signature(&self, name: &str) -> bool {
        let allowed = self.allowed();
        !allowed.is_empty()
            && online::exact_path(name, &self.drive).and_then(|path| Image::open(path).ok()).is_some_and(|image| online::needs_signature(&image, &allowed))
    }

    /// Looks at what runs now, and first of all at what runs under the names of held programs. Returns the new ones.
    fn see(&mut self) -> Vec<(u32, String)> {
        let Some(now) = running() else { return Vec::new() };
        self.running.retain(|pid, _| now.iter().any(|(other, _)| other == pid));
        let mut new = Vec::new();
        for (pid, _) in now {
            let began = identity::began(pid);
            if self.running.get(&pid).is_none_or(|(known, _)| *known != began) {
                let name = identity::started_from(pid).unwrap_or_default().to_lowercase();
                self.running.insert(pid, (began, name.clone()));
                new.push((pid, name));
            }
        }
        // Each time, and not only the new ones: a process made from a file that stood there before has the name too, and so
        // has a second file in a folder that tells large and small letters apart.
        let mut runs = BTreeSet::new();
        let mut others = Vec::new();
        for (pid, (_, name)) in &self.running {
            let Some(held) = self.held.get(name) else { continue };
            match identity::what_runs(*pid, &held.image.file) {
                Runs::Ended => continue,
                Runs::This => {}
                Runs::NotTold if identity::has_ended(*pid) => continue,
                Runs::Another | Runs::NotTold => others.push((name.clone(), held.allowed.clone())),
            }
            runs.insert(name.clone());
        }
        // Not only what runs: a program that lives for a moment is not seen here.
        let two_can_stand_there = |(name, held): (&String, &Held)| identity::letters_count(&held.image.path).then(|| (name.clone(), held.allowed.clone()));
        others.extend(self.held.iter().filter_map(two_can_stand_there));
        for (name, allowed) in others {
            self.close_out(&name, allowed);
        }
        let ended = |(name, held): (&String, &Held)| (self.swapped.contains(&held.allowed) || !runs.contains(name)).then(|| name.clone());
        let ended: Vec<String> = self.held.iter().filter_map(ended).collect();
        for name in ended {
            // If the rule cannot be taken away, the file stays held.
            if let Some(held) = self.held.remove(&name) {
                if !self.close(&held) {
                    self.held.insert(name, held);
                }
            }
        }
        new
    }

    /// Something else can use, or used, the permit of this program. It is not opened again until the settings change.
    fn close_out(&mut self, name: &str, allowed: OnlineProgram) {
        if self.swapped.contains(&allowed) {
            return;
        }
        warn!(name, "Another program ran or can run under the name of an allowed one");
        if let Some(logger) = crate::logging::logger() {
            logger.log_bypass_attempt("program_swapped", &format!("{} from {}", allowed.program, allowed.publisher), true);
        }
        self.swapped.push(allowed);
    }

    /// New programs that run. Their first connection is often refused already, and the message about that is quicker.
    /// Does a limited amount of work, or a person who goes on starting programs would keep everything else waiting. What is
    /// left comes the next time, and what can be told quickly comes before what takes a signature.
    fn look(&mut self) {
        let began = Instant::now();
        let mut waiting = std::mem::take(&mut self.waiting);
        waiting.extend(self.see());
        let mut signatures = 0;
        for need_signature in [false, true] {
            for (pid, name) in std::mem::take(&mut waiting) {
                if began.elapsed() >= LONGEST_LOOK || need_signature && signatures == MOST_SIGNATURES {
                    self.waiting.push((pid, name));
                    continue;
                }
                if name.is_empty() || self.held.contains_key(&name) || !identity::is_opened_by_a_person(pid) {
                    continue;
                }
                if !need_signature && self.needs_signature(&name) {
                    waiting.push((pid, name));
                    continue;
                }
                // Also a known one: its folder may be gone, and the person can have made it again.
                if !self.known.contains(&name) || self.judge(&name, false).0 != Answer::Installed {
                    self.known.remove(&name);
                    self.learn(&name, need_signature);
                }
                // Reading a signature can take a second, and the held programs come first.
                if need_signature {
                    signatures += 1;
                    let new = self.see();
                    self.waiting.extend(new);
                }
            }
        }
        // One that starts the same program again and again fills no list.
        let mut names = BTreeSet::new();
        self.waiting.retain(|(_, name)| names.insert(name.clone()));
        self.waiting.truncate(MOST_WAITING);
    }

    fn is_open(&self, name: &str) -> bool {
        self.known.contains(name) || self.held.contains_key(name)
    }

    /// Opens a program if it may go online, and says why not otherwise. A program that has ended meanwhile gets nothing.
    fn learn(&mut self, name: &str, read_signature: bool) -> Option<Refusal> {
        match self.judge(name, read_signature) {
            // The folder is closed to people, so the path goes on leading to this file.
            (Answer::Installed, Some(image)) => {
                if running().is_some_and(|running| all_run_from(name, &image.file, &running, true)) {
                    self.known.insert(name.to_string());
                }
                None
            }
            (Answer::AllowedByMaker(allowed), Some(image)) if identity::letters_count(&image.path) => {
                self.close_out(name, allowed);
                None
            }
            (Answer::AllowedByMaker(_), Some(_)) => {
                self.open_while_it_runs(name);
                None
            }
            (Answer::Refused(refusal), _) => Some(refusal),
            _ => None,
        }
    }

    /// The file as nobody can change it any more, if it is one that the manager allowed. Nothing that was found out before
    /// counts: another file could stand there now.
    fn hold_allowed(&self, name: &str) -> Option<(Image, OnlineProgram)> {
        let image = Image::hold(online::exact_path(name, &self.drive)?).ok()?;
        match self.judge_file(name, &image, &|image| identity::verified_signer(&image.path)) {
            Answer::AllowedByMaker(allowed) if all_run_from(name, &image.file, &running()?, false) => Some((image, allowed)),
            _ => None,
        }
    }

    fn open_while_it_runs(&mut self, name: &str) {
        if self.options.mode != Mode::On {
            return;
        }
        let Some((image, allowed)) = self.hold_allowed(name) else {
            return warn!(name, "A program that is allowed online could not be held, or changed while it was looked at");
        };
        let open = |engine: &WfpEngine| {
            let mut accounts = Accounts::new(TRUSTED_ACCOUNTS)?;
            in_one_step(engine, || opening(Who::Program(name)).iter().map(|rule| add(engine, rule, &mut accounts, false)).collect::<Result<Vec<_>, _>>())
        };
        if self.session.is_none() {
            // It may already be there.
            let _ = WfpEngine::open().and_then(|engine| add_sublayer(&engine));
            self.session = WfpEngine::open_temporary().ok();
        }
        match self.session.as_ref().map(open) {
            Some(Ok(ids)) => {
                self.held.insert(name.to_string(), Held { ids, image, allowed });
            }
            Some(Err(e)) => warn!(%e, name, "Could not open an allowed program"),
            None => warn!(name, "Could not open an allowed program"),
        }
    }

    fn close(&self, held: &Held) -> bool {
        self.session.as_ref().is_none_or(|engine| in_one_step(engine, || held.ids.iter().try_for_each(|id| engine.delete_filter(*id))).is_ok())
    }

    /// Ends all rules for programs in personal folders. What runs is looked at again.
    fn let_go(&mut self) {
        // The rules go first, with the session.
        self.session = None;
        self.held.clear();
        self.swapped.clear();
        self.running.clear();
        self.waiting.clear();
        self.refused.clear();
    }

    /// Rules in our sublayer that go with a session, when ours has ended: someone else's.
    fn remove_others(&self) {
        let removed = WfpEngine::open().and_then(|engine| {
            let ids = engine.filters_in(PROGRAMS_SUBLAYER_KEY, false)?;
            in_one_step(&engine, || ids.keys().try_for_each(|id| engine.delete_filter(*id)))
        });
        if let Err(e) = removed {
            warn!(%e, "Could not remove a rule that is not ours");
        }
    }

    fn was_refused(&mut self, refused: &Refused, now: Instant) {
        let name = &refused.program;
        let is_new = || self.refused.get(name).is_none_or(|last| now.duration_since(*last) >= LOOK_AGAIN);
        // The pings of all programs. Nobody can allow those.
        if name.eq_ignore_ascii_case("System") {
            return;
        }
        if self.options.mode != Mode::On || !self.kept.refusing.contains(&refused.filter) || self.is_open(name) || !is_new() {
            return;
        }
        // For the manager only as long as there is something to tell, because it takes reading the whole file.
        let read_signature = self.told.has_room_for(name, now) || self.needs_signature(name);
        let refusal = self.learn(name, read_signature);
        if self.is_open(name) {
            self.apply(false);
            return;
        }
        self.refused.retain(|_, last| now.duration_since(*last) < LOOK_AGAIN);
        self.refused.insert(name.clone(), now);
        if let Some(refusal) = refusal {
            self.tell("program_refused", name, &refusal, now);
        }
    }

    fn tell(&mut self, event: &str, name: &str, refusal: &Refusal, now: Instant) {
        let text = match self.told.about(name, now) {
            Tell::Nothing => return,
            Tell::This => details(name, refusal),
            Tell::ThatThereAreMore => details("More programs", &Refusal { reason: "not listed one by one until tomorrow", allow: None }),
        };
        info!(name, reason = refusal.reason, "This program may not go online");
        if let Some(logger) = crate::logging::logger() {
            logger.log_service_event(event, &text);
        }
    }

    /// Nothing is refused in watch-only mode, so there is no message, and a very short connection is missed.
    fn watch(&mut self, now: Instant) {
        for pid in port::online() {
            let Some(name) = self.running.get(&pid).map(|(_, name)| name).filter(|name| !name.is_empty() && !self.is_open(name)).cloned() else { continue };
            if self.told.has_room_for(&name, now) && identity::is_opened_by_a_person(pid) {
                if let (Answer::Refused(refusal), _) = self.judge(&name, true) {
                    self.tell("would_block_net", &name, &refusal, now);
                }
            }
        }
    }

    /// Brings Windows in line with what is known. Returns whether all rules are in place.
    fn apply(&mut self, verify: bool) -> bool {
        let new: BTreeSet<String> = self.known.difference(&self.kept.open).cloned().collect();
        let first = self.kept.expected.is_empty();
        let check = || Ok(first || !verify || self.kept.is_intact()? && self.are_only_ours_in_the_session()?);
        let intact = match check() {
            Ok(intact) => intact,
            Err::<_, Error>(e) => {
                error!(%e, "The rules for programs could not be checked, will retry");
                return false;
            }
        };
        let result = if first || !intact || self.kept.open.iter().any(|name| !self.known.contains(name)) {
            if !intact {
                self.let_go();
                self.remove_others();
            }
            Kept::install(&self.known).map(|kept| self.kept = kept)
        } else if !new.is_empty() {
            self.kept.open(&new)
        } else {
            return true;
        };
        match result {
            Ok(()) if first => info!(programs = self.known.len(), "Only installed programs can go online"),
            Ok(()) if !intact => {
                warn!("The rules for programs had been changed, reinstalled");
                super::report_change("rules for programs reinstalled");
            }
            Ok(()) => {}
            Err(e) => {
                error!(%e, "The rules for programs are not in place, will retry");
                self.kept = Kept::default();
                return false;
            }
        }
        save(&self.known);
        true
    }

    fn are_only_ours_in_the_session(&self) -> Result<bool, Error> {
        let ours: BTreeSet<u64> = self.held.values().flat_map(|held| held.ids.iter().copied()).collect();
        Ok(WfpEngine::open()?.filters_in(PROGRAMS_SUBLAYER_KEY, false)?.into_keys().collect::<BTreeSet<_>>() == ours)
    }

    /// The rights of a file can change, and programs are removed.
    fn judge_known_again(&mut self) {
        let known = std::mem::take(&mut self.known);
        self.known = known.into_iter().filter(|name| self.judge(name, false).0 == Answer::Installed).collect();
    }

    /// Returns whether everything is as it should be.
    fn turn(&mut self, look: u32, refused: &mpsc::Sender<Refused>) -> bool {
        let verify = look.is_multiple_of(VERIFY_EVERY);
        if self.options.mode != Mode::On {
            self.events = None;
            self.session = None;
            self.held.clear();
            self.kept = Kept::default();
            if self.options.mode == Mode::Watch {
                self.look();
                self.watch(Instant::now());
            }
            if !verify {
                return true;
            }
            inspect::keep_scripts_out_of_browsers(false);
            return match remove() {
                Ok(true) => {
                    info!("Every program can go online again");
                    true
                }
                Ok(false) => true,
                Err(e) => {
                    error!(%e, "The rules for programs could not be removed, will retry");
                    false
                }
            };
        }
        if look.is_multiple_of(JUDGE_AGAIN_EVERY) {
            self.judge_known_again();
        }
        self.look();
        let in_place = self.apply(verify);
        if verify {
            inspect::keep_scripts_out_of_browsers(true);
            if self.events.is_none() {
                let refused = refused.clone();
                // Full when a program tries again and again. Then `look` still finds new programs.
                self.events = RefusedConnections::follow(move |what| drop(refused.try_send(what)))
                    .inspect_err(|e| warn!(%e, "Refused programs are not reported"))
                    .ok();
            }
        }
        in_place
    }
}

fn save(known: &BTreeSet<String>) {
    let written = serde_json::to_vec(known).map_err(std::io::Error::from).and_then(|data| std::fs::write(KNOWN, data));
    if let Err(e) = written {
        warn!(%e, "Could not keep the list of installed programs");
    }
}

/// Each is judged again before it is used.
fn saved() -> BTreeSet<String> {
    std::fs::read(KNOWN).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default()
}

pub async fn run(shared: Arc<SharedConfig>, mut shutdown: watch::Receiver<bool>) {
    let mut config = shared.subscribe();
    let (sender, mut refused) = mpsc::channel(64);
    let mut interval = tokio::time::interval(LOOK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Without it no program would be known, and all of them would be refused.
    let mut programs = online::windows_drive().map(|drive| Programs::new(drive, saved()));
    let mut looks = 0u32;
    loop {
        tokio::select! {
            // New settings and the check of the rules come before what a program can cause again and again.
            biased;
            // The rules stay: they must hold while the filter is not running, for example in Safe Mode.
            _ = shutdown.changed() => return,
            _ = config.changed() => interval.reset_immediately(),
            _ = interval.tick() => {
                let wanted = Options::new(&config.borrow_and_update());
                let Some(programs) = &mut programs else {
                    shared.set_problem(Problem::Programs, wanted.mode == Mode::On);
                    continue;
                };
                if programs.options != wanted {
                    // What watch-only mode told is told again when it is really refused.
                    if programs.options.mode != wanted.mode {
                        programs.told = Told::default();
                    }
                    programs.options = wanted;
                    programs.let_go();
                    looks = 0;
                }
                let works = tokio::task::block_in_place(|| programs.turn(looks, &sender));
                if !works || looks.is_multiple_of(VERIFY_EVERY) {
                    shared.set_problem(Problem::Programs, !works);
                }
                looks = looks.wrapping_add(1);
            }
            Some(what) = refused.recv() => {
                if let Some(programs) = &mut programs {
                    tokio::task::block_in_place(|| programs.was_refused(&what, Instant::now()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALLED: &str = r"\device\harddiskvolume3\program files\browser\browser.exe";
    const MINE: &str = r"\device\harddiskvolume3\users\avery\desktop\mine.exe";

    /// What Windows does with these rules: the heaviest match decides. `trusted` is an account of Windows or an administrator.
    fn opens(programs: &[&str], program: &str, trusted: bool, way: Way, v6: bool, protocol: u8, icmp_type: u16) -> bool {
        let opened = [Who::TrustedAccounts, Who::Program("System")].into_iter().chain(programs.iter().map(|name| Who::Program(name))).flat_map(opening);
        let covers = |rule: &Rule| {
            let who = match rule.who {
                Who::Everyone => true,
                Who::TrustedAccounts => trusted,
                Who::Program(name) => name == program,
            };
            who && rule.way == way && rule.v6 == v6 && (rule.protocols.is_empty() || rule.protocols.contains(&protocol))
                && (rule.icmp_types.is_empty() || rule.icmp_types.contains(&icmp_type))
        };
        let all = refusing().into_iter().chain(opened);
        let decides = all.filter(covers).max_by_key(Rule::weight);
        decides.is_none_or(|rule| rule.who != Who::Everyone)
    }

    #[test]
    fn a_program_that_is_not_known_gets_no_tcp_no_udp_and_no_ping() {
        for (way, v6) in EACH_WAY {
            for protocol in [6, 17] {
                assert!(!opens(&[INSTALLED], MINE, false, way, v6, protocol, 0), "{way:?} {v6} {protocol}");
                assert!(!opens(&[], INSTALLED, false, way, v6, protocol, 0), "not looked at yet, so closed");
                assert!(opens(&[INSTALLED], INSTALLED, false, way, v6, protocol, 0));
                assert!(opens(&[], MINE, true, way, v6, protocol, 0), "Windows, or the setup file an administrator started");
                assert!(opens(&[], "System", false, way, v6, protocol, 0), "shared folders and printers");
            }
        }
        for (v6, protocol, ping) in [(false, 1, 8), (true, 58, 128)] {
            for (program, trusted) in [(MINE, false), (INSTALLED, false), ("System", true)] {
                assert!(!opens(&[INSTALLED], program, trusted, Way::Out, v6, protocol, ping), "{program}");
            }
        }
        // The network needs these, whichever program Windows says they belong to: neighbours, "too large", IGMP.
        for (v6, protocol, kind) in [(true, 58, 135), (true, 58, 136), (true, 58, 2), (false, 1, 3), (false, 2, 0)] {
            assert!([Way::Out, Way::In].iter().all(|way| opens(&[], "", false, *way, v6, protocol, kind)), "{protocol} {kind}");
        }
    }

    /// The rules name no address, so they count inside the house and on this PC too, and in no case open an address.
    #[test]
    fn a_rule_for_a_program_opens_nothing_that_the_rules_for_addresses_block() {
        assert_ne!(PROGRAMS_SUBLAYER_KEY, super::super::engine::CONTENT_FILTER_SUBLAYER_KEY);
        assert!(refusing().iter().all(|rule| rule.who == Who::Everyone) && refusing().len() == 6);
        assert!(opening(Who::Program(INSTALLED)).iter().all(|rule| rule.protocols.is_empty()));
    }

    #[test]
    fn the_accounts_of_windows_and_elevated_administrators_are_trusted_and_a_person_is_not() {
        use windows::core::HSTRING;
        use windows::Win32::Foundation::{BOOL, HANDLE};
        use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
        use windows::Win32::Security::*;
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        assert!(Accounts::new(TRUSTED_ACCOUNTS).is_ok());
        unsafe {
            let (mut token, mut asked) = (HANDLE::default(), HANDLE::default());
            OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut token).unwrap();
            // Without the rights of an administrator, as a standard account is.
            let mut group = SID_AND_ATTRIBUTES::default();
            let mut sid = PSID::default();
            windows::Win32::Security::Authorization::ConvertStringSidToSidW(&HSTRING::from("S-1-5-32-544"), &mut sid).unwrap();
            group.Sid = sid;
            for (without_rights, is_trusted) in [(true, false), (false, has_group(token, sid))] {
                let mut mine = token;
                if without_rights {
                    CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE, Some(&[group]), None, None, &mut mine).unwrap();
                }
                DuplicateToken(mine, SecurityIdentification, &mut asked).unwrap();
                let mut descriptor = PSECURITY_DESCRIPTOR::default();
                ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(TRUSTED_ACCOUNTS), SDDL_REVISION_1, &mut descriptor, None).unwrap();
                let (mut granted, mut allowed, mut size) = (0, BOOL(0), size_of::<PRIVILEGE_SET>() as u32);
                let mut privileges = PRIVILEGE_SET::default();
                AccessCheck(descriptor, asked, FWP_ACTRL_MATCH_FILTER, &GENERIC_MAPPING::default(), Some(&mut privileges), &mut size, &mut granted, &mut allowed).unwrap();
                assert_eq!(allowed.as_bool(), is_trusted, "without the rights of an administrator: {without_rights}");
            }
        }
    }

    unsafe fn has_group(token: windows::Win32::Foundation::HANDLE, sid: windows::Win32::Security::PSID) -> bool {
        use windows::Win32::Security::{CheckTokenMembership, DuplicateToken, SecurityIdentification};
        let (mut asked, mut found) = (windows::Win32::Foundation::HANDLE::default(), windows::Win32::Foundation::BOOL(0));
        DuplicateToken(token, SecurityIdentification, &mut asked).unwrap();
        CheckTokenMembership(asked, sid, &mut found).unwrap();
        found.as_bool()
    }

    fn start(program: &std::path::Path) -> std::process::Child {
        std::process::Command::new(program).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap()
    }

    fn end(mut child: std::process::Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_held_program_cannot_be_replaced_and_an_earlier_one_under_its_name_is_found() {
        let folder = folder("held");
        // A name of its own: a program of another test that is just ending counts as unknown when it has the same name.
        let (program, aside) = (folder.join("held-chat.exe"), folder.join("earlier.exe"));
        let ping = r"C:\Windows\System32\ping.exe";
        std::fs::copy(ping, &program).unwrap();

        let earlier = start(&program);
        let name = identity::started_from(earlier.id()).unwrap().to_lowercase();
        let hold = |path: &std::path::Path| Image::hold(path.into()).unwrap().file;
        let file = hold(&program);
        let ran = running().unwrap();
        assert!(all_run_from(&name, &file, &ran, false), "the real one");
        assert!(!all_run_from(&name.replace("chat", "other"), &file, &ran, false), "nothing runs under this name");
        assert!(all_run_from(&name.replace("chat", "other"), &file, &ran, true), "installed, and it has ended already");
        assert!(std::fs::rename(&program, &aside).is_err() && std::fs::write(&program, "x").is_err() && std::fs::remove_file(&program).is_err());
        assert!(std::fs::rename(&folder, folder.with_extension("old")).is_err(), "the folder above it");
        drop(file);

        // Now the running one is put aside, and a harmless file stands in its place.
        std::fs::rename(&program, &aside).unwrap();
        std::fs::copy(ping, &program).unwrap();
        let file = hold(&program);
        let real = start(&program);
        let swapped = !all_run_from(&name, &file, &running().unwrap(), false) && !all_run_from(&name, &file, &running().unwrap(), true);
        end(earlier);
        let only_real = all_run_from(&name, &file, &running().unwrap(), false);
        end(real);
        drop(file);
        // A virus scanner can hold a copy for a moment.
        let _ = std::fs::remove_dir_all(&folder);
        assert!(swapped && only_real, "{swapped} {only_real}");
    }

    const PING: &str = r"C:\Windows\System32\ping.exe";

    /// By its full name, because a build server has a short one in its temporary folder.
    fn folder(name: &str) -> std::path::PathBuf {
        let folder = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    /// Never adds a rule: nothing here is allowed and also in order.
    fn programs(allowed: &OnlineProgram) -> Programs {
        let mut programs = Programs::new(online::windows_drive().unwrap(), BTreeSet::new());
        programs.options = Options { mode: Mode::On, allowed: vec![allowed.clone()], work_tools: false };
        programs
    }

    fn chat() -> OnlineProgram {
        OnlineProgram { program: "ping.exe".into(), publisher: "Chat Company Inc.".into() }
    }

    #[test]
    fn a_signature_that_was_found_earlier_does_not_count_once_the_file_is_held() {
        let folder = folder("signed");
        let program = folder.join("chat.exe");
        std::fs::copy(PING, &program).unwrap();
        let child = start(&program);
        let name = identity::started_from(child.id()).unwrap().to_lowercase();
        let programs = programs(&chat());
        // As if a signed file had stood there while Windows looked.
        let path = online::exact_path(&name, &programs.drive).unwrap();
        programs.signers.get(&Image::hold(path).unwrap(), || Some(Some(chat().publisher)));
        let (first, held) = (programs.judge(&name, true).0, programs.hold_allowed(&name).is_some());
        end(child);
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!((first, held), (Answer::AllowedByMaker(chat()), false));
    }

    #[test]
    fn a_program_under_the_name_of_a_held_one_ends_the_permission_for_that_maker_everywhere() {
        let folder = folder("swap");
        let (program, aside) = (folder.join("chat.exe"), folder.join("earlier.exe"));
        std::fs::copy(PING, &program).unwrap();
        let earlier = start(&program);
        let name = identity::started_from(earlier.id()).unwrap().to_lowercase();
        std::fs::rename(&program, &aside).unwrap();
        std::fs::copy(PING, &program).unwrap();
        let mut programs = programs(&chat());
        let hold = || Held { ids: Vec::new(), image: Image::hold(program.clone()).unwrap(), allowed: chat() };
        // Known by its number already, so it is not new.
        programs.see();
        programs.held.insert(name.clone(), hold());
        programs.see();
        let (closed, allowed) = (programs.held.is_empty(), programs.allowed());
        end(earlier);
        // The settings change, and only the real one runs.
        programs.let_go();
        let real = start(&program);
        programs.held.insert(name, hold());
        programs.see();
        let stays = (programs.held.len(), programs.allowed());
        end(real);
        programs.see();
        let after = programs.held.len();
        drop(programs);
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!((closed, allowed), (true, vec![]));
        assert_eq!((stays, after), ((1, vec![chat()]), 0));
    }

    /// A standard user can make Windows tell large and small letters apart in a folder. The firewall does not.
    #[test]
    fn a_second_file_with_other_letters_beside_a_held_one_is_found() {
        let folder = folder("letters");
        let plain = folder.to_str().unwrap().trim_start_matches(r"\\?\");
        std::process::Command::new(r"C:\Windows\System32\fsutil.exe").args(["file", "setCaseSensitiveInfo", plain, "enable"]).output().unwrap();
        let (program, second) = (folder.join("letters-chat.exe"), folder.join("LETTERS-chat.exe"));
        std::fs::copy(PING, &program).unwrap();
        std::fs::copy(PING, &second).unwrap();
        let real = start(&program);
        let name = identity::started_from(real.id()).unwrap().to_lowercase();
        let mut programs = programs(&chat());
        let image = Image::hold(online::exact_path(&name, &programs.drive).unwrap()).unwrap();
        let other = start(&second);
        let same_name = identity::started_from(other.id()).unwrap().to_lowercase() == name;
        let answer = identity::what_runs(other.id(), &image.file);
        end(other);
        // The second one has ended, and the folder alone is enough. A first look at the program does not open it either.
        programs.signers.get(&image, || Some(Some(chat().publisher)));
        programs.learn(&name, true);
        let at_first = (programs.held.len(), programs.swapped.len());
        programs.let_go();
        programs.held.insert(name.clone(), Held { ids: Vec::new(), image, allowed: chat() });
        programs.see();
        let after = (programs.held.len(), programs.swapped.len());
        end(real);
        drop(programs);
        let files = std::fs::read_dir(&folder).unwrap().count();
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!((files, same_name, answer), (2, true, Runs::Another));
        assert_eq!((at_first, after), ((0, 1), (0, 1)));
        assert!(!identity::letters_count(std::path::Path::new(r"\\?\C:\Windows\explorer.exe")));
    }

    /// `Child` holds a handle, so Windows still answers about the ended ones, as with a program that starts another one.
    #[test]
    fn an_ended_process_is_not_taken_for_another_program_and_does_not_keep_the_file_held() {
        let folder = folder("ended");
        let program = folder.join("chat.exe");
        std::fs::copy(PING, &program).unwrap();
        let real = start(&program);
        let name = identity::started_from(real.id()).unwrap().to_lowercase();
        let mut programs = programs(&chat());
        let image = Image::hold(program.clone()).unwrap();
        // Also at the moment when it ends.
        let mut ended = Vec::new();
        let answers: BTreeSet<_> = (0..40).map(|n| {
            let mut child = start(&program);
            child.kill().unwrap();
            if n % 2 == 0 {
                child.wait().unwrap();
            }
            let answer = format!("{:?}", identity::what_runs(child.id(), &image.file));
            ended.push(child);
            answer
        }).collect();
        programs.held.insert(name.clone(), Held { ids: Vec::new(), image, allowed: chat() });
        programs.see();
        let while_it_runs = (programs.swapped.clone(), programs.held.len());
        let file = &programs.held[&name].image.file;
        let all = all_run_from(&name, file, &running().unwrap(), false);
        end(real);
        let nobody = all_run_from(&name, file, &running().unwrap(), false);
        programs.see();
        let after = (programs.swapped.clone(), programs.held.len());
        ended.into_iter().for_each(end);
        drop(programs);
        let _ = std::fs::remove_dir_all(&folder);
        assert!(answers.contains("Ended") && !answers.contains("Another"), "{answers:?}");
        assert_eq!((while_it_runs, all), ((vec![], 1), true));
        assert_eq!((after, nobody), ((vec![], 0), false));
    }

    #[test]
    fn a_look_does_a_limited_amount_of_work_and_what_needs_no_signature_comes_first() {
        // Not the program of the other tests, which run at the same time.
        const WAITS: &str = r"C:\Windows\System32\waitfor.exe";
        let folder = folder("flood");
        let mut programs = programs(&OnlineProgram { program: "waitfor.exe".into(), publisher: "Chat Company Inc.".into() });
        programs.see();
        // As many programs as the person likes, each one with the name of an allowed program inside.
        let flood: Vec<_> = (0..3 * MOST_SIGNATURES).map(|n| {
            let program = folder.join(format!("{n}.exe"));
            std::fs::copy(WAITS, &program).unwrap();
            let signal = format!("filtertest{}{n}", std::process::id());
            std::process::Command::new(&program).args(["/t", "60", &signal]).stdout(std::process::Stdio::null()).spawn().unwrap()
        }).collect();
        let by_a_person = identity::is_opened_by_a_person(flood[0].id());
        let place = format!("{}{}", programs.drive, &folder.to_str().unwrap()[r"\\?\C:".len()..]).to_lowercase();
        let left = |programs: &Programs| programs.waiting.iter().filter(|(_, name)| name.starts_with(&place)).count();
        let explorer = format!(r"{}\windows\explorer.exe", programs.drive.to_lowercase());
        let runs = running().unwrap().into_iter().find(|(pid, exe)| exe.eq_ignore_ascii_case("explorer.exe") && identity::is_opened_by_a_person(*pid));
        programs.look();
        let after_one = left(&programs);
        // An installed program behind all of them.
        programs.waiting.extend(runs.iter().map(|(pid, _)| (*pid, explorer.clone())));
        let mut left_when_known = None;
        let mut looks = 1;
        while left(&programs) > 0 && looks < 100 {
            programs.look();
            looks += 1;
            if programs.known.contains(&explorer) {
                left_when_known.get_or_insert(left(&programs));
            }
        }
        flood.into_iter().for_each(end);
        let _ = std::fs::remove_dir_all(&folder);
        if by_a_person {
            assert!(after_one >= 2 * MOST_SIGNATURES && (3..100).contains(&looks), "{after_one} {looks}");
            assert!(runs.is_none() || left_when_known.is_some_and(|left| left > 0), "{left_when_known:?}");
        }
    }

    #[test]
    fn a_signature_is_read_once_and_only_where_someone_is_told_or_a_maker_is_allowed() {
        let folder = folder("once");
        let program = folder.join("chat.exe");
        std::fs::copy(PING, &program).unwrap();
        let mut programs = programs(&OnlineProgram { program: "other.exe".into(), publisher: "x".into() });
        let name = format!("{}{}", programs.drive, &program.to_str().unwrap()[r"\\?\C:".len()..]).to_lowercase();
        let image = Image::open(online::exact_path(&name, &programs.drive).unwrap()).unwrap();
        let journal = identity::last_change(&image.file).is_some();
        // What stands here for a signature that was read before.
        programs.signers.get(&image, || Some(Some("Chat Company Inc.".to_string())));
        let found = |programs: &Programs, read| match programs.judge(&name, read).0 {
            Answer::Refused(refusal) => refusal.allow.map(|allow| allow.publisher),
            other => panic!("{other:?}"),
        };
        let (read, not_read) = (found(&programs, true), found(&programs, false));
        let needed = programs.needs_signature(&name);
        programs.options.allowed = vec![chat()];
        let needed_now = programs.needs_signature(&name);
        drop(image);
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!((read.is_some(), not_read), (journal, None));
        assert_eq!((needed, needed_now), (false, true));
        let now = Instant::now();
        assert!(programs.told.has_room_for("a", now) && programs.told.about("a", now) == Tell::This && !programs.told.has_room_for("a", now));
        assert!(programs.told.has_room_for("b", now) && programs.told.has_room_for("a", now + DAY));
    }

    #[test]
    fn a_new_process_with_the_number_of_an_ended_one_is_looked_at() {
        let child = start(std::path::Path::new(PING));
        let mut programs = programs(&chat());
        programs.see();
        let quiet = programs.see().iter().any(|(pid, _)| *pid == child.id());
        programs.running.insert(child.id(), (Some(1), "ended".into()));
        let found = programs.see().into_iter().find(|(pid, _)| *pid == child.id());
        let name = programs.running[&child.id()].1.clone();
        end(child);
        assert!(!quiet && found.is_some_and(|(_, found)| found == name && found.ends_with("ping.exe")));
    }

    #[test]
    fn a_known_path_is_looked_at_again_when_a_program_starts_there() {
        let folder = folder("again");
        let program = folder.join("mine.exe");
        std::fs::copy(PING, &program).unwrap();
        let mut programs = programs(&chat());
        programs.see();
        let child = start(&program);
        let name = identity::started_from(child.id()).unwrap().to_lowercase();
        let by_a_person = identity::is_opened_by_a_person(child.id());
        programs.known.insert(name.clone());
        let began = Instant::now();
        programs.look();
        // On a busy PC one look can end before it gets to this program, which then waits for the next.
        while programs.waiting.iter().any(|(_, waiting)| *waiting == name) && began.elapsed() < Duration::from_secs(60) {
            programs.look();
        }
        end(child);
        let _ = std::fs::remove_dir_all(&folder);
        // Where tests run as a service, as on a build server, no program counts as opened by a person.
        assert!(!programs.known.contains(&name) || !by_a_person);
    }

    /// The path of a folder with a dot at its end leads, in the ordinary way, to a program an administrator installed.
    #[test]
    fn an_installed_program_is_permitted_also_when_it_has_ended_already() {
        let mut programs = programs(&chat());
        let explorer = format!(r"{}\windows\explorer.exe", programs.drive.to_lowercase());
        let not_there = format!(r"{}\windows\system32\no-such-program.exe", programs.drive.to_lowercase());
        let nobody_runs = format!(r"{}\windows\system32\winver.exe", programs.drive.to_lowercase());
        let dotted = format!(r"{}\windows.\explorer.exe", programs.drive.to_lowercase());
        programs.learn(&explorer, false);
        programs.learn(&nobody_runs, false);
        assert!(programs.known.contains(&explorer) && programs.known.contains(&nobody_runs));
        // Windows does not tell about all of these, because some are protected.
        let services = format!(r"{}\windows\system32\svchost.exe", programs.drive.to_lowercase());
        programs.learn(&services, false);
        assert!(programs.known.contains(&services));
        for name in [not_there, dotted] {
            programs.learn(&name, false);
            assert!(!programs.known.contains(&name), "{name}");
        }
    }

    #[test]
    fn the_manager_hears_of_each_program_once_a_day_and_never_of_too_many() {
        let (mut told, start) = (Told::default(), Instant::now());
        assert_eq!([told.about("a", start), told.about("a", start + DAY / 2)], [Tell::This, Tell::Nothing]);
        for n in 1..MOST_REFUSALS {
            assert_eq!(told.about(&n.to_string(), start), Tell::This);
        }
        assert_eq!([told.about("b", start), told.about("c", start)], [Tell::ThatThereAreMore, Tell::Nothing]);
        assert_eq!(told.about("a", start + DAY), Tell::This, "the next day");
    }

    #[test]
    fn what_the_manager_hears_names_no_person_and_offers_only_a_checked_maker() {
        let allow = OnlineProgram { program: "chat.exe".into(), publisher: "Chat Company Inc.".into() };
        let text = |allow| details(MINE, &Refusal { reason: "in a folder that the person can change", allow });
        assert_eq!(text(None), r#"{"app":"mine.exe","reason":"in a folder that the person can change"}"#);
        let found: serde_json::Value = serde_json::from_str(&text(Some(allow))).unwrap();
        assert_eq!((&found["program"], &found["publisher"]), (&"chat.exe".into(), &"Chat Company Inc.".into()));
        assert!(!found.to_string().contains("avery"));
    }

    #[test]
    fn watch_only_mode_refuses_nothing_and_a_pause_or_the_full_block_changes_nothing_here() {
        let config = |only_installed, watch_only, full_block| FilterConfig { only_installed, watch_only, full_block, ..FilterConfig::safe_defaults() };
        let mode = |only_installed, watch_only, full_block| Options::new(&config(only_installed, watch_only, full_block)).mode;
        assert_eq!([mode(false, false, false), mode(false, true, false)], [Mode::Off; 2]);
        assert_eq!([mode(true, false, false), mode(true, false, true), mode(true, true, false)], [Mode::On, Mode::On, Mode::Watch]);
    }

    #[test]
    fn a_connection_that_another_rule_refused_says_nothing_about_a_program() {
        let mut programs = Programs::new(r"\Device\HarddiskVolume3".into(), BTreeSet::new());
        programs.options.mode = Mode::On;
        programs.kept.refusing = [7].into();
        let refused = |filter| Refused { filter, program: MINE.into() };
        programs.was_refused(&refused(8), Instant::now());
        assert!(programs.told.names.is_empty());
        programs.was_refused(&refused(7), Instant::now());
        assert!(programs.told.names.contains(MINE) && programs.known.is_empty());
    }

    /// Only listens. Without administrator rights Windows may refuse.
    #[test]
    fn listening_for_refused_connections_can_be_started_and_ended() {
        for _ in 0..2 {
            drop(RefusedConnections::follow(|_| {}));
        }
    }
}
