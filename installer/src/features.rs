//! Parts of Windows with an internet connection of their own, which the filter cannot check. Setup turns
//! them off, and uninstall turns on again what setup turned off.

use crate::{hidden_command, reg_add, reg_read, UNINSTALL_KEY};

const RECORD: &str = "DisabledFeatures";
const FEATURES: [(&str, &str); 4] = [
    ("Microsoft-Windows-Subsystem-Linux", "Windows Subsystem for Linux (WSL)"),
    ("VirtualMachinePlatform", "Virtual Machine Platform"),
    ("Containers-DisposableClientVM", "Windows Sandbox"),
    ("Microsoft-Hyper-V-All", "Hyper-V"),
];
const RESTART_NEEDED: i32 = 3010;
/// This Windows does not have the feature, for example Hyper-V on Home.
const NO_SUCH_FEATURE: &str = "0x800f080c";

/// Exit code and text of dism.
type Answer = (Option<i32>, String);

#[derive(PartialEq, Debug)]
enum State {
    On,
    Off,
    Unknown,
}

pub fn dism(args: &[&str]) -> Answer {
    match hidden_command("dism").args(["/online", "/english"]).args(args).output() {
        Ok(o) => (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned()),
        Err(_) => (None, String::new()),
    }
}

fn succeeded(code: Option<i32>) -> bool {
    matches!(code, Some(0 | RESTART_NEEDED))
}

fn state((code, text): Answer) -> State {
    if text.to_ascii_lowercase().contains(NO_SUCH_FEATURE) {
        return State::Off;
    }
    let line = text.lines().find_map(|l| l.trim().strip_prefix("State :")).unwrap_or("").trim();
    match line {
        _ if !succeeded(code) => State::Unknown,
        "Enabled" | "Enable Pending" => State::On,
        // Also "Disable Pending", which waits for a restart, and "Disabled with Payload Removed".
        _ if line.starts_with("Disable") => State::Off,
        _ => State::Unknown,
    }
}

fn look(id: &str, dism: &impl Fn(&[&str]) -> Answer) -> State {
    state(dism(&["/get-featureinfo", &format!("/featurename:{id}")]))
}

/// The features that are on, and those Windows gave no answer about.
pub fn find(dism: impl Fn(&[&str]) -> Answer) -> (Vec<&'static str>, Vec<&'static str>) {
    let (mut on, mut unknown) = (Vec::new(), Vec::new());
    for (id, _) in FEATURES {
        match look(id, &dism) {
            State::On => on.push(id),
            State::Unknown => unknown.push(id),
            State::Off => {}
        }
    }
    (on, unknown)
}

/// The names Windows shows for them.
pub fn names<S: AsRef<str>>(ids: &[S]) -> String {
    let name = |id: &str| FEATURES.iter().find(|(known, _)| *known == id).map_or(id, |(_, name)| name).to_string();
    ids.iter().map(|id| name(id.as_ref())).collect::<Vec<_>>().join(", ")
}

/// What the person must agree to before setup changes anything.
pub fn warning(on: &[&str]) -> String {
    format!(
        "Setup will turn off these parts of Windows:\n\n{}\n\n\
         They have an internet connection of their own, which the filter cannot check. Linux, virtual \
         machines and other things that need them will stop working.\n\n\
         Uninstalling the filter turns them back on.\n\n\
         Nothing has been changed yet. Continue?",
        on.iter().map(|id| format!("  \u{2022}  {}", names(&[id]))).collect::<Vec<_>>().join("\n")
    )
}

pub fn recorded() -> Vec<String> {
    let text = reg_read(UNINSTALL_KEY, RECORD).unwrap_or_default();
    text.split(',').filter(|f| !f.is_empty()).map(String::from).collect()
}

pub fn record(ids: &[String]) -> bool {
    reg_add(UNINSTALL_KEY, RECORD, "REG_SZ", &ids.join(","))
}

/// Returns those that are not known to be off now.
pub fn turn_off<'a>(
    on: &[&'a str],
    mut recorded: Vec<String>,
    dism: impl Fn(&[&str]) -> Answer,
    mut record: impl FnMut(&[String]) -> bool,
) -> Vec<&'a str> {
    let mut failed = Vec::new();
    for id in on {
        // Written first, so that a feature is also turned on again if setup is cut off here.
        let before = recorded.clone();
        if !recorded.iter().any(|f| f == id) {
            recorded.push(id.to_string());
        }
        if !record(&recorded) {
            recorded = before;
            failed.push(*id);
            continue;
        }
        let (code, _) = dism(&["/disable-feature", &format!("/featurename:{id}"), "/norestart"]);
        let now = look(id, &dism);
        if now == State::Off {
            continue;
        }
        failed.push(*id);
        if now == State::On || !succeeded(code) {
            recorded = before;
            record(&recorded);
        }
    }
    failed
}

/// Returns those that are not known to be on again.
pub fn turn_on(ids: Vec<String>, dism: impl Fn(&[&str]) -> Answer) -> Vec<String> {
    let turn_on = |id: &str| {
        let (code, _) = dism(&["/enable-feature", &format!("/featurename:{id}"), "/norestart"]);
        succeeded(code) && look(id, &dism) == State::On
    };
    ids.into_iter().filter(|id| !turn_on(id)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    const WSL: &str = "Microsoft-Windows-Subsystem-Linux";
    const SANDBOX: &str = "Containers-DisposableClientVM";

    fn info(state: &str) -> Answer {
        (Some(0), format!("\r\nFeature Information:\r\n\r\nFeature Name : X\r\nRestart Required : Possible\r\nState : {state}\r\n"))
    }

    #[test]
    fn reads_every_state_dism_reports() {
        for (text, expected) in [
            ("Enabled", State::On),
            ("Enable Pending", State::On),
            ("Disabled", State::Off),
            ("Disable Pending", State::Off),
            ("Disabled with Payload Removed", State::Off),
            ("", State::Unknown),
        ] {
            assert_eq!(state(info(text)), expected, "{text}");
        }
        assert_eq!(state((Some(1), "Error: 0x800F080C".into())), State::Off);
        assert_eq!(state((Some(740), info("Enabled").1)), State::Unknown);
        assert_eq!(state((None, String::new())), State::Unknown);
    }

    /// A Windows whose features in `stuck` cannot be changed.
    struct Windows {
        states: RefCell<HashMap<String, &'static str>>,
        stuck: &'static [&'static str],
    }

    impl Windows {
        fn dism(&self, args: &[&str]) -> Answer {
            let id = args[1].strip_prefix("/featurename:").unwrap().to_string();
            if args[0] == "/get-featureinfo" {
                return self.states.borrow().get(&id).map_or((Some(1), NO_SUCH_FEATURE.to_string()), |s| info(s));
            }
            if self.stuck.contains(&id.as_str()) {
                return (Some(5), String::new());
            }
            let new = if args[0] == "/disable-feature" { "Disable Pending" } else { "Enable Pending" };
            self.states.borrow_mut().insert(id, new);
            (Some(RESTART_NEEDED), String::new())
        }
    }

    #[test]
    fn only_what_was_really_turned_off_is_recorded_and_the_rest_is_reported() {
        let states = [(WSL, "Enabled"), (SANDBOX, "Enabled"), ("VirtualMachinePlatform", "Disabled")];
        let windows = Windows { states: RefCell::new(states.map(|(id, s)| (id.to_string(), s)).into()), stuck: &[SANDBOX] };
        let (on, unknown) = find(|a| windows.dism(a));
        assert_eq!((on.as_slice(), unknown.len()), (&[WSL, SANDBOX][..], 0));

        let mut saved = Vec::new();
        let failed = turn_off(&on, vec![], |a| windows.dism(a), |ids| { saved = ids.to_vec(); true });
        assert_eq!((failed, saved.clone()), (vec![SANDBOX], vec![WSL.to_string()]));

        assert!(turn_on(saved, |a| windows.dism(a)).is_empty());
        assert_eq!(windows.states.borrow()[WSL], "Enable Pending");
        assert_eq!(turn_on(vec![SANDBOX.into()], |a| windows.dism(a)), [SANDBOX]);
    }

    #[test]
    fn nothing_is_turned_off_that_could_not_be_recorded() {
        let windows = Windows { states: RefCell::new([(WSL.to_string(), "Enabled")].into()), stuck: &[] };
        assert_eq!(turn_off(&[WSL], vec![], |a| windows.dism(a), |_| false), [WSL]);
        assert_eq!(windows.states.borrow()[WSL], "Enabled");
    }

    #[test]
    fn the_warning_names_exactly_what_is_on() {
        let text = warning(&[WSL, "Microsoft-Hyper-V-All"]);
        assert!(text.contains("(WSL)") && text.contains("Hyper-V") && !text.contains("Sandbox"));
    }
}
