//! "Only installed programs can go online": which programs an administrator put on this PC, and which of those do
//! the work of a script that anyone can write. `wfp::programs` turns the answers into firewall rules.

use std::path::PathBuf;

use windows::core::w;
use windows::Win32::Storage::FileSystem::{QueryDosDeviceW, VOLUME_NAME_NT};

use super::identity::{self, Image};
use crate::config::OnlineProgram;

/// Programs that run a script or code from a file they are given, or fetch and send files for one. Windows runs some
/// of them itself, and then they are not limited. Compared with the file name and with the name the maker gave.
/// From Microsoft's list of programs that get around App Control, and what else Windows has of this kind.
const TOOLS: &[&str] = &[
    // Commands and scripts.
    "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "pwsh.dll", "powershellcustomhost.exe", "runscripthelper.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "wmic.exe", "forfiles.exe", "pcalua.exe", "scriptrunner.exe", "hh.exe",
    "bash.exe", "sh.exe", "wsl.exe", "wslhost.exe", "wslconfig.exe", "wslg.exe", "lxrun.exe",
    // Code from a file that is not a program.
    "rundll32.exe", "regsvr32.exe", "regasm.exe", "regsvcs.exe", "installutil.exe", "msiexec.exe", "cmstp.exe", "odbcconf.exe",
    "dllhost.exe", "mavinject.exe", "xwizard.exe", "presentationhost.exe", "ieexec.exe", "wwahost.exe", "infdefaultinstall.exe",
    "addinprocess.exe", "addinprocess32.exe", "addinutil.exe", "visualuiaverifynative.exe", "wfc.exe", "bginfo.exe",
    // Compilers and debuggers.
    "msbuild.exe", "csc.exe", "vbc.exe", "jsc.exe", "csi.exe", "rcsi.exe", "fsi.exe", "fsianycpu.exe", "dotnet.exe", "dnx.exe",
    "aspnet_compiler.exe", "microsoft.workflow.compiler.exe", "texttransform.exe", "cdb.exe", "kd.exe", "ntkd.exe", "ntsd.exe",
    "windbg.exe", "dbghost.exe", "dbgsvc.exe", "dbgsrv.exe",
    // Fetching and sending.
    "curl.exe", "wget.exe", "ftp.exe", "tftp.exe", "telnet.exe", "finger.exe", "nslookup.exe", "certutil.exe", "certreq.exe",
    "bitsadmin.exe", "desktopimgdownldr.exe", "cmdl32.exe", "mpcmdrun.exe", "configsecuritypolicy.exe", "nc.exe", "ncat.exe", "certoc.exe", "winget.exe",
    "socat.exe", "aria2c.exe",
    // Languages that an administrator may have installed.
    "python.exe", "pythonw.exe", "python3.exe", "py.exe", "pyw.exe", "node.exe", "deno.exe", "bun.exe", "java.exe", "javaw.exe",
    "ruby.exe", "rubyw.exe", "perl.exe", "wperl.exe", "php.exe", "php-cgi.exe", "lua.exe", "tclsh.exe", "wish.exe", "go.exe",
    "autohotkey.exe", "autohotkey32.exe", "autohotkey64.exe", "autohotkeyu32.exe", "autohotkeyu64.exe", "autoit3.exe",
    "autoit3_x64.exe", "electron.exe", "jshell.exe", "jrunscript.exe", "javaws.exe", "rscript.exe", "rterm.exe", "gawk.exe", "awk.exe",
];
/// "Work tools" is there for these.
const SSH: &[&str] = &["ssh.exe", "scp.exe", "sftp.exe", "putty.exe", "plink.exe", "pscp.exe", "psftp.exe", "winscp.exe"];

const PACKAGES: &str = r"\program files\windowsapps\";
/// Anyone can install from the Store without an administrator, so only packages that come with Windows count as installed.
/// The ending comes from the maker's certificate, so no other maker can have it. This one signs only Windows itself.
const WINDOWS_PACKAGES: &str = "cw5n1h2txyewy";
const MICROSOFT_PACKAGES: &str = "8wekyb3d8bbwe";
/// The first group are the apps that Microsoft names as preinstalled in "Policy-based in-box app removal", without
/// Quick Assist, which lets someone else use the PC. The second group are those of Windows 10 in "Keep removed apps from
/// returning during an update", without App Installer, which fetches programs. The third group are parts of Windows that
/// Microsoft does not offer to remove: the Store, Windows Security, widgets, and what other apps need to run. Family Safety
/// was seen as preinstalled on Windows 11.
const COME_WITH_WINDOWS: &[&str] = &[
    "microsoft.windowsfeedbackhub", "microsoft.microsoftofficehub", "microsoft.copilot", "microsoft.bingnews", "microsoft.windows.photos",
    "microsoft.microsoftsolitairecollection", "microsoft.microsoftstickynotes", "msteams", "microsoft.todos", "microsoft.bingweather",
    "microsoft.outlookforwindows", "microsoft.paint", "microsoft.screensketch", "microsoft.windowscalculator", "microsoft.windowscamera",
    "microsoft.zunemusic", "microsoft.windowsnotepad", "microsoft.windowssoundrecorder", "microsoft.windowsterminal", "microsoft.gamingapp",
    "microsoft.xboxgamingoverlay", "microsoft.xboxidentityprovider", "microsoft.xboxspeechtotextoverlay", "microsoft.xbox.tcui",
    //
    "microsoft.windowscommunicationsapps", "microsoft.windowsmaps", "microsoft.office.onenote", "microsoft.people", "microsoft.messaging",
    "microsoft.mspaint", "microsoft.print3d", "microsoft.3dbuilder", "microsoft.microsoft3dviewer", "microsoft.getstarted", "microsoft.gethelp",
    "microsoft.windowsalarms", "microsoft.oneconnect", "microsoft.wallet", "microsoft.xboxapp", "microsoft.xboxgameoverlay", "microsoft.zunevideo",
    //
    "microsoft.windowsstore", "microsoft.storepurchaseapp", "microsoft.sechealthui", "microsoft.widgetsplatformruntime",
    "microsoft.startexperiencesapp", "microsoft.bingsearch", "microsoft.yourphone", "microsoftcorporationii.microsoftfamily",
];
/// Followed by a version.
const RUNTIMES: [&str; 2] = ["microsoft.windowsappruntime.", "microsoftcorporationii.winappruntime."];
/// Windows reads the whole file to check a signature, and nothing else is looked at meanwhile.
const LARGEST_TO_CHECK: u64 = 400 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Nobody but an administrator can put another program in its place.
    Installed,
    /// The manager allowed this program of this maker. The person can change the file, so it must be held first.
    AllowedByMaker(OnlineProgram),
    Refused(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
    /// What the manager would allow. None where there is nothing to know the program by.
    pub allow: Option<OnlineProgram>,
}

pub struct Facts<'a> {
    /// Windows' own name of the file: `\Device\HarddiskVolume3\...`.
    pub name: &'a str,
    /// The start of such a name for the drive that Windows is on.
    pub windows_drive: &'a str,
    /// The full name of the file that was opened, or None if Windows does not say.
    pub real_name: Option<String>,
    pub closed_to_people: bool,
    pub original_name: Option<String>,
    /// The company, if Windows finds the signature valid. Asked last, because Windows reads the whole file for it.
    pub signer: &'a dyn Fn() -> Option<String>,
}

pub struct Rules<'a> {
    pub allowed: &'a [OnlineProgram],
    pub work_tools: bool,
}

/// `\Device\HarddiskVolume3` for `C:`.
pub fn windows_drive() -> Option<String> {
    let mut name = [0u16; 512];
    let length = unsafe { QueryDosDeviceW(w!("C:"), Some(&mut name)) } as usize;
    let name = String::from_utf16_lossy(&name[..length]);
    name.split('\0').next().filter(|name| name.starts_with(r"\Device\")).map(String::from)
}

/// The part of the name after the drive, in lower case. None for another drive, a USB stick or another PC: whoever
/// prepared those chose the rights that Windows reads there.
fn on_windows_drive(name: &str, drive: &str) -> Option<String> {
    let rest = name.get(drive.len()..).filter(|rest| rest.starts_with('\\') && name[..drive.len()].eq_ignore_ascii_case(drive))?;
    // A second stream of a file is not what the file's name says.
    (!rest.contains(':')).then(|| rest.to_lowercase())
}

/// The path of a file on the drive that Windows is on, in the form that Windows takes as it is.
pub fn exact_path(name: &str, drive: &str) -> Option<PathBuf> {
    on_windows_drive(name, drive).map(|_| PathBuf::from(format!(r"\\?\C:{}", &name[drive.len()..])))
}

/// Also with a version in its name, such as `python3.12.exe`.
fn is_tool(name: &str) -> bool {
    let without_version = name.strip_suffix(".exe").map(|name| name.trim_end_matches(|c: char| c.is_ascii_digit() || "._-".contains(c)));
    TOOLS.contains(&name) || without_version.is_some_and(|name| TOOLS.contains(&format!("{name}.exe").as_str()))
}

/// Name and maker of the Store package a program is in.
fn package(path: &str) -> Option<(&str, &str)> {
    let folder = path.strip_prefix(PACKAGES)?.split('\\').next()?;
    let (rest, maker) = folder.rsplit_once('_')?;
    // As long as Windows makes it.
    if maker.len() != 13 {
        return None;
    }
    Some((rest.split('_').next()?, maker))
}

impl Facts<'_> {
    pub fn judge(&self, rules: &Rules) -> Answer {
        let refuse = |reason, allow| Answer::Refused(Refusal { reason, allow });
        let Some(path) = on_windows_drive(self.name, self.windows_drive) else { return refuse("not on the drive of Windows", None) };
        let file = path.rsplit('\\').next().unwrap_or_default();
        let original = self.original_name.as_deref().unwrap_or_default();
        // A short name such as `PROGRA~1`, or a link: the rules below go by the folder.
        if self.real_name.as_ref().is_none_or(|real| real.to_lowercase() != self.name.to_lowercase()) {
            return refuse("started under another name than its own", None);
        }
        if [file, original].iter().any(|name| is_tool(name) || !rules.work_tools && SSH.contains(name)) {
            return refuse("a tool that runs scripts or moves files", None);
        }
        let is_allowed = |found: &OnlineProgram| rules.allowed.contains(found);
        if self.closed_to_people {
            if !path.starts_with(PACKAGES) {
                return Answer::Installed;
            }
            return match package(&path) {
                None => refuse("in the folder of the Store, but not an app", None),
                Some((_, WINDOWS_PACKAGES)) => Answer::Installed,
                Some((name, MICROSOFT_PACKAGES)) if COME_WITH_WINDOWS.contains(&name) || RUNTIMES.iter().any(|start| name.starts_with(start)) => Answer::Installed,
                Some((name, maker)) => {
                    let found = OnlineProgram { program: name.into(), publisher: format!("Store: {maker}") };
                    if is_allowed(&found) { Answer::Installed } else { refuse("from the Store, which needs no administrator", Some(found)) }
                }
            };
        }
        // The file name is the person's choice. The original name is inside what the maker signed.
        let found = self.original_name.clone().and_then(|program| Some(OnlineProgram { program, publisher: (self.signer)()? }));
        match found {
            Some(found) if is_allowed(&found) => Answer::AllowedByMaker(found),
            Some(found) => refuse("in a folder that the person can change", Some(found)),
            None => refuse("in a folder that the person can change, and its maker cannot be checked", None),
        }
    }
}

/// Whether it takes a signature to tell if this program may go online. Quick, unlike reading one.
pub fn needs_signature(image: &Image, allowed: &[OnlineProgram]) -> bool {
    !identity::only_administrators_can_change(image)
        && identity::original_name(&image.file).is_some_and(|name| allowed.iter().any(|one| one.program == name))
}

/// What this PC says about the program in `image`, which was opened under `name`. `signer` is asked only where the
/// answer depends on it. Only of a held file can the maker be told.
pub fn judge(name: &str, image: &Image, drive: &str, rules: &Rules, signer: &dyn Fn(&Image) -> Option<String>) -> Answer {
    let can_be_checked = || image.file.metadata().is_ok_and(|data| data.len() <= LARGEST_TO_CHECK);
    Facts {
        name,
        windows_drive: drive,
        real_name: image.real_name(VOLUME_NAME_NT),
        closed_to_people: identity::only_administrators_can_change(image),
        original_name: identity::original_name(&image.file),
        signer: &|| can_be_checked().then(|| signer(image)).flatten(),
    }
    .judge(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRIVE: &str = r"\Device\HarddiskVolume3";

    fn program(program: &str, publisher: &str) -> OnlineProgram {
        OnlineProgram { program: program.into(), publisher: publisher.into() }
    }

    fn ask(path: &str, closed: bool, original: &str, signer: Option<&str>, rules: &Rules) -> Answer {
        let name = format!("{DRIVE}{path}");
        Facts {
            name: &name,
            windows_drive: DRIVE,
            real_name: Some(name.clone()),
            closed_to_people: closed,
            original_name: (!original.is_empty()).then(|| original.to_string()),
            signer: &|| signer.map(String::from),
        }
        .judge(rules)
    }

    fn allows(answer: Answer) -> Option<OnlineProgram> {
        match answer {
            Answer::Refused(refusal) => refusal.allow,
            other => panic!("{other:?}"),
        }
    }

    const NONE: Rules = Rules { allowed: &[], work_tools: false };

    #[test]
    fn what_an_administrator_installed_goes_online_and_what_a_person_brought_does_not() {
        for path in [r"\Program Files\Browser\browser.exe", r"\Program Files (x86)\Maker\app.exe", r"\Windows\System32\svchost.exe", r"\Windows\explorer.exe"] {
            assert_eq!(ask(path, true, "", None, &NONE), Answer::Installed, "{path}");
            assert_ne!(ask(path, false, "", None, &NONE), Answer::Installed, "the place alone says nothing: {path}");
        }
        let mine = ask(r"\Users\Avery\Desktop\mine.exe", false, "", None, &NONE);
        assert_eq!(allows(mine), None, "nothing to know it by");
    }

    #[test]
    fn a_program_in_a_personal_folder_is_known_by_its_valid_signature_and_the_name_inside() {
        let allowed = [program("chat.exe", "Chat Company Inc.")];
        let rules = Rules { allowed: &allowed, work_tools: false };
        let path = r"\Users\Blake\AppData\Local\Chat\app-1.0.9\Chat.exe";
        assert_eq!(ask(path, false, "chat.exe", Some("Chat Company Inc."), &rules), Answer::AllowedByMaker(allowed[0].clone()));
        assert_eq!(allows(ask(path, false, "chat.exe", Some("Chat Company Inc."), &NONE)), Some(allowed[0].clone()), "what one click allows");
        for (original, signer, why) in [
            ("chat.exe", None, "no valid signature"),
            ("chat.exe", Some("Another Company"), "another maker"),
            ("other.exe", Some("Chat Company Inc."), "another program of the maker"),
            ("", Some("Chat Company Inc."), "only the file name says so"),
        ] {
            assert!(matches!(ask(path, false, original, signer, &rules), Answer::Refused(_)), "{why}");
        }
    }

    #[test]
    fn windows_own_tools_stay_offline_wherever_they_are_and_cannot_be_allowed() {
        let allowed = [program("pwsh.dll", "Microsoft Corporation"), program("curl.exe", "Microsoft Windows")];
        let rules = Rules { allowed: &allowed, work_tools: true };
        for name in [
            "powershell.exe", "cmd.exe", "curl.exe", "ftp.exe", "tftp.exe", "certutil.exe", "bitsadmin.exe", "mshta.exe", "cscript.exe", "wscript.exe",
            "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "csc.exe", "vbc.exe", "wsl.exe", "python.exe", "node.exe", "nslookup.exe",
        ] {
            let path = format!(r"\Windows\System32\{}", name.to_uppercase());
            assert_eq!(allows(ask(&path, true, "", Some("Microsoft Windows"), &rules)), None, "{name}");
            assert_eq!(allows(ask(r"\Program Files\Tools\harmless.exe", true, name, None, &rules)), None, "{name} under another name");
            assert_eq!(allows(ask(r"\Users\Casey\harmless.exe", false, name, Some("Microsoft Windows"), &rules)), None, "a copy of {name}");
        }
        assert_eq!(allows(ask(r"\Users\Casey\x.exe", false, "pwsh.dll", Some("Microsoft Corporation"), &rules)), None);
        assert!(TOOLS.iter().chain(SSH).all(|name| *name == name.to_lowercase()));
    }

    #[test]
    fn work_tools_let_ssh_go_online_and_no_other_tool() {
        let ask = |name: &str, work_tools| ask(&format!(r"\Windows\System32\OpenSSH\{name}"), true, "", None, &Rules { allowed: &[], work_tools });
        for name in SSH {
            assert!(matches!(ask(name, false), Answer::Refused(_)) && ask(name, true) == Answer::Installed, "{name}");
        }
        assert!(TOOLS.iter().all(|name| matches!(ask(name, true), Answer::Refused(_))));
    }

    #[test]
    fn a_store_app_of_another_maker_needs_the_manager() {
        let path = r"\Program Files\WindowsApps\Music.Player_1.2.3.0_x64__abcdefghjkmnp\player.exe";
        let found = allows(ask(path, true, "", None, &NONE)).unwrap();
        assert_eq!(found, program("music.player", "Store: abcdefghjkmnp"));
        assert_eq!(ask(path, true, "", None, &Rules { allowed: &[found], work_tools: false }), Answer::Installed);
        for package in [
            "Microsoft.WindowsNotepad_11.2_x64__8wekyb3d8bbwe", "MicrosoftWindows.Client.CBS_1_x64__cw5n1h2txyewy",
            "microsoft.windowscommunicationsapps_16005.14326_x64__8wekyb3d8bbwe", "Microsoft.WindowsMaps_10.2104_x64__8wekyb3d8bbwe",
            "Microsoft.Office.OneNote_16001.14326_x64__8wekyb3d8bbwe", "MicrosoftCorporationII.MicrosoftFamily_0.2.103.0_x64__8wekyb3d8bbwe",
            "Microsoft.WindowsAppRuntime.2_2.7.2.0_x64__8wekyb3d8bbwe", "MSTeams_26198.304.4946.9672_x64__8wekyb3d8bbwe",
        ] {
            assert_eq!(ask(&format!(r"\Program Files\WindowsApps\{package}\a.exe"), true, "", None, &NONE), Answer::Installed);
        }
        let shell = r"\Program Files\WindowsApps\Microsoft.PowerShell_7.6_x64__8wekyb3d8bbwe\pwsh.exe";
        assert!(matches!(ask(shell, true, "pwsh.dll", None, &NONE), Answer::Refused(_)));
    }

    #[test]
    fn an_app_of_microsoft_that_does_not_come_with_windows_needs_the_manager_too() {
        for name in ["Microsoft.WinDbg", "Microsoft.PowerAutomateDesktop", "Microsoft.MicrosoftPowerBIDesktop", "MicrosoftCorporationII.QuickAssist", "Microsoft.VisualStudioCode"] {
            let path = format!(r"\Program Files\WindowsApps\{name}_1.2.3.0_x64__8wekyb3d8bbwe\a.exe");
            assert_eq!(allows(ask(&path, true, "", None, &NONE)), Some(program(&name.to_lowercase(), "Store: 8wekyb3d8bbwe")));
        }
        // The name of a part of Windows does not help another maker.
        assert!(matches!(ask(r"\Program Files\WindowsApps\Microsoft.WindowsNotepad_1_x64__abcdefghjkmnp\a.exe", true, "", None, &NONE), Answer::Refused(_)));
    }

    #[test]
    fn a_name_that_is_not_the_full_one_and_a_strange_folder_of_the_store_get_nothing() {
        let ask = |name: &str, real: Option<&str>| {
            let full = |path: &str| format!("{DRIVE}{path}");
            Facts { name: &full(name), windows_drive: DRIVE, real_name: real.map(full), closed_to_people: true, original_name: None, signer: &|| None }.judge(&NONE)
        };
        let real = r"\Program Files\WindowsApps\Music.Player_1.2.3.0_x64__abcdefghjkmnp\player.exe";
        assert_eq!(allows(ask(real, Some(real))).unwrap().program, "music.player");
        for (name, real) in [(r"\PROGRA~1\WindowsApps\MUSIC~1.0_X\player.exe", Some(real)), (r"\Program Files\Maker\a.exe", None), (r"\Program Files.\Maker\a.exe", Some(r"\Program Files\Maker\a.exe"))] {
            assert_eq!(allows(ask(name, real)), None, "{name}");
        }
        for path in [r"\Program Files\WindowsApps\Deleted\a.exe", r"\Program Files\WindowsApps\a.exe", r"\Program Files\WindowsApps\Deleted\Music.Player_1_x64__abcdefghjkmnp\a.exe"] {
            assert_eq!(allows(ask(path, Some(path))), None, "{path}");
        }
    }

    #[test]
    fn tools_with_a_version_in_their_name_are_known() {
        for name in ["python3.12.exe", "python-3.exe", "node24.exe", "jshell.exe", "rscript.exe", "gawk.exe", "certoc.exe", "lua54.exe"] {
            assert!(is_tool(name), "{name}");
        }
        assert!(!is_tool("browser.exe") && !is_tool("7z.exe") && !is_tool("game2.exe") && !is_tool(".exe") && !is_tool(""));
    }

    #[test]
    fn other_drives_other_pcs_and_hidden_streams_get_nothing() {
        let ask = |name: &str| Facts { name, windows_drive: DRIVE, real_name: Some(name.to_uppercase()), closed_to_people: true, original_name: None, signer: &|| None }.judge(&NONE);
        for name in [
            r"\Device\HarddiskVolume7\Program Files\a.exe", r"\Device\HarddiskVolume30\Program Files\a.exe", r"\Device\Mup\192.168.1.9\share\a.exe",
            r"\Device\CdRom0\a.exe", r"\Device\HarddiskVolume3\Program Files\Maker\notes.txt:a.exe", "", "System",
        ] {
            assert!(matches!(ask(name), Answer::Refused(_)), "{name}");
        }
        assert_eq!(ask(r"\device\harddiskvolume3\program files\a.exe"), Answer::Installed, "the firewall writes it in lower case");
    }

    #[test]
    fn real_files_are_judged_by_their_real_rights() {
        let drive = windows_drive().unwrap();
        let never = |_: &Image| panic!("a signature is read only where the answer depends on it");
        let look = |name: &str, signer: &dyn Fn(&Image) -> Option<String>| {
            judge(name, &Image::open(exact_path(name, &drive).unwrap()).unwrap(), &drive, &NONE, signer)
        };
        let ask = |path: &str| look(&format!("{drive}{path}"), &never);
        assert_eq!(ask(r"\Windows\explorer.exe"), Answer::Installed);
        assert!(matches!(ask(r"\Windows\System32\curl.exe"), Answer::Refused(_)));
        let copy = std::env::temp_dir().join(format!("online-{}.exe", std::process::id()));
        std::fs::copy(r"C:\Windows\explorer.exe", &copy).unwrap();
        let name = format!("{drive}{}", &copy.to_str().unwrap()[2..]);
        let found = look(&name, &|image| identity::verified_signer(&image.path));
        std::fs::File::options().write(true).open(&copy).unwrap().set_len(LARGEST_TO_CHECK + 1).unwrap();
        let too_large = look(&name, &never);
        std::fs::remove_file(&copy).unwrap();
        assert!(matches!(too_large, Answer::Refused(Refusal { allow: None, .. })), "Windows would read for a long time: {too_large:?}");
        assert!(matches!(found, Answer::Refused(_)), "the same program where a person can change it: {found:?}");
    }
}
