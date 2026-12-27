//! Full Internet Block: people may open only the programs the manager listed. Windows itself, security and
//! driver programs, and the filter keep running, or signing in, printing or typing would break.

use std::path::{Path, PathBuf};

use windows::Win32::Storage::FileSystem::VOLUME_NAME_DOS;

use super::identity::{self, Image};

/// Programs in the Windows folder that run commands, scripts or code from a file they are given, or start something
/// else. Not all there are: Windows itself needs rundll32.exe and msiexec.exe.
const WAYS_AROUND: &[&str] = &[
    "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "wsl.exe",
    "wslhost.exe", "bash.exe", "msbuild.exe", "csc.exe", "vbc.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "regsvr32.exe", "cmstp.exe", "odbcconf.exe", "jsc.exe", "microsoft.workflow.compiler.exe", "aspnet_compiler.exe",
    "presentationhost.exe", "wmic.exe", "forfiles.exe", "pcalua.exe", "hh.exe",
];

const WINDOWS: &str = r"c:\windows\";
/// Only an administrator can put files here.
const INSTALLED: &[&str] = &[r"c:\program files\", r"c:\program files (x86)\"];
/// The filter, Windows' virus protection, and its keyboard on the screen.
const LEFT_ALONE: &[&str] = &[
    r"c:\program files\shalomkarr filter\",
    r"c:\programdata\contentfilter\",
    r"c:\program files\windows defender\",
    r"c:\program files\windows defender advanced threat protection\",
    r"c:\programdata\microsoft\windows defender\",
    r"c:\program files\common files\microsoft shared\ink\",
];
const PACKAGES: &str = r"c:\program files\windowsapps\";
/// The ending comes from the maker's certificate, so no other maker can have it.
const WINDOWS_PACKAGE: &str = "_cw5n1h2txyewy";
const MICROSOFT_PACKAGE: &str = "_8wekyb3d8bbwe";
const PACKAGES_OF_WINDOWS: &[&str] = &[
    "microsoft.sechealthui_", "microsoft.windowsappruntime.", "microsoft.widgetsplatformruntime_", "microsoft.startexperiencesapp_",
];

/// Office and the tray icon's window start these by themselves.
const MICROSOFT_HELPERS: &[&str] = &[
    "msedgewebview2.exe", "msosync.exe", "msoia.exe", "msoadfsb.exe", "msoasb.exe", "msohtmed.exe", "msouc.exe", "msoxmled.exe",
    "aimgr.exe", "ai.exe", "sdxhelper.exe", "perfboost.exe", "officec2rclient.exe", "officebackgroundtaskhandler.exe",
    "officescrbroker.exe", "officescrsanbroker.exe", "wordconv.exe", "excelcnv.exe", "pdfreflow.exe", "splwow64.exe",
];

/// Starts of company names. They make drivers, printers, virus protection and programs for blind people.
const TRUSTED_MAKERS: &[&str] = &[
    "realtek", "synaptics", "elan microelectronics", "intel corporation", "intel(r)", "nvidia", "advanced micro devices", "dell ",
    "hp inc", "hewlett", "lenovo", "asustek", "acer ", "micro-star", "logitech", "wacom", "canon", "seiko epson", "brother industries",
    "mcafee", "norton", "gen digital", "symantec", "avast", "avg ", "bitdefender", "eset", "kaspersky", "malwarebytes",
    "sophos", "trend micro", "f-secure", "withsecure", "webroot", "crowdstrike", "sentinelone", "sentinel labs",
    "freedom scientific", "nv access", "dolphin computer", "tobii",
];

pub struct Program<'a> {
    pub path: &'a Path,
    pub original_name: Option<String>,
    /// The file belongs to Windows or an administrator, so nobody else put it there.
    pub from_administrator: bool,
    /// The company, if Windows finds the signature valid. Asked last, because Windows reads the whole file for it.
    pub signer: &'a dyn Fn() -> Option<String>,
    pub exists: &'a dyn Fn(&Path) -> bool,
}

impl<'a> Program<'a> {
    /// `path` is the full path of the file in `image`.
    pub fn read(image: &Image, path: &'a Path, signer: &'a dyn Fn() -> Option<String>) -> Self {
        Program {
            path,
            original_name: identity::original_name(&image.file),
            from_administrator: identity::is_from_administrator(&image.file),
            signer,
            // In the form that Windows takes as it is.
            exists: &|path| Path::new(&format!(r"\\?\{}", path.display())).is_file(),
        }
    }

    /// Whether it may run while only `allowed` programs may. Those are file names in lower case.
    pub fn may_run(&self, allowed: &[String]) -> bool {
        let path = self.path.to_string_lossy().to_lowercase();
        let file = path.rsplit('\\').next().unwrap_or_default();
        let original = self.original_name.as_deref().unwrap_or_default();
        let is_one_of = |names: &[&str]| names.contains(&file) || names.contains(&original);
        let is_listed = allowed.iter().any(|name| name == file || name == original);

        // By name alone only where no one can put a renamed browser.
        if self.from_administrator {
            if path.starts_with(WINDOWS) {
                return is_listed || !is_one_of(WAYS_AROUND);
            }
            let installed = INSTALLED.iter().any(|folder| path.starts_with(folder));
            if LEFT_ALONE.iter().any(|folder| path.starts_with(folder))
                || belongs_to_windows(&path)
                || installed && (is_listed || self.helps_a_listed_program(allowed))
            {
                return true;
            }
            if installed && !file.contains("browser") {
                let maker = (self.signer)().unwrap_or_default().to_lowercase();
                if TRUSTED_MAKERS.iter().any(|start| maker.starts_with(start))
                    || maker.starts_with("microsoft") && is_one_of(MICROSOFT_HELPERS)
                {
                    return true;
                }
            }
        }
        allowed.iter().any(|name| name == original) && (self.signer)().is_some()
    }

    /// Adobe Reader draws its window with a program in a folder below its own, and LibreOffice runs as `soffice.bin`.
    fn helps_a_listed_program(&self, allowed: &[String]) -> bool {
        // Drive, Program Files and the program's own folder.
        let own_folders = self.path.ancestors().skip(1).filter(|folder| folder.components().count() > 3);
        let same_name = allowed.iter().any(|name| {
            let other = self.path.with_file_name(name);
            other.file_stem().map(|s| s.to_ascii_lowercase()) == self.path.file_stem().map(|s| s.to_ascii_lowercase()) && (self.exists)(&other)
        });
        same_name || own_folders.skip(1).any(|folder| allowed.iter().any(|name| (self.exists)(&folder.join(name))))
    }
}

fn belongs_to_windows(path: &str) -> bool {
    let Some(package) = path.strip_prefix(PACKAGES).and_then(|rest| rest.split('\\').next()) else { return false };
    package.ends_with(WINDOWS_PACKAGE)
        || package.ends_with(MICROSOFT_PACKAGE) && PACKAGES_OF_WINDOWS.iter().any(|start| package.starts_with(start))
}

/// The one full spelling of a path, without short names such as `PROGRA~1`.
pub fn full_path(image: &Image) -> Option<PathBuf> {
    let full = image.real_name(VOLUME_NAME_DOS)?;
    Some(PathBuf::from(full.strip_prefix(r"\\?\").unwrap_or(&full)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Facts {
        original: &'static str,
        admin: bool,
        signer: Option<&'static str>,
    }

    const LISTED: [&str; 3] = ["winword.exe", "notepad.exe", "acrobat.exe"];

    fn runs(path: &str, facts: Facts) -> bool {
        let program = Program {
            path: Path::new(path),
            original_name: (!facts.original.is_empty()).then(|| facts.original.to_string()),
            from_administrator: facts.admin,
            signer: &|| facts.signer.map(String::from),
            exists: &|path| path == Path::new(r"C:\Program Files\Adobe\Acrobat DC\Acrobat\acrobat.exe"),
        };
        program.may_run(&LISTED.map(String::from))
    }

    /// Put there by an administrator, with the signature of `signer`.
    fn installed(path: &str, original: &'static str, signer: &'static str) -> bool {
        runs(path, Facts { original, admin: true, signer: Some(signer) })
    }

    #[test]
    fn listed_programs_run_and_others_do_not() {
        let microsoft = "Microsoft Corporation";
        assert!(installed(r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", "winword.exe", microsoft));
        assert!(installed(r"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11_x64__8wekyb3d8bbwe\Notepad\Notepad.exe", "notepad.exe", microsoft));
        assert!(!installed(r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE", "excel.exe", microsoft));
        assert!(!installed(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "msedge.exe", microsoft));
        assert!(!installed(r"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe", "Google LLC"));
    }

    #[test]
    fn a_name_that_anyone_can_give_a_file_is_not_enough() {
        let copy = |original, signer| runs(r"C:\Users\avery\Downloads\winword.exe", Facts { original, admin: false, signer });
        assert!(!copy("chrome.exe", Some("Google LLC")), "a renamed browser");
        assert!(!copy("winword.exe", None), "a changed file");
        assert!(!copy("", None));
        assert!(copy("winword.exe", Some("Microsoft Corporation")), "the real one in another place");
        let in_windows = Facts { original: "chrome.exe", admin: false, signer: Some("Google LLC") };
        assert!(!runs(r"C:\Windows\Temp\explorer.exe", in_windows), "people can write in some folders of Windows");
        let in_package = Facts { original: "", admin: false, signer: None };
        assert!(!runs(r"C:\Program Files\ShalomKarr Filter\game.exe", in_package));
    }

    #[test]
    fn windows_keeps_working_but_not_its_ways_around() {
        for file in ["explorer.exe", r"System32\LogonUI.exe", r"System32\osk.exe", r"System32\ctfmon.exe", r"splwow64.exe", r"ImmersiveControlPanel\SystemSettings.exe"] {
            assert!(installed(&format!(r"C:\Windows\{file}"), "", "Microsoft Windows"), "{file}");
        }
        for file in ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "msbuild.exe", "regsvr32.exe", "wmic.exe", "hh.exe"] {
            assert!(!installed(&format!(r"C:\Windows\System32\{file}"), "", "Microsoft Windows"), "{file}");
        }
        assert!(!installed(r"C:\Windows\System32\tool.exe", "cmd.exe", "Microsoft Windows"), "under another name");
        for path in [
            r"C:\Program Files\WindowsApps\Microsoft.SecHealthUI_1000.1_x64__8wekyb3d8bbwe\SecHealthUI.exe",
            r"C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_1_x64__cw5n1h2txyewy\Dashboard\Widgets.exe",
            r"C:\Program Files\Common Files\microsoft shared\ink\TabTip.exe",
            r"C:\Program Files\ShalomKarr Filter\ShalomKarrFilterTray.exe",
            r"C:\ProgramData\ContentFilter\update\ShalomKarrFilterSetup.exe",
        ] {
            assert!(runs(path, Facts { original: "", admin: true, signer: None }), "{path}");
        }
        assert!(!installed(r"C:\Program Files\WindowsApps\Microsoft.SecHealthUI_1_x64__abcdefghjkmnp\a.exe", "", "x"), "another maker");
        assert!(!installed(r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1_x64__8wekyb3d8bbwe\WindowsTerminal.exe", "", "Microsoft Corporation"));
    }

    #[test]
    fn helpers_of_office_drivers_and_listed_programs_run() {
        assert!(installed(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe", "msedgewebview2.exe", "Microsoft Corporation"));
        assert!(!installed(r"C:\Program Files\Game\msedgewebview2.exe", "", "Game Company"));
        assert!(installed(r"C:\Program Files\Realtek\Audio\RtkAudUService64.exe", "", "Realtek Semiconductor Corp."));
        assert!(!installed(r"C:\Program Files\Avast Software\Browser\AvastBrowser.exe", "", "Avast Software s.r.o."));
        assert!(!runs(r"C:\Users\avery\rtk.exe", Facts { original: "", admin: false, signer: Some("Realtek Semiconductor Corp.") }));
        let adobe = r"C:\Program Files\Adobe\Acrobat DC\Acrobat";
        assert!(installed(&format!(r"{adobe}\acrocef_1\AcroCEF.exe"), "acrocef.exe", "Adobe Inc."));
        assert!(installed(&format!(r"{adobe}\acrobat.bin"), "", "Adobe Inc."));
        assert!(!installed(&format!(r"{adobe}\other.exe"), "", "Adobe Inc."), "next to it, and not part of it");
        assert!(!installed(r"C:\Program Files\Adobe\Other\other.exe", "", "Adobe Inc."));
    }

    #[test]
    fn a_listed_way_around_runs() {
        let allowed = ["cmd.exe".to_string()];
        let program = Program {
            path: Path::new(r"C:\Windows\System32\cmd.exe"),
            original_name: Some("cmd.exe".into()),
            from_administrator: true,
            signer: &|| None,
            exists: &|_| false,
        };
        assert!(program.may_run(&allowed) && !program.may_run(&["notepad.exe".to_string()]));
    }

    #[test]
    fn real_files_are_recognised() {
        let never = || None;
        let open = |path: &str| Image::open(path.into()).unwrap();
        let explorer = open(r"C:\Windows\System32\..\explorer.exe");
        let path = full_path(&explorer).unwrap();
        assert_eq!(path.to_string_lossy().to_lowercase(), r"c:\windows\explorer.exe");
        assert!(Program::read(&explorer, &path, &never).may_run(&["winword.exe".into()]));
        let cmd = open(r"C:\Windows\System32\cmd.exe");
        assert!(!Program::read(&cmd, &full_path(&cmd).unwrap(), &never).may_run(&["winword.exe".into()]));
    }
}
