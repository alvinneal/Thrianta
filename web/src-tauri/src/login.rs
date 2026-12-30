//! Starting with the login of the person, if they want that: a file for launchd.
//! Only for the app in a folder for applications, because the file names it.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

pub const HIDDEN: &str = "--hidden"; // at a login, no window comes up

fn installed(app: &Path, home: &Path) -> bool {
    app.starts_with("/Applications") || app.starts_with(home.join("Applications"))
}

fn text(app: &Path) -> Option<String> {
    let app = app.to_str()?.replace('&', "&amp;").replace('<', "&lt;");
    Some(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>dev.thrianta.desktop</string>
	<key>ProgramArguments</key><array><string>{app}</string><string>{HIDDEN}</string></array>
	<key>RunAtLoad</key><true/>
	<key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
"#
    ))
}

/// Whether it starts with the login, after setting it. Nothing if it cannot.
fn set(app: &Path, home: &Path, on: Option<bool>) -> io::Result<Option<bool>> {
    let Some(text) = text(app).filter(|_| installed(app, home)) else {
        return Ok(None);
    };
    let folder = home.join("Library/LaunchAgents");
    let file = folder.join("dev.thrianta.desktop.plist");
    match on {
        Some(true) => {
            std::fs::create_dir_all(&folder)?;
            // Beside it first: launchd must never read half a file.
            let new = folder.join(".dev.thrianta.desktop.new");
            std::fs::write(&new, &text)?;
            std::fs::rename(new, &file)?;
        }
        Some(false) => match std::fs::remove_file(&file) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        },
        None => {}
    }
    // A file for another copy of the app does not count.
    Ok(Some(std::fs::read_to_string(file).is_ok_and(|t| t == text)))
}

pub fn at_login(on: Option<bool>) -> io::Result<Option<bool>> {
    if !cfg!(target_os = "macos") {
        return Ok(None); // ponytail: Linux needs a .desktop file in ~/.config/autostart
    }
    let home: PathBuf = std::env::home_dir().ok_or(ErrorKind::NotFound)?;
    set(&std::env::current_exe()?, &home, on)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_and_off() {
        let home = std::env::temp_dir().join(format!("thrianta-login-{}", std::process::id()));
        let app = home.join("Applications/A & B.app/Contents/MacOS/thrianta-app");
        let other = Path::new("/Applications/Thrianta.app/Contents/MacOS/thrianta-app");
        assert_eq!(set(Path::new("/tmp/x"), &home, Some(true)).unwrap(), None);
        assert_eq!(set(&app, &home, None).unwrap(), Some(false));
        assert_eq!(set(&app, &home, Some(true)).unwrap(), Some(true));
        assert_eq!(set(&app, &home, None).unwrap(), Some(true));
        assert_eq!(
            set(other, &home, None).unwrap(),
            Some(false),
            "another copy"
        );
        let file = home.join("Library/LaunchAgents/dev.thrianta.desktop.plist");
        #[cfg(target_os = "macos")]
        assert!(
            std::process::Command::new("/usr/bin/plutil")
                .arg("-lint")
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(set(&app, &home, Some(false)).unwrap(), Some(false));
        assert!(!file.exists());
        std::fs::remove_dir_all(home).unwrap();
    }
}
