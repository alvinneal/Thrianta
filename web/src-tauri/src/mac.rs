//! The notch, and a window above the menu bar.

use crate::Notch;
use objc2::MainThreadMarker;
use objc2_app_kit::{NSScreen, NSStatusWindowLevel, NSWindow, NSWindowCollectionBehavior};

pub fn notch() -> Option<Notch> {
    let screen = NSScreen::screens(MainThreadMarker::new()?).firstObject()?;
    let height = screen.safeAreaInsets().top;
    let sides =
        screen.auxiliaryTopLeftArea().size.width + screen.auxiliaryTopRightArea().size.width;
    (height > 0.0 && sides > 0.0).then(|| Notch {
        width: screen.frame().size.width - sides,
        height,
    })
}

pub fn above_menu_bar(window: &tauri::WebviewWindow) -> tauri::Result<()> {
    let window = window.ns_window()?.cast::<NSWindow>();
    // SAFETY: Tauri gives the window that it holds, and this is the main thread:
    // it is called from `setup` only.
    let window = unsafe { &*window };
    window.setLevel(NSStatusWindowLevel + 1);
    window.setCollectionBehavior(
        NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::Stationary
            | NSWindowCollectionBehavior::FullScreenAuxiliary
            | NSWindowCollectionBehavior::IgnoresCycle,
    );
    Ok(())
}
