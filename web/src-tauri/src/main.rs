#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(all(debug_assertions, target_os = "macos"))]
mod apply;
mod desk;
mod engine;
#[cfg(unix)]
mod listen;
mod login;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(debug_assertions)]
mod sample;
#[cfg(all(debug_assertions, target_os = "macos"))]
mod vm;

use desk::{Answer, Desk, View};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::ipc::Channel;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::{
    AppHandle, LogicalPosition, LogicalSize, Manager, State, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};

const MAIN: &str = "main";
const ISLAND: &str = "island";
const TICK: u64 = 100; // milliseconds
const SHRINKS: u64 = 500; // as in app.css
const GAP: f64 = 10.0; // above the island, where there is no notch
const OVER: f64 = 4.0; // and how far it reaches over the edge with one, as in island.tsx

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Notch {
    width: f64,
    height: f64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Screen {
    Home,
    Question,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "lowercase")]
enum Message {
    View(Box<View>),
    Open(Screen),
}

#[derive(Default)]
struct App {
    engine: engine::Engine,
    desk: Mutex<Desk>,
    windows: Mutex<HashMap<String, Channel<Message>>>,
    #[cfg(all(debug_assertions, target_os = "macos"))]
    vm: std::sync::OnceLock<vm::Vm>,
    // ponytail: read once, so it is wrong if the main screen changes while the app runs
    notch: Option<Notch>,
}

// A panic elsewhere must not leave questions without an answer.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl App {
    /// Changes something, and shows it if there is something new.
    fn change<T>(&self, f: impl FnOnce(&mut Desk) -> (T, bool)) -> T {
        let mut desk = lock(&self.desk);
        let (result, new) = f(&mut desk);
        if new {
            // Still locked, so the windows get the changes in their order.
            for window in lock(&self.windows).values() {
                let _ = window.send(Message::View(Box::new(desk.view.clone()))); // it may be closed
            }
        }
        result
    }
}

#[tauri::command]
fn follow(window: WebviewWindow, app: State<App>, channel: Channel<Message>) {
    let desk = lock(&app.desk);
    let _ = channel.send(Message::View(Box::new(desk.view.clone())));
    lock(&app.windows).insert(window.label().into(), channel);
}

#[tauri::command]
fn answer(app: State<App>, id: &str, how: Answer) {
    app.change(|d| ((), d.answer(id, how, now())));
}

#[tauri::command]
fn notch(app: State<App>) -> Option<Notch> {
    app.notch
}

#[tauri::command]
fn open(handle: AppHandle, screen: Screen) {
    show_main(&handle, Some(screen));
}

/// What the pages of the main window ask the program `thrianta`. It checks the
/// question itself. Not on the main thread, as reading a long log takes time.
#[tauri::command(async)]
fn thrianta(
    window: WebviewWindow,
    app: State<App>,
    question: serde_json::Value,
) -> Result<engine::Reply, String> {
    if window.label() != MAIN {
        return Err("Only the main window asks this.".into());
    }
    // This one reads thousands of files. In a process of its own, it cannot hold up
    // another question, such as the one that stops all agents.
    let alone = engine::Engine::default();
    let engine = if question["what"] == "servers" {
        &alone
    } else {
        &app.engine
    };
    engine.ask(&question.to_string()).map_err(|e| e.to_string())
}

/// The changes of a sandbox: `look` at them, `apply` what was shown under that
/// number, or `discard` them. `live` tells what happened in it after entry `number`, `end`
/// ends its agent, and `resume` lets a paused one go on. `log` checks its log now. Not on the main thread, as it reads all files.
#[tauri::command(async)]
fn changes(
    window: WebviewWindow,
    app: State<App>,
    how: &str,
    id: &str,
    number: u64,
) -> Result<serde_json::Value, String> {
    if window.label() != MAIN {
        return Err("Only the main window asks this.".into());
    }
    #[cfg(all(debug_assertions, target_os = "macos"))]
    if let Some(vm) = app.vm.get() {
        let json = |v: serde_json::Result<_>| v.map_err(|e| e.to_string());
        return match how {
            "look" => json(serde_json::to_value(vm.review(id)?)),
            "apply" => json(serde_json::to_value(vm.apply(id, number)?)),
            "discard" => json(serde_json::to_value(vm.discard(id)?)),
            "live" => json(serde_json::to_value(vm.live(id, number)?)),
            "end" => json(serde_json::to_value(vm.end(id)?)),
            "resume" => json(serde_json::to_value(vm.resume(id)?)),
            "log" => {
                vm.check_log();
                Ok(serde_json::Value::Null)
            }
            _ => Err("There is no such command.".into()),
        };
    }
    let _ = (app, how, id, number);
    Err("The sandbox does not run.".into())
}

/// Whether the app starts with the login. With `on`, it changes that first.
#[tauri::command]
fn login(window: WebviewWindow, on: Option<bool>) -> Result<Option<bool>, String> {
    if window.label() != MAIN {
        return Err("Only the main window asks this.".into());
    }
    login::at_login(on).map_err(|e| e.to_string())
}

#[tauri::command]
fn resize(window: WebviewWindow, app: State<App>, width: f64, height: f64) -> tauri::Result<()> {
    if window.label() == ISLAND {
        place(
            &window,
            app.notch,
            width.clamp(1.0, 900.0),
            height.clamp(1.0, 500.0),
        )
    } else {
        Ok(())
    }
}

/// In the middle of the upper edge of the main screen.
fn place(
    window: &WebviewWindow,
    notch: Option<Notch>,
    width: f64,
    height: f64,
) -> tauri::Result<()> {
    let Some(screen) = window.primary_monitor()? else {
        return Ok(());
    };
    let scale = screen.scale_factor();
    let (at, size) = (
        screen.position().to_logical::<f64>(scale),
        screen.size().to_logical::<f64>(scale),
    );
    window.set_size(LogicalSize::new(width, height))?;
    window.set_position(LogicalPosition::new(
        at.x + (size.width - width) / 2.0,
        at.y + if notch.is_some() { -OVER } else { GAP },
    ))
}

fn show_main(handle: &AppHandle, screen: Option<Screen>) {
    // The island goes now. So the window has to show what was asked there.
    let waits = lock(&handle.state::<App>().desk).opened();
    let screen = screen.or(waits.then_some(Screen::Question));
    // With a window, it is an app like others on a Mac. Without, only in the menu bar.
    #[cfg(target_os = "macos")]
    let _ = handle.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = handle.get_webview_window(MAIN) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
    if let (Some(screen), Some(window)) = (screen, lock(&handle.state::<App>().windows).get(MAIN)) {
        let _ = window.send(Message::Open(screen));
    }
}

fn setup(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    // ponytail: not on Windows, where Rust has no stable listener for this
    #[cfg(unix)]
    let Some(listener) = listen::listener()? else {
        eprintln!("Thrianta runs already.");
        std::process::exit(0);
    };
    #[cfg(target_os = "macos")]
    let notch = mac::notch();
    #[cfg(not(target_os = "macos"))]
    let notch = None;
    app.manage(App {
        notch,
        ..App::default()
    });

    // The pages are in the program. No window ever goes anywhere else.
    let ours =
        |url: &tauri::Url| url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
    let hidden = std::env::args().any(|a| a == login::HIDDEN);
    #[cfg(target_os = "macos")]
    if hidden {
        app.set_activation_policy(tauri::ActivationPolicy::Accessory);
    }
    let main = WebviewWindowBuilder::new(app, MAIN, WebviewUrl::App("index.html".into()))
        .title("Thrianta")
        .inner_size(1180.0, 760.0)
        .min_inner_size(820.0, 560.0)
        .visible(!hidden)
        .on_navigation(ours)
        .build()?;
    let handle = app.handle().clone();
    main.on_window_event(move |event| {
        // Questions still have to come, so closing the window only hides it.
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            if let Some(window) = handle.get_webview_window(MAIN) {
                let _ = window.hide();
            }
            lock(&handle.state::<App>().desk).closed();
            #[cfg(target_os = "macos")]
            let _ = handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
        }
    });

    // It never takes the keyboard: what the person types into another window
    // must not answer a question.
    let island =
        WebviewWindowBuilder::new(app, ISLAND, WebviewUrl::App("index.html#island".into()))
            .title("Thrianta")
            .inner_size(46.0, 38.0)
            .decorations(false)
            .transparent(true)
            .shadow(false)
            .resizable(false)
            .always_on_top(true)
            .visible_on_all_workspaces(true)
            .skip_taskbar(true)
            .focused(false)
            .visible(false)
            .focusable(false)
            .accept_first_mouse(true)
            .on_navigation(ours)
            .build()?;
    #[cfg(target_os = "macos")]
    mac::above_menu_bar(&island)?;
    let (width, height) = notch.map_or((46.0, 38.0), |n| (n.width, n.height + OVER));
    place(&island, notch, width, height)?;

    let menu = MenuBuilder::new(app)
        .item(&MenuItemBuilder::with_id("open", "Open Thrianta").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id("quit", "Quit Thrianta").build(app)?)
        .build()?;
    tauri::tray::TrayIconBuilder::new()
        .icon_templated(tauri::include_image!("icons/tray.png"))
        .tooltip("Thrianta")
        .menu(&menu)
        .on_menu_event(|handle, event| match event.id().as_ref() {
            "open" => show_main(handle, None),
            "quit" => handle.exit(0),
            _ => {}
        })
        .build(app)?;

    let handle = app.handle().clone();
    let (mut shown, mut empty) = (false, 0);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(TICK));
            // Asked before the lock: the main thread answers this, and may wait for the lock.
            let away = main.is_minimized().unwrap_or(false);
            let (waits, asks) = handle.state::<App>().change(|d| {
                let new = d.tick(now());
                if away {
                    d.closed();
                }
                ((!d.view.questions.is_empty(), d.needs_island()), new)
            });
            // Only there with a question. It goes when it has shrunk, or at once when the
            // main window has the question.
            empty = if asks { 0 } else { empty + TICK };
            if asks != shown && (asks || waits || empty >= SHRINKS) {
                shown = asks;
                let _ = if asks { island.show() } else { island.hide() };
            }
        }
    });
    #[cfg(unix)]
    {
        let handle = app.handle().clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        let handle = handle.clone();
                        // An error closes the connection: then the terminal asks.
                        std::thread::spawn(move || listen::serve(&handle.state::<App>(), stream));
                    }
                    Err(_) => std::thread::sleep(Duration::from_secs(1)), // too many open files
                }
            }
        });
    }
    #[cfg(debug_assertions)]
    if std::env::args().any(|a| a == "--sample") {
        sample::play(app.handle().clone());
    }
    #[cfg(all(debug_assertions, target_os = "macos"))]
    if let Some(at) = std::env::args().position(|a| a == "--sandbox") {
        let words: Vec<_> = std::env::args().skip(at + 1).take(2).collect();
        let [folder, project] = words.as_slice() else {
            return Err("--sandbox needs the folder of the VM and a project".into());
        };
        let vm = vm::Vm::start(folder.as_ref(), project.as_ref())?;
        let _ = app.state::<App>().vm.set(vm); // only here
        let handle = app.handle().clone();
        std::thread::spawn(move || {
            let app = handle.state::<App>();
            if let Some(vm) = app.vm.get() {
                eprintln!("The VM of the sandbox is gone: {}", vm.serve(&app));
            }
        });
    }
    Ok(())
}

fn main() {
    let app = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            follow, answer, changes, login, notch, open, resize, thrianta
        ])
        .setup(setup)
        .build(tauri::generate_context!())
        .expect("the app starts");
    app.run(|_handle, _event| {
        // A click on the icon in the Dock.
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event {
            show_main(_handle, None);
        }
    });
}
