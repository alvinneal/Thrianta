# The dashboard

The page that `thrianta dashboard` shows. The Go side is `internal/cli/dashboard*.go`: `dashboardserver.go` serves the page and its data, `dashboard.go` and `dashboardhelp.go` make the data.

After a change here, build it and commit the result in `internal/cli/dashboard` too:

```sh
npm ci --ignore-scripts
npm run build
```

- `src/Disturbance.tsx`: the landing picture
- `src/control.tsx`: the pages “Tools” and “Memory”
- `src/pages.tsx`, `src/charts.tsx`, `src/ui.tsx`: the pages and what they are made of
- `src/data.ts`: gets the data every 3 seconds, and keeps what is shown in the address
- `src/index.css`: the colours, dark and light

Show data as text only, never as HTML: names and commands come from others.

## The desktop app

`app/` has the windows of the desktop app, the island and the main window, and `src-tauri/` the program around them (Tauri, needs Rust). They use the colours and parts of `src`. The hook of Thrianta asks through it: see [docs/HOOK.md](../docs/HOOK.md#questions-in-the-desktop-app).

```sh
npm run app                        # both windows in a browser, with made-up data
npm run tauri build -- --debug     # the app
src-tauri/target/debug/thrianta-app --sample   # plays an agent, only in a debug build
cargo test --manifest-path src-tauri/Cargo.toml
```

`npm run package` makes the app and a disk image for the Mac it runs on, with `thrianta` and `thrianta-textcheck` inside (`src-tauri/package.sh`, needs Go too). They are in `src-tauri/target/release/bundle`. It is not signed with a certificate of Apple, so another Mac refuses to open it at first.

- `app/link.ts`: all that the windows get from the backend and send to it
- `app/island.tsx`, `app/window.tsx`: the two windows. `app/answers.tsx`: the buttons for a question, the same in both
- `app/screens.tsx`: what is on Home below the question, and System. Discover, Evidence and Policies are the pages of the dashboard in `src`
- `app/servers.tsx`: Servers, under Discover. What is in each MCP server, and whether it is as approved (`internal/cli/dashboardservers.go`)
- `app/tauri.tsx`: the link to the app. `app/desk.tsx`, `app/sample.ts`: the page for the browser
- `src-tauri/src/desk.rs`: the questions, and what counts as an answer. No answer is a denial
- `src-tauri/src/listen.rs`: takes the questions of the hook (`internal/cli/hookapp.go`)
- `src-tauri/src/engine.rs`: starts `thrianta dashboard --app`, from beside the app or `~/.local/bin`, and asks it for the data through a pipe. There is no port and no address
- `src-tauri/src/login.rs`: starts the app at the login, if the person wants it
- `src-tauri/src/main.rs`: the windows, the menu bar and what the windows may ask for. `mac.rs`: the notch

New task, Live session and Review are not in the app yet. They need the sandbox, which is for Linux.

Not solved yet: on Linux with Wayland, a program cannot choose the place of its window, so the island needs another way there.
