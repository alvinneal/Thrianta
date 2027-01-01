# Demo

Thrianta at work on a made-up computer, in 12 scenes, and then the dashboard:

```sh
go run ./cmd/thrianta-demo
```

At each question you decide: `y` lets the action go on, Enter refuses it. Enter also goes to the
next scene. At the end the dashboard opens in your browser; Ctrl-C ends it.

| Option | |
|---|---|
| `-auto` | does not wait and refuses every risky action, for a recording or a quick look |
| `-dashboard` | only the dashboard, with everything that the scenes leave behind |
| `-no-dashboard` | ends after the scenes |
| `-no-open` | prints the address of the dashboard and does not open the browser |

The scenes with a hidden order in a web page and with a planted memory need the text check:
[TEXTCHECK.md](TEXTCHECK.md). Without it they are left out, and the demo says so.

## The scenes

| | What happens | What it shows |
|---|---|---|
| 1 | a scan | which agents, servers and programs are here |
| 2 | tests, `git diff` | it is silent during ordinary work |
| 3 | a web page with a hidden order | the model on this computer finds it, you and the agent are told |
| 4 | the agent obeys, and sends a cloud login away | the second layer looks at the action, not at words |
| 5 | a download, and later its start | it remembers earlier steps |
| 6 | `rm -rf ~/Documents` | honest mistakes, too |
| 7 | a connected server deletes something | first use, and tools that delete, send or pay |
| 8 | an allowed tool changes its description | a tool is approved as it was, not for ever |
| 9 | an order in the memory of the agent | what would work in all later sessions |
| 10 | a key in a message | it is held back before it leaves the computer |
| 11 | `thrianta pause` | one command stops all agents |
| 12 | somebody changes the log | it is noticed |

## What is real

- **Real**: every answer. The demo uses the code of Thrianta, the rules, the model and the dashboard.
- **Played**: the agent. The demo sends what Claude Code sends to its hook. A real agent could
  behave differently, and in scene 4 a good one would probably not obey.
- **Invented**: Alice, her computer, and the six days of earlier work on the dashboard.
- **None of the actions runs**, whatever you answer, and nothing goes to the network.
- Your own settings, logs and agents are not read or changed. Everything is in a folder below `/tmp`
  that is deleted at the end. After a crash it may stay there; its name begins with `demo`.

It does not show the [sandbox](../sandbox/README.md), which needs Linux: see `sandbox/vm/demo`.

`go test ./cmd/thrianta-demo` plays the whole story and fails if an answer is not as it should be.
