import { Channel, invoke } from "@tauri-apps/api/core";
import { source } from "../src/data";
import { Island, type Notch } from "./island";
import { type Backend, type Screen, type Server, type Servers, type View, cleaned, follow, show as open } from "./link";

// The backend is src-tauri/src/main.rs.
type Message = { view: View } | { open: Screen };
const grown = 480; // milliseconds: a little longer than the island needs for a new size

let size = [0, 0], timer = 0;
const place = ([width, height]: number[]) => void invoke("resize", { width, height });

const backend: Backend = {
  listen(show) {
    const channel = new Channel<Message>();
    channel.onmessage = (m) => ("view" in m ? show(m.view) : open(m.open));
    void invoke("follow", { channel });
  },
  answer: (id, how) => void invoke("answer", { id, how }),
  login: (on) => invoke("login", { on }),
  open: (screen) => void invoke("open", { screen }),
  look: (id) => invoke("changes", { how: "look", id, number: 0 }),
  apply: (id, number) => invoke("changes", { how: "apply", id, number }),
  discard: (id) => invoke("changes", { how: "discard", id, number: 0 }),
  live: (id, after) => invoke("changes", { how: "live", id, number: after }),
  end: (id) => invoke("changes", { how: "end", id, number: 0 }),
  resume: (id) => invoke("changes", { how: "resume", id, number: 0 }),
  async servers() {
    const { text, error } = await ask("servers", {});
    if (error) throw cleaned(error);
    const s: Servers = JSON.parse(text), none = <T,>(l: T[] | null) => l ?? [];
    return cleaned({ ...s, servers: s.servers.map((x): Server => ({ ...x, agents: none(x.agents), malware: none(x.malware), changes: none(x.changes), notes: none(x.notes), packages: none(x.packages).map((p) => ({ ...p, scripts: none(p.scripts) })) })) });
  },
  checkLog: () => invoke("changes", { how: "log", id: "", number: 0 }),
  // The window is as large as the old and the new size until the island has it.
  resize(width, height) {
    clearTimeout(timer);
    place([Math.max(size[0], width) + 16, Math.max(size[1], height) + 16]);
    timer = window.setTimeout(() => place((size = [width, height])), grown);
  },
};

// The program thrianta has the data: src-tauri/src/engine.rs.
async function ask(what: string, more: object): Promise<{ text: string; tag: string; error: string }> {
  try {
    const r = await invoke<{ head: string; body: string }>("thrianta", { question: { ...more, what } });
    return { text: r.body, ...JSON.parse(r.head) };
  } catch (e) {
    return { text: "", tag: "", error: String(e) };
  }
}
source.get = async (old) => {
  const { text, tag, error } = await ask("data", { tag: old });
  return error ? { status: 500, text: error, tag } : { status: tag === old ? 304 : 200, text, tag };
};
source.change = async (what, body) => (await ask(what, body)).error;

export async function start() {
  follow(backend);
  // The island does not load the pages: a fault in them must not stop a question.
  if (location.hash !== "#island") {
    const { Window } = await import("./window");
    return <div className="h-dvh"><Window backend={backend} /></div>;
  }
  document.documentElement.classList.add("island");
  return <Island backend={backend} notch={await invoke<Notch>("notch")} />;
}
