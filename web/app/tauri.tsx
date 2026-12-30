import { Channel, invoke } from "@tauri-apps/api/core";
import { useState } from "react";
import { Island, type Notch } from "./island";
import { type Backend, type Screen, type View, follow } from "./link";
import { Window } from "./window";

// The backend is src-tauri/src/main.rs.
type Message = { view: View } | { open: Screen };
const grown = 480; // milliseconds: a little longer than the island needs for a new size

let onOpen: (s: Screen) => void = () => {};
let size = [0, 0], timer = 0;
const place = ([width, height]: number[]) => void invoke("resize", { width, height });

const backend: Backend = {
  listen(show) {
    const channel = new Channel<Message>();
    channel.onmessage = (m) => ("view" in m ? show(m.view) : onOpen(m.open));
    void invoke("follow", { channel });
  },
  answer: (id, how) => void invoke("answer", { id, how }),
  open: (screen) => void invoke("open", { screen }),
  // The window is as large as the old and the new size until the island has it.
  resize(width, height) {
    clearTimeout(timer);
    place([Math.max(size[0], width) + 16, Math.max(size[1], height) + 16]);
    timer = window.setTimeout(() => place((size = [width, height])), grown);
  },
};

function Main() {
  const [screen, setScreen] = useState<Screen>("home");
  onOpen = setScreen;
  return <div className="h-dvh"><Window backend={backend} screen={screen} go={setScreen} /></div>;
}

export async function start() {
  follow(backend);
  if (location.hash !== "#island") return <Main />;
  document.documentElement.classList.add("island");
  return <Island backend={backend} notch={await invoke<Notch>("notch")} />;
}
