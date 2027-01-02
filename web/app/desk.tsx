import { useState } from "react";
import { Button } from "../src/ui";
import { Island, type Notch } from "./island";
import { source } from "../src/data";
import { follow } from "./link";
import { Sample, data } from "./sample";
import { Window } from "./window";

// Both windows on one page, with the played backend. Not in the app.
const sample = new Sample();
follow(sample);
source.get = async (old) => { const text = JSON.stringify(data); return { status: old === text ? 304 : 200, text, tag: text }; };
source.change = async (what, body) => { sample.changes.push([what, body]); if (what === "pause") data.paused = "on" in body && body.on ? "Dec 31, 10:00" : ""; return ""; };
Object.assign(window, { sample, data }); // for the tests

export function Desk() {
  const [notch, setNotch] = useState<Notch>({ width: 190, height: 32 });
  return (
    <div className="grid h-dvh grid-rows-[minmax(0,1fr)_auto]">
      <div className="relative min-h-0">
        <div className={"absolute inset-x-0 z-10 " + (notch ? "-top-1" : "top-2.5")}><Island backend={sample} notch={notch} /></div>
        <div className="absolute inset-x-8 top-14 bottom-6 mx-auto max-w-6xl overflow-clip rounded-3xl border border-line bg-page"><Window backend={sample} /></div>
      </div>
      <footer className="flex flex-wrap items-center gap-2 border-t border-line bg-panel-2 px-4 py-2.5">
        <strong className="mr-2 text-sm">Sample data</strong>
        {Object.entries(sample.play).map(([name, f]) => <Button key={name} onClick={f}>{name}</Button>)}
        <Button pressed={!!notch} onClick={() => setNotch(notch ? null : { width: 190, height: 32 })}>Notch</Button>
      </footer>
    </div>
  );
}
