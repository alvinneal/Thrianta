import { useState } from "react";
import { Button } from "../src/ui";
import { Island, type Notch } from "./island";
import { type Screen, follow } from "./link";
import { Sample } from "./sample";
import { Window } from "./window";

// Both windows on one page, with the played backend. Not in the app.
const sample = new Sample();
follow(sample);
Object.assign(window, { sample }); // for the tests

export function Desk() {
  const [screen, setScreen] = useState<Screen>("home"), [notch, setNotch] = useState<Notch>({ width: 190, height: 32 });
  sample.onOpen = setScreen;
  return (
    <div className="grid h-dvh grid-rows-[minmax(0,1fr)_auto]">
      <div className="relative min-h-0">
        <div className={"absolute inset-x-0 z-10 " + (notch ? "-top-1" : "top-2.5")}><Island backend={sample} notch={notch} /></div>
        <div className="absolute inset-x-8 top-14 bottom-6 mx-auto max-w-6xl overflow-clip rounded-3xl border border-line bg-page"><Window backend={sample} screen={screen} go={setScreen} /></div>
      </div>
      <footer className="flex flex-wrap items-center gap-2 border-t border-line bg-panel-2 px-4 py-2.5">
        <strong className="mr-2 text-sm">Sample data</strong>
        {Object.entries(sample.play).map(([name, f]) => <Button key={name} onClick={f}>{name}</Button>)}
        <Button pressed={!!notch} onClick={() => setNotch(notch ? null : { width: 190, height: 32 })}>Notch</Button>
      </footer>
    </div>
  );
}
