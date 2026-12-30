import { CircleCheck, CircleDashed, TriangleAlert, Wrench } from "lucide-react";
import { useEffect, useState } from "react";
import { Command } from "../src/control";
import { type Data, type Health, count } from "../src/data";
import { Computer } from "../src/overview";
import type { Props } from "../src/pages";
import { ActionRow } from "../src/parts";
import { ProblemRow } from "../src/problems";
import { Stop } from "../src/shared";
import { Button, Empty, Heading, Panel } from "../src/ui";
import type { Backend } from "./link";

// ---- Home, below the open question

const missedFor = 86_400; // seconds: later, the agent works on something else

export function Recent(props: Props) {
  const { data, go } = props;
  const missed = data.actions.filter((a) => a.t > data.made - missedFor && a.why.some((w) => /nobody answered in the app/i.test(w)));
  const broken = data.health.filter((h) => h.state === "fix"), look = (id: number) => go("activity", { range: "all", action: String(id) });
  return (
    <div className="mt-5 grid items-start gap-5 xl:grid-cols-2">
      {missed.length > 0 && <div className="min-w-0 xl:col-span-2"><Panel flush title={count(missed.length, "question") + " you missed"} about="Nobody answered in time, so Thrianta denied them. If you want one of them, tell the agent to try again.">
        {missed.slice(0, 5).map((a) => <ActionRow key={a.id} a={a} onClick={() => look(a.id)} />)}
        {missed.length > 5 && <p className="border-t border-line px-6 py-3 text-sm text-soft">And {missed.length - 5} more in the last 24 hours. They are all in Evidence.</p>}
      </Panel></div>}
      <div className="grid min-w-0 gap-5 xl:col-span-2 xl:grid-cols-[minmax(0,1fr)_23rem]"><Computer {...props} /></div>
      <Panel flush title="What to check" about="The most serious ones are at the top." side={data.problems.length > 4 && <Button onClick={() => go("problems")}>Show all {data.problems.length}</Button>}>
        {data.problems.slice(0, 4).map((p) => <ProblemRow key={p.key || p.title} p={p} onClick={() => go("problems", { open: p.title })} />)}
        {!data.problems.length && <Empty>Nothing to check.</Empty>}
      </Panel>
      <Panel flush title="Last actions" about="What your agents did, the newest first." side={data.actions.length > 5 && <Button onClick={() => go("activity")}>Show all</Button>}>
        {data.actions.slice(0, 5).map((a) => <ActionRow key={a.id} a={a} onClick={() => look(a.id)} />)}
        {!data.actions.length && <Empty>No agent has done anything yet.</Empty>}
      </Panel>
      {broken.length > 0 && <button type="button" onClick={() => go("system")} className="flex items-center gap-3 rounded-2xl bg-asked-wash px-5 py-3 text-left text-asked-text xl:col-span-2">
        <Wrench className="size-5 shrink-0" aria-hidden /><span><strong className="font-semibold">{count(broken.length, "part")} of the protection {broken.length === 1 ? "needs" : "need"} you:</strong> {broken.map((h) => h.name.toLowerCase()).join(", ")}</span>
      </button>}
    </div>
  );
}

// ---- System

const looks: Record<Health["state"], [string, string, typeof Wrench]> = {
  fix: ["Needs you", "bg-asked-wash text-asked-text", TriangleAlert], good: ["Works", "bg-good-wash text-good", CircleCheck], off: ["Not here yet", "bg-raised text-soft", CircleDashed],
};

function AtLogin({ backend }: { backend: Backend }) {
  const [on, setOn] = useState<boolean | null>(), [error, setError] = useState("");
  const ask = (to?: boolean) => backend.login(to).then((v) => { setOn(v); setError(""); }, (e) => setError(String(e)));
  useEffect(() => { void ask(); }, []);
  return (
    <section className="surface mt-5 flex items-center gap-4 rounded-3xl px-6 py-4">
      <div className="min-w-0 flex-1"><h2 className="font-medium">Start when you log in</h2>
        <p className="text-sm text-soft">{on === null ? "Put Thrianta into the folder Applications first, and open it from there." : "Only the icon in the menu bar comes up. If the app does not run, the terminal asks."}</p>
        {error && <p role="alert" className="text-sm text-failed-text">{error}</p>}</div>
      {typeof on === "boolean" && <Button main={!on} onClick={() => void ask(!on)}>{on ? "Turn off" : "Turn on"}</Button>}
    </section>
  );
}

export function SystemPage({ data, backend }: { data: Data; backend: Backend }) {
  const n = data.health.filter((h) => h.state === "fix").length, order = Object.keys(looks);
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <Heading title={n ? count(n, "part") + (n === 1 ? " needs you" : " need you") : "The protection works"} about="What protects this computer now. Thrianta changes none of it by itself." /><Stop paused={!!data.paused} />
      </div>
      <ul className="surface overflow-hidden rounded-3xl">
        {data.health.toSorted((a, b) => order.indexOf(a.state) - order.indexOf(b.state)).map((h) => { const [word, look, Icon] = looks[h.state]; return (
          <li key={h.name} className="flex items-center gap-4 border-t border-line px-6 py-4 first:border-t-0">
            <span className={"grid size-10 shrink-0 place-items-center rounded-full " + look}><Icon className="size-[18px]" aria-hidden /></span>
            <div className="min-w-0 flex-1"><h2 className="font-medium">{h.name}</h2><p className="text-sm break-words text-soft">{h.text}</p>{h.fix && <p className="mt-2 text-sm text-soft">In a terminal, run: <Command>{h.fix}</Command></p>}</div>
            <span className={"rounded-full px-2.5 py-0.5 text-sm font-medium whitespace-nowrap " + look}>{word}</span>
          </li>); })}
      </ul>
      <AtLogin backend={backend} />
    </>
  );
}
