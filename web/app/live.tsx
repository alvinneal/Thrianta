import { Ban, Boxes, FileText, Globe, Info, type LucideIcon, MessageCircleQuestion, SquareTerminal } from "lucide-react";
import { useEffect, useState } from "react";
import { count, number } from "../src/data";
import { Badge, Button, Heading } from "../src/ui";
import { type Backend, type Entry, type LivePage as Page, type Run, type Screen, cleaned, clock, useNow, useView } from "./link";

const most = 2000; // entries, as the sandbox remembers
const few = 6; // things shown for a call, until somebody wants all

export type Call = { n: number; say?: Entry; end?: Entry; seen: Entry[] };
// What was seen goes to the last call that had begun by then. The kernel does not know
// of calls, so this is about time, and no proof that the call did it.
export function calls(entries: Entry[]): Call[] {
  const all: Call[] = [];
  for (const e of entries) {
    if (e.kind === "call") all.push({ n: e.n, say: e, seen: [] });
    else if (e.kind === "end") { const c = all.findLast((c) => c.say?.call === e.call && !c.end); if (c) c.end = e; }
    else { if (!all.length) all.push({ n: e.n, seen: [] }); all.at(-1)!.seen.push(e); }
  }
  return all;
}

const icons: Record<Entry["kind"], LucideIcon> = { call: Info, end: Info, file: FileText, program: SquareTerminal, host: Globe, question: MessageCircleQuestion, note: Info, other: Boxes };
const notes: Record<string, string> = {
  "sandbox.created": "The sandbox was made", "sandbox.frozen": "The agent was paused", "sandbox.thawed": "The agent goes on", "sandbox.killed": "The sandbox ended", "policy.changed": "The rules were changed",
  "audit.gap": "Too much happened at once, so the log has a gap", "honeytoken.access": "A bait file was opened", "ibac.alarm": "Something looked like an attack",
};
const verbs = { file: "", program: "start ", host: "connect to ", question: "", other: "", note: "", call: "", end: "" };
function words(e: Entry) {
  if (e.kind !== "note") return verbs[e.kind] + e.what.replaceAll("/workspace/", "");
  const [name, ...rest] = e.what.split(" "), more = name === "sandbox.thawed" ? [] : name === "sandbox.frozen" ? rest.slice(1) : rest;
  return name in notes ? notes[name] + (more.length ? ": " + more.join(" ") : "") : e.what;
}

export function LivePage({ backend, go }: { backend: Backend; go: (s: Screen) => void }) {
  const { runs } = useView(), [chosen, setChosen] = useState(""), run = runs.find((r) => r.id === chosen) ?? runs.find((r) => !r.ended) ?? runs[0];
  // So that the page stays with an agent that ends while somebody looks.
  useEffect(() => { if (run && !chosen) setChosen(run.id); }, [run, chosen]);
  if (!run) return <Heading title="No agent works in the sandbox" about="When one does, you see here what it says it does, and what it really does." />;
  return (
    <>
      {runs.length > 1 && <div role="group" aria-label="Agents" className="mb-5 flex flex-wrap gap-2">{runs.map((r) => <Button key={r.id} pressed={r === run} onClick={() => setChosen(r.id)}>{r.agent}, {new Date(r.since).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}{r.ended ? " (ended)" : ""}</Button>)}</div>}
      <Live key={run.id} run={run} backend={backend} go={go} />
    </>
  );
}

function Live({ run, backend, go }: { run: Run; backend: Backend; go: (s: Screen) => void }) {
  const { ready, questions } = useView(), now = useNow();
  const [entries, setEntries] = useState<Entry[]>([]), [counts, setCounts] = useState<Page["counts"]>(), [late, setLate] = useState(false), [error, setError] = useState(""), [failed, setFailed] = useState(""), [sure, setSure] = useState(false), [shown, setShown] = useState(30);
  useEffect(() => {
    let last = 0, off = false, timer = 0;
    const next = async () => {
      let wait = 500;
      try {
        const page = cleaned(await backend.live(run.id, last));
        if (off) return;
        setError(""); setCounts(page.counts); setLate(page.late);
        if (page.entries.length) { last = page.entries.at(-1)!.n; setEntries((old) => [...old, ...page.entries].slice(-most)); wait = page.entries.length < 100 ? 500 : 50; }
        else if (page.ended) return;
      } catch (e) { if (off) return; setError(String(e)); wait = 2000; }
      timer = window.setTimeout(next, wait);
    };
    void next();
    return () => { off = true; clearTimeout(timer); };
  }, [run.id, backend]);
  useEffect(() => { if (sure) { const t = setTimeout(() => setSure(false), 5000); return () => clearTimeout(t); } }, [sure]);
  const act = (what: Promise<unknown>) => { setSure(false); setFailed(""); what.catch((e) => setFailed(String(e))); };
  const list = calls(entries).reverse(), left = ready.some((r) => r.id === run.id), asks = questions.length > 0 && !run.ended;
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <Heading title={run.ended ? `${run.agent} has ended` : run.paused ? `${run.agent} is paused` : `${run.agent} is working`} about={`On a copy of ${run.project}, for ${clock((run.ended || now) - run.since)}. The project itself stays as it is until you apply the changes.`} />
        <div className="flex items-center gap-2.5">
          {left && <Button main onClick={() => go("review")}>Review the changes</Button>}
          {run.paused && !asks && <Button onClick={() => act(backend.resume(run.id))}>Let it go on</Button>}
          {!run.ended && <Button onClick={() => (sure ? act(backend.end(run.id)) : setSure(true))}>{sure ? "Yes, end it now" : "End the agent"}</Button>}
        </div>
      </div>
      {[failed, error].map((e, i) => e && <p key={i} role="alert" className="mb-4 rounded-2xl bg-failed-wash px-5 py-3 text-failed-text">{e}</p>)}
      {run.paused && !asks && <p role="status" className="mb-4 rounded-2xl bg-asked-wash px-5 py-3 text-asked-text">Why it is paused: {run.paused}</p>}
      {asks && <div className="mb-4 flex items-center gap-4 rounded-2xl bg-asked-wash px-4 py-3 text-asked-text"><p className="min-w-0 flex-1 font-semibold">{questions[0].title}</p><Button main onClick={() => go("question")}>Answer</Button></div>}
      {counts && <dl className="surface mb-5 flex flex-wrap gap-x-10 gap-y-3 rounded-3xl px-6 py-4">
        {([["Files of the project changed", counts.files], ["Files read", counts.reads], ["Programs started", counts.programs], ["Computers reached", counts.hosts], ["Refused", counts.refused]] as const).map(([name, n]) => (
          <div key={name}><dt className="text-sm text-soft">{name}</dt><dd className={"text-xl font-semibold tabular-nums " + (name === "Refused" && n ? "text-failed-text" : "")}>{number(n)}</dd></div>))}
      </dl>}
      <section aria-label="What happened" className="surface overflow-hidden rounded-3xl">
        <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-6 bg-raised/50 px-6 py-3 text-sm">
          <p><strong className="block font-medium">What the agent says</strong><span className="text-soft">It could leave something out, or make it up.</span></p>
          <p><strong className="block font-medium">What Thrianta saw meanwhile</strong><span className="text-soft">From outside of the sandbox. The agent cannot change this.</span></p>
        </div>
        {list.slice(0, shown).map((c) => <Row key={c.n} c={c} ended={!!run.ended} />)}
        {!list.length && <p className="px-6 py-8 text-soft">{run.ended ? "Nothing was seen." : "Nothing happened yet."}</p>}
        {list.length > shown && <div className="border-t border-line px-6 py-3"><Button onClick={() => setShown(shown + 100)}>Show older ones</Button></div>}
        {list.length <= shown && !!entries[0] && (late || entries[0].n > 1) && <p className="border-t border-line px-6 py-3 text-sm text-soft">The beginning is missing here. It is only in the log of the sandbox.</p>}
      </section>
    </>
  );
}

function Row({ c: { say, end, seen }, ended }: { c: Call; ended: boolean }) {
  const [all, setAll] = useState(false), at = say ?? seen[0], colon = say ? say.what.indexOf(": ") : -1;
  // What was refused is never behind the button.
  const list = all ? seen : seen.filter((e, i) => i < few || e.refused);
  return (
    <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-6 border-t border-line px-6 py-4">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <strong className="font-medium break-all">{!say ? "Before its first call" : colon < 0 ? say.what : say.what.slice(0, colon)}</strong>
          {say && (end ? end.what === "ok" ? <Badge status="normal">Done</Badge> : end.what === "refused" ? <Badge status="stopped">Refused</Badge> : <Badge status="failed">{end.what === "failed" ? "Failed" : end.what.slice(0, 40)}</Badge> : <span className="text-sm text-soft">{ended ? "It did not say how it ended" : "Not done yet"}</span>)}
        </div>
        {colon >= 0 && <p className="font-mono text-sm break-all whitespace-pre-wrap text-soft">{say!.what.slice(colon + 2)}</p>}
        <time className="text-sm text-soft">{new Date(at.at).toLocaleTimeString()}</time>
      </div>
      <div className="min-w-0">
        {!seen.length && <p className="text-sm text-soft">Only files that were read, or nothing.</p>}
        <ul className="grid gap-1.5">{list.map((e) => {
          const Icon = e.refused ? Ban : icons[e.kind];
          return <li key={e.n} className={"flex items-start gap-2.5 text-sm " + (e.refused ? "text-failed-text" : "")}><Icon className={"mt-0.5 size-4 shrink-0 " + (e.refused ? "" : "text-soft")} aria-hidden /><span className="min-w-0 break-all">{e.refused && e.kind !== "question" && <strong className="font-semibold">Refused: </strong>}{words(e)}</span></li>;
        })}</ul>
        {seen.length > list.length && <div className="mt-2"><Button onClick={() => setAll(true)}>{`Show ${count(seen.length - list.length, "more thing")}`}</Button></div>}
      </div>
    </div>
  );
}
