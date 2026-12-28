import { Check, ChevronRight, X } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Legend, Ranking, Timeline } from "./charts";
import { type Action, type Data, type Go, type Node, type Params, type Problem, type Status, count, exact, number, setChecked, statusOf, statuses, time, top } from "./data";
import { Badge, Button, Code, Empty, Facts, Heading, Panel, Select } from "./ui";

export type Props = { data: Data; actions: Action[]; from: number; to: number; params: Params; go: Go; onZoom: (from: number, to: number) => void };

function Tile({ value, name, about, onClick, warn }: { value: string; name: string; about: string; onClick: () => void; warn?: boolean }) {
  return (
    <button type="button" onClick={onClick} className="rounded-lg border border-line bg-panel px-5 py-4 text-left hover:border-soft">
      <span className="block font-medium">{name}</span>
      <span className={"mt-1 block text-3xl font-semibold tracking-tight " + (warn ? "text-asked-text" : "")}>{value}</span>
      <span className="mt-1 block text-sm text-soft">{about}</span>
    </button>
  );
}

function Mark({ p }: { p: Problem }) {
  if (p.checked) return <Badge status="normal">Checked</Badge>;
  return <Badge status={p.urgent ? "failed" : "asked"}>{p.urgent ? "Look now" : "Check"}</Badge>;
}

function ProblemRow({ p, onClick, open }: { p: Problem; onClick: () => void; open?: boolean }) {
  return (
    <button type="button" onClick={onClick} aria-current={open || undefined} className={"flex w-full items-center gap-4 border-t border-line px-5 py-3 text-left hover:bg-raised " + (open ? "bg-raised" : "")}>
      <span className="min-w-0 flex-1">
        <span className="block font-medium break-words">{p.title}</span>
        <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-soft">
          <Mark p={p} />{p.label}{p.when && <span>{p.when}</span>}{p.actions.length > 1 && p.label !== "Stopped" && <span>{p.actions.length} times</span>}
        </span>
      </span>
      <ChevronRight className="size-4 shrink-0 text-soft" aria-hidden />
    </button>
  );
}

export function OverviewPage({ data, actions, from, to, go, onZoom }: Props) {
  const urgent = data.problems.filter((p) => p.urgent).length, n = data.problems.length;
  const asked = actions.filter((a) => a.marked).length, stopped = actions.filter((a) => a.marked && a.outcome === "Did not run").length;
  const agents = data.nodes.filter((x) => x.kind === "Agent"), on = agents.filter((x) => x.on).length;
  const title = urgent ? count(urgent, "thing needs", "things need") + " your attention now" : n ? "Nothing urgent, " + count(n, "thing") + " to check" : "Nothing to check";
  return (
    <>
      <Heading title={title} about={urgent ? "An agent may have done something harmful, or somebody may have tried to hide it." : n ? "Make sure that you expected each of them." : "That holds for what Thrianta can see. “Not checked” lists what it cannot."} />
      <div className="mb-5 grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
        <Tile name="Problems to check" value={number(n)} about={urgent ? `${number(urgent)} of them urgent` : "None of them urgent"} warn={n > 0} onClick={() => go("problems")} />
        <Tile name="Actions by agents" value={number(actions.length)} about="Commands, files, web and servers" onClick={() => go("activity")} />
        <Tile name="Thrianta stepped in" value={number(asked)} about={asked ? `${number(asked - stopped)} went on, ${number(stopped)} did not run` : "Nothing looked risky"} onClick={() => go("activity", { status: "asked" })} />
        <Tile name="Agents running" value={`${on} of ${agents.length}`} about={data.scan ? "At the scan of " + data.scan : "No scan yet: run “thrianta scan”"} onClick={() => go("agents")} />
      </div>
      <div className="grid gap-5 xl:grid-cols-3">
        <div className="xl:col-span-3">
          <Panel title="What your agents did over time" about="Each bar counts the actions in that time. Drag across the chart to zoom in." side={<Legend list={actions} onPick={(s) => go("activity", { status: s })} />}>
            {actions.length ? <Timeline list={actions} from={from} to={to} onZoom={onZoom} /> : <Empty>{data.actions.length ? "No actions in this time. Choose a longer time above." : "No agent is recorded yet. Run “thrianta hook --settings” and follow the steps."}</Empty>}
          </Panel>
        </div>
        <div className="xl:col-span-2">
          <Panel flush title="What to check first" about="The most serious ones are at the top." side={n > 5 && <Button onClick={() => go("problems")}>Show all {n}</Button>}>
            {n ? data.problems.slice(0, 5).map((p) => <ProblemRow key={p.title} p={p} onClick={() => go("problems", { open: p.title })} />) : <Empty>Nothing to check.</Empty>}
          </Panel>
        </div>
        <Panel title="What kind of work it was" about="Actions by kind.">
          <Ranking list={top(actions, (a) => [a.lane])} onPick={(v) => go("activity", { kind: v })} empty="No actions in this time." />
        </Panel>
      </div>
    </>
  );
}

export function ProblemsPage({ data, params, go }: Props) {
  const [error, setError] = useState("");
  const l = data.problems, done = data.checked, p = [...l, ...done].find((x) => x.title === params.open) ?? l[0] ?? done[0];
  useEffect(() => setError(""), [p?.title]);
  if (!p) return <><Heading title="Problems" about="Risky actions, new agents and servers, and changed logs show up here." /><Panel title="Nothing to check"><p className="text-soft">That holds for what Thrianta can see. “Not checked” lists what it cannot.</p></Panel></>;
  const row = (x: Problem) => <ProblemRow key={x.title} p={x} open={x === p} onClick={() => { go(undefined, { open: x.title }); if (innerWidth < 1280) document.getElementById("problem")?.scrollIntoView(); }} />;
  const actions = p.actions.map((i) => data.actions.find((a) => a.id === i)).filter((a) => !!a);
  return (
    <>
      <Heading title="Problems" about="Choose one to see what happened, why it matters and what to do. Thrianta judges a command by its text, so a harmless one can be here too." />
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <div className="grid min-w-0 gap-5">
          <Panel flush title={l.length ? count(l.length, "problem") : "Nothing left to check"} about={l.length ? "The most serious ones are at the top." : "You checked everything that Thrianta found."}>
            {l.map(row)}
          </Panel>
          {done.length > 0 && <Panel flush title={`Checked by you (${done.length})`} about="One comes back to the top if it happens again.">{done.map(row)}</Panel>}
        </div>
        <article id="problem" className="min-w-0 scroll-mt-20 rounded-lg border border-line bg-panel px-6 py-6">
          <div className="flex flex-wrap items-center gap-3 text-sm text-soft"><Mark p={p} />{p.label}{p.when && <span>{p.when}</span>}
            {p.key && <span className="ml-auto"><Button onClick={async () => { const e = await setChecked(p.key, !p.checked); setError(e); if (!e) go(undefined, { open: "" }); }}><Check className="size-4" aria-hidden />{p.checked ? "Not checked after all" : "Mark as checked"}</Button></span>}
          </div>
          {error && <p role="alert" className="mt-3 text-sm font-medium text-failed-text first-letter:uppercase">{error}</p>}
          {!p.key && <p className="mt-3 text-sm text-soft">This one goes away when it is repaired.</p>}
          <h2 className="mt-3 mb-4 text-xl font-semibold tracking-tight text-balance break-words">{p.title}</h2>
          {p.part && <Code>{p.part}</Code>}
          <div className="mt-6 grid max-w-[70ch] gap-6">
            <section><h3 className="mb-1 font-semibold">What happened</h3>{p.happened.map((s) => <p key={s} className="break-words">{s}</p>)}</section>
            <section><h3 className="mb-1 font-semibold">Why it matters</h3><p>{p.why}</p></section>
            <section><h3 className="mb-1 font-semibold">What to do</h3><ol className="list-decimal space-y-1 pl-5">{p.do.map((s) => <li key={s}>{s}</li>)}</ol></section>
          </div>
          {actions.length > 0 && <section className="mt-7"><h3 className="mb-2 font-semibold">{actions.length === 1 ? "The action" : "The actions"}</h3><Rows list={actions.slice(0, 10)} onOpen={(a) => go("activity", { range: "all", from: "", to: "", agent: "", action: String(a.id) })} /></section>}
          <div className="mt-5 flex flex-wrap gap-3">
            {actions[0] && <Button main onClick={() => go("activity", { from: String(actions[0].t - 300), to: String(actions[0].t + 300), agent: "" })}>Show what happened around it</Button>}
            {p.node && data.nodes.some((n) => n.id === p.node) && <Button onClick={() => go("agents", { open: p.node })}>Show its details</Button>}
          </div>
        </article>
      </div>
    </>
  );
}

function Rows({ list, onOpen, open }: { list: Action[]; onOpen: (a: Action) => void; open?: number }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-soft"><tr>{["Time", "What", "Details", "Result"].map((h) => <th key={h} scope="col" className="border-b border-line px-3 py-2 font-medium first:pl-5 last:pr-5">{h}</th>)}</tr></thead>
        <tbody>
          {list.map((a) => (
            <tr key={a.id} onClick={() => onOpen(a)} aria-selected={open === a.id} className={"cursor-pointer border-b border-line last:border-0 hover:bg-raised " + (open === a.id ? "bg-raised" : "")}>
              <td className="px-3 py-2.5 pl-5 whitespace-nowrap text-soft">{time(a.t)}</td>
              <td className="min-w-32 px-3 py-2.5"><button type="button" onClick={(e) => { e.stopPropagation(); onOpen(a); }} className="text-left font-medium">{a.did}</button></td>
              <td className="w-full max-w-0 min-w-28 truncate px-3 py-2.5 font-mono text-soft">{a.with}</td>
              <td className="px-3 py-2.5 pr-5"><Badge status={statusOf(a)}>{a.marked && a.outcome === "Ran" ? "Ran, with a warning" : a.outcome}</Badge></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const filters: [key: string, name: string, of: (a: Action) => string[]][] = [
  ["status", "Result", (a) => [statusOf(a)]], ["kind", "Kind", (a) => [a.lane]], ["program", "Program", (a) => a.programs],
  ["folder", "Folder", (a) => (a.folder ? [a.folder] : [])], ["site", "Web address", (a) => a.sites], ["session", "Session", (a) => [a.session]],
];

export function ActivityPage({ data, actions, from, to, params, go, onZoom }: Props) {
  const [rows, setRows] = useState(50);
  const words = (params.q ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  const passes = (a: Action, but?: string) => filters.every(([k, , of]) => k === but || !params[k] || of(a).includes(params[k]!)) && words.every((w) => [a.action, a.did, a.folder, a.agent, a.outcome, ...a.why].join(" ").toLowerCase().includes(w));
  const list = actions.filter((a) => passes(a));
  const session = (s: string) => { const l = data.actions.filter((a) => a.session === s); return l.length ? "Started " + time(l[l.length - 1].t) : s; };
  const name = (k: string, v: string) => (k === "status" ? statuses[v as Status]?.name ?? v : k === "session" ? session(v) : v);
  const pick = (k: string, v: string) => go(undefined, { [k]: params[k] === v ? "" : v });
  const options = (k: string, of: (a: Action) => string[]): [string, string][] => {
    const l = top(actions.filter((a) => passes(a, k)), of).slice(0, 100).map((x): [string, string] => [x.name, name(k, x.name) + " (" + number(x.all) + ")"]);
    if (params[k] && !l.some(([v]) => v === params[k])) l.unshift([params[k]!, name(k, params[k]!)]);
    return l;
  };
  const open = data.actions.find((a) => String(a.id) === params.action), i = open ? list.indexOf(open) : -1;
  const chosen = filters.filter(([k]) => params[k]);
  return (
    <>
      <Heading title="Activity" about="Everything that your agents did, the newest first. Click an action for its details." />
      <Panel title={count(list.length, "action") + (list.length !== data.actions.length ? " of " + number(data.actions.length) : "")} about="Drag across the chart to zoom in." side={<Legend list={actions.filter((a) => passes(a, "status"))} picked={params.status} onPick={(s) => pick("status", s)} />}>
        <Timeline list={list} from={from} to={to} onZoom={onZoom} height={170} />
      </Panel>
      <div className="my-5 flex flex-wrap items-center gap-2.5">
        {filters.map(([k, title, of]) => { const l = options(k, of); return l.length > 0 && <Select key={k} label={title} value={params[k] ?? ""} onChange={(v) => go(undefined, { [k]: v })} options={[["", title + ": all"], ...l]} />; })}
        {(chosen.length > 0 || words.length > 0) && <Button onClick={() => go("activity")}>Clear filters</Button>}
      </div>
      <Panel flush title="Actions">
        {list.length ? <Rows list={list.slice(0, rows)} open={open?.id} onOpen={(a) => go(undefined, { action: String(a.id) })} /> : <Empty>{data.actions.length ? "No action matches. Clear a filter, or choose a longer time." : "No agent is recorded yet. Run “thrianta hook --settings” and follow the steps."}</Empty>}
        {(list.length > rows || data.older > 0) && (
          <div className="flex flex-wrap items-center gap-4 border-t border-line px-5 py-3 text-sm text-soft">
            {list.length > rows && <Button onClick={() => setRows(rows + 200)}>Show more</Button>}
            {data.older > 0 && <span>{count(data.older, "older action is", "older actions are")} not here. See them with: thrianta actions --all --json</span>}
          </div>
        )}
      </Panel>
      {open && (
        <Drawer title={open.did} onClose={() => go(undefined, { action: "" })}>
          <Badge status={statusOf(open)}>{open.outcome}</Badge>
          {open.why.length > 0 && <section><h3 className="mb-1 font-semibold">Why Thrianta stepped in</h3>{open.why.map((w) => <p key={w} className="break-words">{w}</p>)}</section>}
          <Code>{open.with || open.action}</Code>
          <Facts list={[["Time", exact(open.t)], ["Agent", open.agent], ["Folder", open.folder], ["Session", session(open.session)], ["Programs", open.programs.join(", ")], ["Addresses", open.sites.join(", ")]]} />
          <div className="flex flex-wrap gap-2.5">
            {i >= 0 && i < list.length - 1 && <Button onClick={() => go(undefined, { action: String(list[i + 1].id) })}>Earlier</Button>}
            {i > 0 && <Button onClick={() => go(undefined, { action: String(list[i - 1].id) })}>Later</Button>}
            <Button onClick={() => go("activity", { from: String(open.t - 300), to: String(open.t + 300), action: String(open.id) })}>Show what happened around it</Button>
          </div>
        </Drawer>
      )}
    </>
  );
}

export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const f = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  });
  return (
    <aside aria-label="Details" className="fixed inset-y-0 right-0 z-20 w-full max-w-lg overflow-y-auto border-l border-line bg-panel shadow-2xl">
      <header className="sticky top-0 flex items-start justify-between gap-4 bg-panel px-6 pt-5 pb-3"><h2 className="text-xl font-semibold tracking-tight break-words">{title}</h2><Button onClick={onClose} label="Close"><X className="size-4" aria-hidden /></Button></header>
      <div className="grid gap-5 px-6 pb-8 *:min-w-0 *:justify-self-start [&>dl]:w-full [&>pre]:w-full [&>section]:w-full">{children}</div>
    </aside>
  );
}

export function AgentsPage({ data, params, go }: Props) {
  const by = new Map(data.nodes.map((n) => [n.id, n]));
  const uses = (id: string, col: number) => data.links.filter(([from, to]) => from === id && by.get(to)?.column === col).map(([, to]) => by.get(to)!);
  const users = (id: string) => data.links.filter(([, to]) => to === id).map(([from]) => by.get(from)).filter((n) => !!n);
  const show = (n: Node) => go(undefined, { open: n.id });
  const open = by.get(params.open ?? "");
  const agents = data.nodes.filter((n) => n.column === 0), rest = data.nodes.filter((n) => n.column > 0);
  const did = open ? data.actions.filter((a) => a.agent === open.name) : [];
  const Names = ({ list, none }: { list: Node[]; none: string }) => (list.length ? <div className="flex flex-wrap gap-1.5">{list.map((n) => <button key={n.id} type="button" onClick={(e) => { e.stopPropagation(); show(n); }} className="rounded border border-line px-2 py-0.5 text-left break-all hover:bg-raised">{n.name}</button>)}</div> : <span className="text-soft">{none}</span>);
  const head = "border-b border-line px-3 py-2 font-medium first:pl-5 last:pr-5", cell = "px-3 py-3 align-top first:pl-5 last:pr-5";
  return (
    <>
      <Heading title="Agents and access" about={data.scan ? `What was on this computer at the scan of ${data.scan}. Run “thrianta scan” to look again.` : "Run “thrianta scan” to find the agents, servers and keys on this computer."} />
      <div className="grid gap-5">
        <Panel flush title="Agents" about="AI programs, and what each of them can reach.">
          {agents.length ? <div className="overflow-x-auto"><table className="w-full min-w-3xl text-left text-sm">
            <thead className="text-soft"><tr>{["Name", "Status", "Connected servers", "Keys, logins and services"].map((h) => <th key={h} scope="col" className={head}>{h}</th>)}</tr></thead>
            <tbody>{agents.map((n) => (
              <tr key={n.id} onClick={() => show(n)} className="cursor-pointer border-b border-line last:border-0 hover:bg-raised">
                <td className={cell}><button type="button" className="text-left font-medium">{n.name}</button><div className="text-soft">{n.kind}</div></td>
                <td className={cell + (n.on ? " font-medium text-good" : " text-soft")}>{n.on ? "Running" : n.status[0].toUpperCase() + n.status.slice(1)}</td>
                <td className={cell}><Names list={uses(n.id, 1)} none="None" /></td><td className={cell}><Names list={uses(n.id, 2)} none="None found" /></td>
              </tr>))}</tbody>
          </table></div> : <Empty>No agent was found.</Empty>}
        </Panel>
        <Panel flush title="Servers, keys and services" about="What agents can use, and who can use it. Thrianta never reads the value of a key.">
          {rest.length ? <div className="overflow-x-auto"><table className="w-full min-w-3xl text-left text-sm">
            <thead className="text-soft"><tr>{["Name", "Kind", "Who can use it", "Where"].map((h) => <th key={h} scope="col" className={head}>{h}</th>)}</tr></thead>
            <tbody>{rest.map((n) => (
              <tr key={n.id} onClick={() => show(n)} className="cursor-pointer border-b border-line last:border-0 hover:bg-raised">
                <td className={cell}><button type="button" className="text-left font-medium break-all">{n.name}</button></td><td className={cell + " whitespace-nowrap text-soft"}>{n.kind}</td>
                <td className={cell}><Names list={users(n.id)} none="Nobody that Thrianta knows of" /></td><td className={cell + " max-w-md break-words text-soft"}>{n.facts.find(([k]) => k === "Runs" || k === "Kept in" || k === "Found")?.[1]}</td>
              </tr>))}</tbody>
          </table></div> : <Empty>Nothing was found.</Empty>}
        </Panel>
      </div>
      {open && (
        <Drawer title={open.name} onClose={() => go(undefined, { open: "" })}>
          <p className="text-soft">{open.kind}, {open.status}</p>
          {data.problems.some((p) => p.node === open.id) && <section><h3 className="mb-2 font-semibold">To check</h3>{data.problems.filter((p) => p.node === open.id).map((p) => <Button key={p.title} onClick={() => go("problems", { open: p.title })}>{p.label}: show the problem</Button>)}</section>}
          <Facts list={open.facts} />
          <section><h3 className="mb-2 font-semibold">{open.column ? "Who can use it" : "What it can reach"}</h3><Names list={open.column ? users(open.id) : [...uses(open.id, 1), ...uses(open.id, 2)]} none="Thrianta found no connection." /></section>
          {did.length > 0 && <Button main onClick={() => go("activity", { agent: open.name, range: "all" })}>Show its {count(did.length, "action")}</Button>}
        </Drawer>
      )}
    </>
  );
}

export function ChangesPage({ data }: Props) {
  const days = [...new Set(data.changes.map((c) => c.when))];
  const look: Record<string, Status> = { new: "asked", gone: "failed", changed: "normal" };
  return (
    <>
      <Heading title="Changes" about="What was added, changed or removed between scans. Programs that only started or stopped are left out." />
      <div className="grid gap-5">
        {days.length ? days.map((d) => (
          <Panel flush key={d} title={"Scan of " + d}>
            <ul>{data.changes.filter((c) => c.when === d).map((c, i) => (
              <li key={i} className="grid grid-cols-[6rem_minmax(0,1fr)] items-start gap-3 border-t border-line px-5 py-2.5"><span><Badge status={look[c.mark] ?? "normal"}>{c.mark[0].toUpperCase() + c.mark.slice(1)}</Badge></span><div className="min-w-0 break-words">{c.text}{c.detail && <div className="font-mono text-sm text-soft">{c.detail}</div>}</div></li>
            ))}</ul>
          </Panel>
        )) : <Panel title="No changes"><p className="text-soft">Changes show up from the second scan on. Run “thrianta scan” now and then.</p></Panel>}
      </div>
    </>
  );
}

export function CoveragePage({ data }: Props) {
  const groups: [string, string, boolean][] = [["Not looked at", "Thrianta does not look here, on purpose or not yet.", false], ["Seen in part", "Thrianta looked, but something can be missing.", true]];
  return (
    <>
      <Heading title="Not checked" about={"A problem in one of these places would not show up in this dashboard." + (data.complete ? ` ${count(data.complete, "other check was", "other checks were")} complete.` : "")} />
      <div className="grid gap-5">
        {!data.scan && <Panel title="There was no scan yet"><p className="text-soft">So nothing on this computer was checked. Run “thrianta scan”.</p></Panel>}
        {groups.map(([title, about, partly]) => { const l = data.blind.filter((b) => b.partly === partly); return l.length > 0 && (
          <Panel flush key={title} title={`${title} (${l.length})`} about={about}>
            <ul>{l.map((b) => <li key={b.name + b.reason} className="grid gap-x-6 border-t border-line px-5 py-2.5 md:grid-cols-[18rem_minmax(0,1fr)]"><span className="font-medium break-words">{b.name}</span><span className="break-words text-soft">{b.reason}</span></li>)}</ul>
          </Panel>); })}
      </div>
    </>
  );
}
