import { ChevronRight, X } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Legend, Timeline } from "./charts";
import { type Action, type Change, type Data, type Go, type Node, type Params, type Status, count, exact, number, statusOf, statuses, time, top } from "./data";
import { Badge, Button, Code, Empty, Facts, Heading, Panel, Select } from "./ui";

export type Props = { data: Data; actions: Action[]; from: number; to: number; params: Params; go: Go; onZoom: (from: number, to: number) => void; controls: ReactNode };

export function Rows({ list, onOpen, open }: { list: Action[]; onOpen: (a: Action) => void; open?: number }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-soft"><tr>{["Time", "What", "Details", "Result"].map((h) => <th key={h} scope="col" className="border-b border-line px-3 py-2 font-medium first:pl-6 last:pr-6">{h}</th>)}</tr></thead>
        <tbody>
          {list.map((a) => (
            <tr key={a.id} onClick={() => onOpen(a)} aria-selected={open === a.id} className={"cursor-pointer border-b border-line last:border-0 hover:bg-raised " + (open === a.id ? "bg-raised" : "")}>
              <td className="px-3 py-2.5 pl-6 whitespace-nowrap text-soft">{time(a.t)}</td>
              <td className="min-w-32 px-3 py-2.5"><button type="button" onClick={(e) => { e.stopPropagation(); onOpen(a); }} className="text-left font-medium">{a.did}</button></td>
              <td className="w-full max-w-0 min-w-28 truncate px-3 py-2.5 font-mono text-soft">{a.with}</td>
              <td className="px-3 py-2.5 pr-6"><Badge status={statusOf(a)}>{a.marked && a.outcome === "Ran" ? "Ran, with a warning" : a.outcome}</Badge></td>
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

export function ActivityPage({ data, actions, from, to, params, go, onZoom, controls }: Props) {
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
      <div className="flex flex-wrap items-start justify-between gap-x-8"><Heading title="Activity" about="Everything that your agents did, the newest first. Click an action for its details." /><div className="mb-6 flex flex-wrap gap-2.5">{controls}</div></div>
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
          <div className="flex flex-wrap items-center gap-4 border-t border-line px-6 py-3 text-sm text-soft">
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
  const head = "border-b border-line px-3 py-2 font-medium first:pl-6 last:pr-6", cell = "px-3 py-3 align-top first:pl-6 last:pr-6";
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

export function ChangesPage({ data, go }: Props) {
  const title = (c: Change) => (c.kind === "note" ? "Notes of Claude Code, " : "Scan of ") + c.when;
  const groups = Map.groupBy(data.changes, title), n = data.changes.filter((c) => c.why).length;
  const looks: Record<string, Status> = { new: "asked", gone: "failed", changed: "normal" };
  const known = (c: Change) => (c.kind === "note" ? data.notes.some((x) => x.file === c.open) : data.nodes.some((x) => x.id === c.open));
  return (
    <>
      <Heading title={!data.changes.length ? "Changes" : n ? count(n, "change") + " to look at" : "Only ordinary changes"} about="What was added, changed or removed between scans. What can give an agent more power is shown first, with the reason. Updates and the like are below it." />
      <div className="grid gap-5">
        {groups.size ? [...groups].map(([name, all]) => {
          const look = all.filter((c) => c.why).sort((a, b) => Number(b.mark === "new") - Number(a.mark === "new")), items = [...Map.groupBy(all.filter((c) => !c.why), (c) => c.item + "\n" + c.kind)], rest = all.length - look.length;
          return (
            <Panel flush key={name} title={name} about={look.length ? undefined : "Nothing here stands out."}>
              {look.length > 0 && <ul>{look.map((c, i) => (
                <li key={i} className="flex flex-wrap items-start gap-x-4 gap-y-2 border-t border-line px-6 py-3 sm:flex-nowrap">
                  <span className="w-20 shrink-0"><Badge status={looks[c.mark] ?? "normal"}>{c.mark[0].toUpperCase() + c.mark.slice(1)}</Badge></span>
                  <div className="min-w-0 flex-1 break-words">
                    <p><span className="font-medium">{c.item}</span> {c.text} <span className="text-soft">({c.kind})</span></p>
                    <p className="text-soft">{c.why}</p>
                    {c.detail && <p className="mt-0.5 font-mono text-sm text-soft">{c.detail}</p>}
                  </div>
                  {known(c) && <Button onClick={() => go(c.kind === "note" ? "memory" : "agents", { open: c.open })} label={"Show details of " + c.item}>Details</Button>}
                </li>))}</ul>}
              {rest > 0 && <details className="group border-t border-line">
                <summary className="flex cursor-pointer list-none items-center gap-2 px-6 py-3 font-medium hover:bg-raised [&::-webkit-details-marker]:hidden"><ChevronRight className="size-4 text-soft group-open:rotate-90" aria-hidden />{count(rest, "ordinary change")}{items.length > 1 && <span className="font-normal text-soft">to {items.length} things</span>}</summary>
                <ul>{items.map(([key, l]) => (
                  <li key={key} className="grid gap-x-6 gap-y-1 border-t border-line px-6 py-2.5 md:grid-cols-[18rem_minmax(0,1fr)]">
                    <div className="min-w-0 break-words"><span className="font-medium">{l[0].item}</span>{l[0].kind && <span className="text-sm text-soft"> ({l[0].kind})</span>}</div>
                    <ul className="min-w-0 break-words">{l.map((c, i) => <li key={i}><span className="inline-block first-letter:uppercase">{c.text}</span>{c.detail && <span className="ml-3 font-mono text-sm text-soft">{c.detail}</span>}</li>)}</ul>
                  </li>))}</ul>
              </details>}
            </Panel>
          );
        }) : <Panel title="No changes"><p className="text-soft">Changes show up from the second scan on. Run “thrianta scan” now and then.</p></Panel>}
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
            <ul>{l.map((b) => <li key={b.name + b.reason} className="grid gap-x-6 border-t border-line px-6 py-2.5 md:grid-cols-[18rem_minmax(0,1fr)]"><span className="font-medium break-words">{b.name}</span><span className="break-words text-soft">{b.reason}</span></li>)}</ul>
          </Panel>); })}
      </div>
    </>
  );
}
