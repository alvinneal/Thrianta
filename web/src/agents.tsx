import { AppWindow, ArrowUpRight, Bot, ChevronRight, KeyRound, type LucideIcon, Plug, Server, TriangleAlert } from "lucide-react";
import { lazy, Suspense, useMemo } from "react";
import { type Node, count, number } from "./data";
import { problemsOf } from "./machine-data";
import type { Props } from "./pages";
import { Dial } from "./parts";
import { Button, Empty, Facts, Heading } from "./ui";

const Reach = lazy(() => import("./Reach"));
const icons: Record<string, LucideIcon> = { Agent: Bot, "Editor with AI": AppWindow, "Other program": AppWindow, "Connected server": Plug, "Key or login": KeyRound, Service: Server };
const groups = [["all", "All"], ["0", "Programs"], ["1", "Connected servers"], ["2", "Keys, logins and services"]] as const;
const most = 9; // in one column of the picture
const status = (n: Node) => (n.on ? "Running" : n.status[0].toUpperCase() + n.status.slice(1));

export function AgentsPage({ data, params, go }: Props) {
  const by = useMemo(() => new Map(data.nodes.map((n) => [n.id, n])), [data]);
  const next = (n: Node) => data.links.flatMap(([a, b]) => (a === n.id ? [b] : b === n.id ? [a] : [])).map((id) => by.get(id)).filter((x) => !!x);
  // What runs or is connected comes first: there is not room for all.
  const nodes = useMemo(() => [0, 1, 2].flatMap((c) => data.nodes.filter((n) => n.column === c).map((n) => ({ n, w: (n.on ? 4 : 0) + (n.kind === "Agent" ? 2 : 0) + (data.links.some((l) => l.includes(n.id)) ? 1 : 0) })).sort((a, b) => b.w - a.w).slice(0, most).map((x) => x.n)), [data]);
  const group = groups.some(([g]) => g === params.show) ? params.show! : "all", list = data.nodes.filter((n) => group === "all" || String(n.column) === group);
  const open = by.get(params.open ?? "") ?? nodes[0];
  const show = (id: string) => go(undefined, { open: id }, true);
  const Names = ({ list, none }: { list: Node[]; none: string }) => list.length ? <div className="flex flex-wrap gap-2">{list.map((n) => { const Icon = icons[n.kind] ?? Plug; return <button key={n.id} type="button" onClick={() => show(n.id)} className="flex max-w-full items-center gap-2 rounded-full bg-raised px-3.5 py-1.5 text-left text-sm font-medium hover:bg-line"><Icon className="size-4 shrink-0 text-soft" aria-hidden /><span className="min-w-0 truncate">{n.name}</span></button>; })}</div> : <p className="text-soft">{none}</p>;
  const about = data.scan ? `What was on this computer at the scan of ${data.scan}. Run “thrianta scan” to look again.` : "Run “thrianta scan” to find the agents, servers and keys on this computer.";
  if (!open) return <><Heading title="Agents and access" about={about} /><section className="surface rounded-3xl"><Empty>Nothing was found.</Empty></section></>;

  const did = data.actions.filter((a) => a.agent === open.name), problems = problemsOf(data, open), urgent = problems.some((p) => p.urgent), near = next(open);
  return (
    <>
      <Heading title="Agents and access" about={about} />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_23rem]">
        <section aria-label="Who can use what" className="surface relative h-[26rem] overflow-hidden rounded-3xl sm:h-[34rem] xl:h-auto xl:min-h-[36rem]">
          <div className="pointer-events-none absolute top-5 left-6 z-10 max-w-72"><h2 className="text-lg font-semibold tracking-tight">Who can use what</h2><p className="text-sm text-soft max-sm:hidden">An arc is a connection that the scan found. Click a part to follow it.</p></div>
          <Suspense fallback={<p className="grid size-full place-items-center text-soft">Building the picture</p>}><Reach data={data} nodes={nodes} actions={data.actions} chosen={open.id} onPick={show} /></Suspense>
        </section>
        <aside id="detail" aria-label="Details" aria-live="polite" className="surface flex min-w-0 scroll-mt-5 flex-col gap-6 rounded-3xl p-6">
          <header>
            <div className="flex items-start justify-between gap-3"><h2 className="min-w-0 text-xl font-semibold tracking-tight break-words">{open.name}</h2><span className={"rounded-full px-2.5 py-0.5 text-sm font-medium whitespace-nowrap " + (open.on ? "bg-good-wash text-good" : "bg-raised text-soft")}>{status(open)}</span></div>
            <p className="text-sm text-soft">{open.kind}</p>
          </header>
          {problems.length > 0 && <button type="button" onClick={() => go("problems", { open: problems[0].title })} className={"flex items-center gap-3 rounded-2xl px-4 py-3 text-left " + (urgent ? "bg-failed-wash text-failed-text" : "bg-asked-wash text-asked-text")}><TriangleAlert className="size-5 shrink-0" aria-hidden /><span className="min-w-0 flex-1 font-semibold">{count(problems.length, "thing")} to check</span><ChevronRight className="size-4 shrink-0" aria-hidden /></button>}
          <section><h3 className="mb-2 font-semibold">{open.column === 0 ? "What it can use" : "Connected with"}</h3><Names list={near} none="Thrianta found no connection." /></section>
          {open.facts.some(([k]) => k !== "Used by") && <Facts list={open.facts.filter(([k]) => k !== "Used by")} />}
          {did.length > 0 && <Dial list={did} onPick={(s) => go("activity", { agent: open.name, range: "all", status: s })} />}
          {did.length > 0 && <div className="mt-auto"><Button main onClick={() => go("activity", { agent: open.name, range: "all" })}>Show its actions<ArrowUpRight className="size-4" aria-hidden /></Button></div>}
        </aside>
      </div>
      <div role="group" aria-label="Which ones" className="surface mt-5 mb-5 inline-flex max-w-full gap-1 overflow-x-auto rounded-full p-1">
        {groups.map(([g, name]) => <button key={g} type="button" aria-pressed={group === g} onClick={() => go(undefined, { show: g === "all" ? "" : g }, true)} className={"flex h-9 items-center gap-2 rounded-full px-4 text-sm font-medium whitespace-nowrap " + (group === g ? "bg-text text-panel" : "text-soft hover:text-text")}>{name}<span className={"min-w-6 rounded-full px-1.5 text-center leading-5 " + (group === g ? "bg-panel/20" : "bg-raised")}>{number(data.nodes.filter((n) => g === "all" || String(n.column) === g).length)}</span></button>)}
      </div>
      <section aria-label="List" className="surface overflow-hidden rounded-3xl *:first:border-t-0">
        {list.map((n) => { const Icon = icons[n.kind] ?? Plug, l = next(n), p = problemsOf(data, n), place = n.facts.find(([k]) => k === "Runs" || k === "Kept in" || k === "Found")?.[1]; return (
          <button key={n.id} type="button" aria-current={n === open || undefined} onClick={() => { show(n.id); document.getElementById("detail")?.scrollIntoView({ block: "nearest" }); }} className={"grid w-full grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 border-t border-line px-6 py-3 text-left hover:bg-raised lg:grid-cols-[auto_minmax(0,2fr)_minmax(0,3fr)_minmax(0,2fr)_auto] " + (n === open ? "bg-raised" : "")}>
            <span className={"grid size-10 place-items-center rounded-full " + (p.some((x) => x.urgent) ? "bg-failed-wash text-failed-text" : p.length ? "bg-asked-wash text-asked-text" : n.on ? "bg-good-wash text-good" : "bg-raised text-soft")}><Icon className="size-[18px]" aria-hidden /></span>
            <span className="min-w-0"><span className="block font-medium break-words">{n.name}</span><span className="text-sm text-soft">{n.kind}, {status(n).toLowerCase()}{p.length > 0 && `, ${number(p.length)} to check`}</span></span>
            <span className="truncate font-mono text-sm text-soft max-lg:hidden">{place}</span>
            <span className="truncate text-sm max-lg:hidden">{l.length ? <><span className="text-soft">{n.column ? "With " : "Can use "}</span>{l.map((x) => x.name).join(", ")}</> : <span className="text-soft">No connection found</span>}</span>
            <ChevronRight className="size-4 text-soft" aria-hidden />
          </button>); })}
        {!list.length && <Empty>Nothing was found.</Empty>}
      </section>
    </>
  );
}
