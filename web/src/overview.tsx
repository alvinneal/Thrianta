import { ArrowUpRight, ChevronRight, TriangleAlert } from "lucide-react";
import { lazy, Suspense, useMemo } from "react";
import { Legend, Ranking, Timeline } from "./charts";
import { type Action, type Status, count, number, statusOf, statuses, time, top } from "./data";
import { gate, onBoard, problemsOf, work } from "./machine-data";
import type { Props } from "./pages";
import { ProblemRow } from "./problems";
import { Button, Empty, Facts, Heading, Panel, Swatch } from "./ui";

const Machine = lazy(() => import("./Machine")); // 3D is large, so it comes after the page

const kinds: Status[] = ["normal", "asked", "failed", "stopped"];

// What became of the actions, as a dial. The parts are buttons beside it.
function Dial({ list, onPick }: { list: Action[]; onPick: (s: Status) => void }) {
  const n = kinds.map((k) => list.filter((a) => statusOf(a) === k).length), r = 52, ticks = 60;
  const ends = n.map((_, i) => n.slice(0, i + 1).reduce((a, b) => a + b, 0) / Math.max(1, list.length));
  const kindAt = (f: number) => kinds[ends.findIndex((e) => f < e)] ?? "stopped";
  return (
    <div className="flex items-center gap-5">
      <svg viewBox="0 0 132 132" className="size-32 shrink-0" role="img" aria-label={kinds.map((k, i) => `${statuses[k].name}: ${n[i]}`).join(", ")}>
        {Array.from({ length: ticks }, (_, i) => { const w = (i / ticks) * 2 * Math.PI - Math.PI / 2, c = Math.cos(w), s = Math.sin(w); return <line key={i} x1={66 + c * r} y1={66 + s * r} x2={66 + c * (r + 11)} y2={66 + s * (r + 11)} strokeWidth={3.4} strokeLinecap="round" stroke={list.length ? statuses[kindAt((i + 0.5) / ticks)].color : "var(--line)"} />; })}
        <text x={66} y={68} textAnchor="middle" className="fill-text text-[26px] font-semibold tracking-tight">{number(list.length)}</text>
        <text x={66} y={85} textAnchor="middle" className="fill-soft text-[12px]">actions</text>
      </svg>
      <ul className="min-w-0 flex-1">{kinds.map((k, i) => (
        <li key={k}><button type="button" onClick={() => onPick(k)} title={statuses[k].about} className="-mx-2 flex w-[calc(100%+1rem)] items-center gap-2 rounded-lg px-2 py-1 text-left text-sm hover:bg-raised"><Swatch status={k} /><span className="min-w-0 flex-1">{statuses[k].name}</span><span className="font-semibold">{number(n[i])}</span></button></li>))}
      </ul>
    </div>
  );
}

function Detail({ data, actions, params, go, chosen }: Props & { chosen: string }) {
  const node = data.nodes.find((n) => n.id === chosen), lane = !node;
  const list = actions.filter((a) => (lane ? chosen === gate || a.lane === chosen : a.agent === node.name));
  const asked = list.filter((a) => a.marked).slice(0, 3);
  const problems = node ? problemsOf(data, node) : chosen === gate ? data.problems : [];
  const urgent = problems.filter((p) => p.urgent).length;
  const show = (more: object = {}) => go("activity", { ...(chosen === gate ? {} : lane ? { kind: chosen } : { agent: node.name }), ...more });
  const users = node ? data.links.filter(([, to]) => to === node.id).map(([from]) => data.nodes.find((n) => n.id === from)?.name).filter(Boolean).join(", ") : "";
  const watched = !node || list.length > 0 || node.name === "Claude Code" || node.name === "GitHub Copilot CLI";
  return (
    <aside aria-label="Details" aria-live="polite" className="surface flex min-w-0 flex-col gap-5 rounded-3xl p-6">
      <header>
        <div className="flex items-start justify-between gap-3"><h2 className="min-w-0 text-xl font-semibold tracking-tight break-words">{node?.name ?? chosen}</h2>
          {node && <span className={"rounded-full px-2.5 py-0.5 text-sm font-medium whitespace-nowrap " + (node.on ? "bg-good-wash text-good" : "bg-raised text-soft")}>{node.on ? "Running" : node.status[0].toUpperCase() + node.status.slice(1)}</span>}</div>
        <p className="text-sm text-soft">{node ? node.kind : chosen === gate ? "Looks at each action before it runs, and asks you if it is risky" : "By all agents"}{params.range === "all" ? ", all time" : ""}</p>
      </header>
      {node && node.column > 0 ? <Facts list={node.facts.some(([k]) => k === "Used by") ? node.facts : [["Used by", users], ...node.facts]} /> : list.length ? <Dial list={list} onPick={(s) => show({ status: s })} /> : <p className="rounded-2xl bg-raised px-4 py-3 text-sm text-soft">{watched ? "Thrianta saw nothing of this in the chosen time." : "Thrianta knows that this program is here, but does not see what it does. It watches Claude Code and GitHub Copilot CLI."}</p>}
      {problems.length > 0 && (
        <button type="button" onClick={() => go("problems", { open: problems[0].title })} className={"flex items-center gap-3 rounded-2xl px-4 py-3 text-left " + (urgent ? "bg-failed-wash text-failed-text" : "bg-asked-wash text-asked-text")}>
          <TriangleAlert className="size-5 shrink-0" aria-hidden /><span className="min-w-0 flex-1"><span className="font-semibold">{count(problems.length, "thing")} to check</span>{urgent > 0 && `, ${number(urgent)} of them now`}</span><ChevronRight className="size-4 shrink-0" aria-hidden />
        </button>)}
      {lane && chosen !== gate && list.length > 0 && <section><h3 className="mb-1 font-semibold">{chosen === "Commands" ? "Most used programs" : "Most used folders"}</h3><Ranking max={4} list={top(list, (a) => (chosen === "Commands" ? a.programs : a.folder ? [a.folder] : []))} onPick={(v) => show(chosen === "Commands" ? { program: v } : { folder: v })} empty="Not known." /></section>}
      {(!lane || chosen === gate) && asked.length > 0 && <section><h3 className="mb-1 font-semibold">Thrianta stepped in last at</h3><ul>{asked.map((a) => (
        <li key={a.id}><button type="button" onClick={() => show({ action: String(a.id) })} className="-mx-2 block w-[calc(100%+1rem)] rounded-lg px-2 py-1.5 text-left text-sm hover:bg-raised"><span className="flex gap-3"><span className="min-w-0 flex-1 truncate font-medium first-letter:uppercase">{a.why[0] ?? a.did}</span><span className="text-soft">{time(a.t)}</span></span></button></li>))}</ul></section>}
      <div className="mt-auto flex flex-wrap gap-2.5">
        {list.length > 0 && <Button main onClick={() => show()}>Show the actions<ArrowUpRight className="size-4" aria-hidden /></Button>}
        {node && <Button onClick={() => go("agents", { open: node.id })}>{node.column ? "All details" : "What it can reach"}</Button>}
      </div>
    </aside>
  );
}

export function OverviewPage(props: Props) {
  const { data, actions, from, to, params, go, onZoom, controls } = props;
  const urgent = data.problems.filter((p) => p.urgent).length, n = data.problems.length;
  const title = urgent ? count(urgent, "thing needs", "things need") + " your attention now" : n ? "Nothing urgent, " + count(n, "thing") + " to check" : "Nothing to check";
  const first = useMemo(() => onBoard(data, actions)[0]?.id ?? work[0], [data, actions]);
  const chosen = params.on && (params.on === gate || work.includes(params.on) || data.nodes.some((x) => x.id === params.on)) ? params.on : first;
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-x-8"><Heading title={title} about={urgent ? "An agent may have done something harmful, or somebody may have tried to hide it." : n ? "Make sure that you expected each of them." : "That holds for what Thrianta can see. “Not checked” lists what it cannot."} /><div className="mb-6 flex flex-wrap gap-2.5">{controls}</div></div>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_23rem]">
        <section aria-label="Your computer" className="surface relative h-[30rem] overflow-hidden rounded-3xl xl:h-auto xl:min-h-[36rem]">
          <div className="pointer-events-none absolute top-5 left-6 z-10 max-w-[17rem]"><h2 className="text-lg font-semibold tracking-tight">Your computer</h2><p className="text-sm text-soft max-sm:hidden">Agents in front, what they did behind them. Point at a part to see more.</p></div>
          <Suspense fallback={<p className="grid size-full place-items-center text-soft">Building the picture</p>}><Machine data={data} actions={actions} from={from} to={to} chosen={chosen} onPick={(id) => go(undefined, { on: id }, true)} /></Suspense>
        </section>
        <Detail {...props} chosen={chosen} />
        <div className="grid min-w-0 gap-5 xl:col-span-2 xl:grid-cols-2">
          <Panel title="Over time" about="Drag across the chart to zoom in." side={<Legend list={actions} onPick={(s) => go("activity", { status: s })} />}>
            {actions.length ? <Timeline list={actions} from={from} to={to} onZoom={onZoom} /> : <Empty>{data.actions.length ? "No actions in this time. Choose a longer time above." : "No agent is recorded yet. Run “thrianta hook --settings” and follow the steps."}</Empty>}
          </Panel>
          <Panel flush title="What to check first" about="The most serious ones are at the top." side={n > 4 && <Button onClick={() => go("problems")}>Show all {n}</Button>}>
            {n ? data.problems.slice(0, 4).map((p) => <ProblemRow key={p.title} p={p} onClick={() => go("problems", { open: p.title })} />) : <Empty>Nothing to check.</Empty>}
          </Panel>
        </div>
      </div>
    </>
  );
}
