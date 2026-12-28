import { Activity, Bot, EyeOff, GitCompareArrows, LayoutDashboard, Moon, NotebookText, OctagonX, Play, Search, Sun, TriangleAlert, Wrench } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { type Data, number, setPaused, time, useAddress, useData } from "./data";
import { Disturbance } from "./Disturbance";
import { MemoryPage, ToolsPage } from "./control";
import { ActivityPage } from "./activity";
import { AgentsPage } from "./agents";
import { ChangesPage, CoveragePage } from "./pages";
import { ProblemsPage } from "./problems";
import { OverviewPage } from "./overview";
import { Button, Select } from "./ui";

const pages = {
  overview: ["Overview", LayoutDashboard], problems: ["Problems", TriangleAlert], activity: ["Activity", Activity],
  agents: ["Agents", Bot], tools: ["Tools", Wrench], memory: ["Memory", NotebookText], changes: ["Changes", GitCompareArrows], coverage: ["Not checked", EyeOff],
} as const;
const ranges: [string, string][] = [["1h", "Last hour"], ["24h", "Last 24 hours"], ["", "Last 7 days"], ["all", "All time"]];
const seconds: Record<string, number> = { "1h": 3600, "24h": 86400, "": 604800 };

function Rabbit() {
  return <svg viewBox="0 0 24 24" aria-hidden className="size-7 fill-accent"><path d="M8.2 13.2C5.6 9.6 4.6 5 6 2.6c2.4.6 4.4 4.4 5 8.6h2c.6-4.2 2.6-8 5-8.6 1.4 2.4.4 7-2.2 10.6a5.8 5.8 0 1 1-7.6 0Z" /></svg>;
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return <main className="mx-auto max-w-xl px-6 py-28"><Rabbit /><h1 className="mt-5 text-2xl font-semibold tracking-tight">{title}</h1><div className="mt-2 text-soft">{children}</div></main>;
}

function useTheme() {
  const [theme, setTheme] = useState(() => localStorage.getItem("theme") ?? "dark");
  useEffect(() => { document.documentElement.dataset.theme = theme; }, [theme]);
  return [theme, () => { const t = theme === "dark" ? "light" : "dark"; localStorage.setItem("theme", t); setTheme(t); }] as const;
}

export function App() {
  const { data, problem, message } = useData();
  const [theme, flip] = useTheme();
  if (problem === "locked") return <Notice title="Open the dashboard from your terminal"><p>For your safety, each address works in one tab only. Run this again to get a new one:</p><p className="mt-3 font-mono text-text">thrianta dashboard</p></Notice>;
  if (!data) return problem ? <Notice title="Thrianta does not answer"><p>{message ?? "The program was stopped. Start it again with “thrianta dashboard”."}</p></Notice> : <Notice title="Loading"><p>Reading what is on this computer.</p></Notice>;
  return <Main data={data} off={problem ? message ?? "Not live: Thrianta was stopped" : ""} theme={theme} flip={flip} />;
}

function Stop({ paused }: { paused: boolean }) {
  const [wait, setWait] = useState(false), [error, setError] = useState("");
  useEffect(() => { setWait(false); setError(""); }, [paused]);
  const Icon = paused ? Play : OctagonX;
  return (
    <>
      {error && <p role="alert" className="order-last basis-full text-sm font-medium text-failed-text first-letter:uppercase">{error}</p>}
      <button type="button" disabled={wait} title={paused ? undefined : "Something looks suspicious? This refuses every new action of all agents."}
        onClick={async () => { setWait(true); const e = await setPaused(!paused); setError(e); if (e) setWait(false); }}
        className={"inline-flex h-10 items-center gap-2 rounded-full border px-4 text-sm font-medium whitespace-nowrap disabled:opacity-60 " + (paused ? "border-transparent bg-text text-panel hover:opacity-85" : "border-transparent bg-failed-wash text-failed-text hover:border-failed")}>
        <Icon className="size-4" aria-hidden />{paused ? "Let agents go on" : "Stop all agents"}
      </button>
    </>
  );
}

function Main({ data, off, theme, flip }: { data: Data; off: string; theme: string; flip: () => void }) {
  const { page, params, go } = useAddress();
  const newest = data.actions[0]?.t ?? data.made, oldest = data.actions[data.actions.length - 1]?.t ?? data.made - 3600;
  const range = params.range ?? "", agent = params.agent ?? "";
  const zoom = Number(params.from) > 0 && Number(params.to) > Number(params.from);
  const to = zoom ? Number(params.to) : Math.max(data.made, newest) + 1;
  const wanted = zoom ? Number(params.from) : range in seconds ? to - seconds[range] : oldest;
  const from = zoom ? wanted : Math.max(wanted, oldest - 60); // no empty time before the first action
  const actions = useMemo(() => data.actions.filter((a) => a.t >= from && a.t <= to && (!agent || a.agent === agent)), [data, from, to, agent]);
  const agents = useMemo(() => [...new Set(data.actions.map((a) => a.agent))].sort(), [data]);

  useEffect(() => { document.title = (page in pages ? pages[page as keyof typeof pages][0] + " | " : "") + "Thrianta"; }, [page]);
  if (page === "start") return <Disturbance data={data} onOpen={() => go("overview")} onProblem={(title) => go("problems", { open: title })} />;

  const at = page in pages ? (page as keyof typeof pages) : "overview";
  const controls = <>
    {agents.length > 1 && <Select label="Agent" value={agent} onChange={(v) => go(undefined, { agent: v })} options={[["", "All agents"], ...agents.map((a): [string, string] => [a, a])]} />}
    {zoom ? <Button onClick={() => go(undefined, { from: "", to: "" })} label="Remove the chosen time">{time(from)} to {time(to)}<span aria-hidden>×</span></Button>
      : <Select label="Time" value={range} onChange={(v) => go(undefined, { range: v })} options={ranges} />}
  </>;
  const props = { data, actions, from, to, params, go, controls, onZoom: (a: number, b: number) => go(undefined, { from: String(Math.round(a)), to: String(Math.round(b)) }) };
  const all = data.nodes.filter((x) => x.kind === "Agent"), chips: [string, string, () => void][] = [
    ["Agents running", `${all.filter((x) => x.on).length} of ${all.length}`, () => go("agents")],
    ["Actions", number(actions.length), () => go("activity")],
    ["Stepped in", number(actions.filter((a) => a.marked).length), () => go("activity", { status: "asked" })],
  ];
  return (
    <div className="min-h-dvh lg:pl-28">
      <nav aria-label="Pages" className="surface z-20 flex gap-1 rounded-3xl p-2 max-lg:m-3 max-lg:overflow-x-auto lg:fixed lg:inset-y-4 lg:left-4 lg:w-20 lg:flex-col lg:overflow-y-auto">
        <a href="#/start" title="Back to the picture at the start" className="grid h-14 shrink-0 place-items-center px-3"><Rabbit /><span className="sr-only">Thrianta</span></a>
        {Object.entries(pages).map(([id, [name, Icon]]) => (
          <button key={id} type="button" onClick={() => go(id)} aria-current={at === id ? "page" : undefined}
            className={"group relative flex shrink-0 flex-col items-center gap-1 rounded-2xl px-1 py-1.5 text-xs font-medium whitespace-nowrap max-lg:min-w-16 " + (at === id ? "text-text" : "text-soft hover:text-text")}>
            <span className={"relative grid size-10 place-items-center rounded-full transition-colors " + (at === id ? "bg-text text-panel" : "bg-raised group-hover:bg-line")}><Icon className="size-[18px]" aria-hidden />
              {id === "problems" && data.problems.length > 0 && <span className="absolute -top-1 -right-2 min-w-5 rounded-full bg-accent px-1.5 text-center text-xs leading-5 font-semibold text-[#1a0d06]">{data.problems.length}</span>}</span>
            {name}
          </button>
        ))}
        <button type="button" onClick={flip} className="group flex shrink-0 flex-col items-center gap-1 rounded-2xl px-1 py-1.5 text-xs font-medium text-soft hover:text-text max-lg:min-w-16 lg:mt-auto">
          <span className="grid size-10 place-items-center rounded-full bg-raised group-hover:bg-line">{theme === "dark" ? <Sun className="size-[18px]" aria-hidden /> : <Moon className="size-[18px]" aria-hidden />}</span>{theme === "dark" ? "Light" : "Dark"}
        </button>
      </nav>
      <div className="min-w-0">
        <header className="mx-auto flex max-w-[100rem] flex-wrap items-center gap-2.5 px-4 pt-4 lg:pt-5 lg:pr-8">
          {chips.map(([name, value, open]) => <button key={name} type="button" onClick={open} className="surface h-10 rounded-full px-4 text-sm whitespace-nowrap text-soft hover:text-text max-sm:hidden">{name} <span className="ml-1 font-semibold text-text">{value}</span></button>)}
          <label className="relative ml-auto min-w-44 flex-1 sm:max-w-72">
            <Search className="pointer-events-none absolute top-3 left-4 size-4 text-soft" aria-hidden />
            <input type="search" aria-label="Search actions" placeholder="Search actions" value={params.q ?? ""}
              onChange={(e) => go(at === "activity" ? undefined : "activity", { q: e.target.value }, at === "activity")} autoFocus={at === "activity" && !!params.q}
              className="surface h-10 w-full rounded-full pr-4 pl-10 text-sm placeholder:text-soft" />
          </label>
          <Stop paused={!!data.paused} />
          <p className={"text-sm " + (off ? "basis-full font-medium text-failed-text" : "sr-only")} role="status">{off || "Live"}</p>
        </header>
        {data.paused && <p role="status" className="mx-4 mt-4 rounded-2xl bg-failed-wash px-5 py-3 font-medium text-failed-text lg:mr-8">All agents are stopped since {data.paused}. Thrianta refuses every new action.</p>}
        <main className="mx-auto max-w-[100rem] px-4 pt-8 pb-10 lg:pr-8">
          {at === "overview" && <OverviewPage {...props} />}
          {at === "problems" && <ProblemsPage {...props} />}
          {at === "activity" && <ActivityPage {...props} />}
          {at === "agents" && <AgentsPage {...props} />}
          {at === "tools" && <ToolsPage {...props} />}
          {at === "memory" && <MemoryPage {...props} />}
          {at === "changes" && <ChangesPage {...props} />}
          {at === "coverage" && <CoveragePage {...props} />}
        </main>
      </div>
    </div>
  );
}
