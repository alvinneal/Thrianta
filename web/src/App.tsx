import { Activity, Bot, EyeOff, GitCompareArrows, LayoutDashboard, Moon, NotebookText, OctagonX, Play, Search, Sun, TriangleAlert, Wrench } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { type Data, setPaused, time, useAddress, useData } from "./data";
import { Disturbance } from "./Disturbance";
import { MemoryPage, ToolsPage } from "./control";
import { ActivityPage, AgentsPage, ChangesPage, CoveragePage, OverviewPage, ProblemsPage } from "./pages";
import { Button, Select } from "./ui";

const pages = {
  overview: ["Overview", LayoutDashboard], problems: ["Problems", TriangleAlert], activity: ["Activity", Activity],
  agents: ["Agents and access", Bot], tools: ["Tools", Wrench], memory: ["Memory", NotebookText], changes: ["Changes", GitCompareArrows], coverage: ["Not checked", EyeOff],
} as const;
const ranges: [string, string][] = [["1h", "Last hour"], ["24h", "Last 24 hours"], ["", "Last 7 days"], ["all", "All time"]];
const seconds: Record<string, number> = { "1h": 3600, "24h": 86400, "": 604800 };

function Rabbit() {
  return <svg viewBox="0 0 24 24" aria-hidden className="size-6 fill-[#e8590c]"><path d="M8.2 13.2C5.6 9.6 4.6 5 6 2.6c2.4.6 4.4 4.4 5 8.6h2c.6-4.2 2.6-8 5-8.6 1.4 2.4.4 7-2.2 10.6a5.8 5.8 0 1 1-7.6 0Z" /></svg>;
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
        className={"inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm font-medium whitespace-nowrap disabled:opacity-60 " + (paused ? "border-line bg-panel hover:bg-raised" : "border-failed text-failed-text hover:bg-failed-wash")}>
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
  const props = { data, actions, from, to, params, go, onZoom: (a: number, b: number) => go(undefined, { from: String(Math.round(a)), to: String(Math.round(b)) }) };
  const timed = at === "overview" || at === "activity";
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[15rem_minmax(0,1fr)]">
      <nav aria-label="Pages" className="flex items-center gap-1 overflow-x-auto border-line bg-panel p-3 max-lg:border-b lg:sticky lg:top-0 lg:h-dvh lg:flex-col lg:items-stretch lg:border-r">
        <a href="#/start" className="flex items-center gap-2.5 rounded-md px-3 py-2 text-lg font-semibold tracking-tight lg:mb-4"><Rabbit /><span className="max-sm:sr-only">Thrianta</span></a>
        {Object.entries(pages).map(([id, [name, Icon]]) => (
          <button key={id} type="button" onClick={() => go(id)} aria-current={at === id ? "page" : undefined}
            className={"flex h-10 items-center gap-3 rounded-md px-3 text-left font-medium whitespace-nowrap " + (at === id ? "bg-raised text-text" : "text-soft hover:bg-raised hover:text-text")}>
            <Icon className="size-[18px] shrink-0" aria-hidden />{name}
            {id === "problems" && data.problems.length > 0 && <span className="ml-auto rounded bg-asked-wash px-1.5 text-sm text-asked-text">{data.problems.length}</span>}
          </button>
        ))}
        <button type="button" onClick={flip} className="flex h-10 items-center gap-3 rounded-md px-3 font-medium whitespace-nowrap text-soft hover:bg-raised hover:text-text lg:mt-auto">
          {theme === "dark" ? <Sun className="size-[18px]" aria-hidden /> : <Moon className="size-[18px]" aria-hidden />}{theme === "dark" ? "Light mode" : "Dark mode"}
        </button>
      </nav>
      <div className="min-w-0">
        <header className="sticky top-0 z-10 flex min-h-16 flex-wrap items-center gap-2.5 border-b border-line bg-page px-5 py-3 lg:px-8">
          <label className="relative min-w-52 flex-1 sm:max-w-sm">
            <Search className="pointer-events-none absolute top-2.5 left-3 size-4 text-soft" aria-hidden />
            <input type="search" aria-label="Search actions" placeholder="Search actions" value={params.q ?? ""}
              onChange={(e) => go(at === "activity" ? undefined : "activity", { q: e.target.value }, at === "activity")} autoFocus={at === "activity" && !!params.q}
              className="h-9 w-full rounded-md border border-line bg-panel pr-3 pl-9 text-sm placeholder:text-soft" />
          </label>
          {timed && agents.length > 1 && <Select label="Agent" value={agent} onChange={(v) => go(undefined, { agent: v })} options={[["", "All agents"], ...agents.map((a): [string, string] => [a, a])]} />}
          {timed && (zoom
            ? <Button onClick={() => go(undefined, { from: "", to: "" })} label="Remove the chosen time">{time(from)} to {time(to)}<span aria-hidden>×</span></Button>
            : <Select label="Time" value={range} onChange={(v) => go(undefined, { range: v })} options={ranges} />)}
          <p className={"ml-auto text-sm " + (off ? "font-medium text-failed-text" : "text-soft")} role="status">{off || "Live"}</p>
          <Stop paused={!!data.paused} />
        </header>
        {data.paused && <p role="status" className="border-b border-failed bg-failed-wash px-5 py-3 font-medium text-failed-text lg:px-8">All agents are stopped since {data.paused}. Thrianta refuses every new action.</p>}
        <main className="mx-auto max-w-[90rem] px-5 py-7 lg:px-8">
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
