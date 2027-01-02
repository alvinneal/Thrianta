import { Activity, Bot, EyeOff, GitCompareArrows, LayoutDashboard, NotebookText, Search, TriangleAlert, Wrench } from "lucide-react";
import { type ReactNode, useEffect } from "react";
import { type Data, number, useAddress, useData } from "./data";
import { Disturbance } from "./Disturbance";
import { MemoryPage, ToolsPage } from "./control";
import { ActivityPage } from "./activity";
import { AgentsPage } from "./agents";
import { ChangesPage, CoveragePage } from "./pages";
import { ProblemsPage } from "./problems";
import { OverviewPage } from "./overview";
import { Stop, useProps } from "./shared";

const pages = {
  overview: ["Overview", LayoutDashboard], problems: ["Problems", TriangleAlert], activity: ["Activity", Activity],
  agents: ["Agents", Bot], tools: ["Tools", Wrench], memory: ["Memory", NotebookText], changes: ["Changes", GitCompareArrows], coverage: ["Not checked", EyeOff],
} as const;

function Rabbit() {
  return <svg viewBox="0 0 24 24" aria-hidden className="size-7 fill-accent"><path d="M8.2 13.2C5.6 9.6 4.6 5 6 2.6c2.4.6 4.4 4.4 5 8.6h2c.6-4.2 2.6-8 5-8.6 1.4 2.4.4 7-2.2 10.6a5.8 5.8 0 1 1-7.6 0Z" /></svg>;
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return <main className="mx-auto max-w-xl px-6 py-28"><Rabbit /><h1 className="mt-5 text-2xl font-semibold tracking-tight">{title}</h1><div className="mt-2 text-soft">{children}</div></main>;
}

export function App() {
  const { data, problem, message } = useData();
  if (problem === "locked") return <Notice title="Open the dashboard from your terminal"><p>For your safety, each address works in one tab only. Run this again to get a new one:</p><p className="mt-3 font-mono text-text">thrianta dashboard</p></Notice>;
  if (!data) return problem ? <Notice title="Thrianta does not answer"><p>{message ?? "The program was stopped. Start it again with “thrianta dashboard”."}</p></Notice> : <Notice title="Loading"><p>Reading what is on this computer.</p></Notice>;
  return <Main data={data} off={problem ? message ?? "Not live: Thrianta was stopped" : ""} />;
}

function Main({ data, off }: { data: Data; off: string }) {
  const { page, params, go } = useAddress();
  const props = useProps(data, params, go), { actions } = props;

  useEffect(() => { document.title = (page in pages ? pages[page as keyof typeof pages][0] + " | " : "") + "Thrianta"; }, [page]);
  if (page === "start") return <Disturbance data={data} onOpen={() => go("overview")} onProblem={(title) => go("problems", { open: title })} />;

  const at = page in pages ? (page as keyof typeof pages) : "overview";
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
