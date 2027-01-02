import { Activity, Bot, CircleHelp, FileText, GitCompareArrows, House, type LucideIcon, MonitorCog, Radar, ScrollText, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { type ReactNode, useEffect } from "react";
import { ActivityPage } from "../src/activity";
import { AgentsPage } from "../src/agents";
import { MemoryPage, ToolsPage } from "../src/control";
import { type Data, useAddress, useData } from "../src/data";
import { ChangesPage, CoveragePage } from "../src/pages";
import { Plate, Way } from "../src/parts";
import { ProblemsPage } from "../src/problems";
import { Stop, useProps } from "../src/shared";
import { Badge, Button, Code, Heading, Panel } from "../src/ui";
import { Answers } from "./answers";
import { kinds } from "./island";
import { type Backend, type Question, type Screen, type Server, clock, readServers, result, useNow, useServers, useView } from "./link";
import { LivePage } from "./live";
import { LogPage } from "./log";
import { Rabbit } from "./rabbit";
import { ReviewPage } from "./review";
import { Recent, SystemPage } from "./screens";
import { ServersPage } from "./servers";

// The pages of the dashboard have their old names, because they link to each other.
const screens: [name: string, icon: LucideIcon, pages: Record<string, string>][] = [
  ["Home", House, { home: "Home" }], ["Live", Activity, { live: "Live" }], ["Question", CircleHelp, { question: "Question" }], ["Review", GitCompareArrows, { review: "Review" }],
  ["Discover", Radar, { agents: "Agents and access", servers: "Servers", changes: "Changes" }], ["Evidence", ScrollText, { activity: "Actions", problems: "Problems", log: "Logs" }],
  ["Policies", SlidersHorizontal, { tools: "Tools", memory: "Memory" }], ["System", MonitorCog, { system: "Protection", coverage: "Not checked" }],
];

export function Window({ backend }: { backend: Backend }) {
  const { questions, ready, runs, log } = useView(), { found, error } = useServers(), bad = (found?.servers ?? []).filter((s) => s.state === "malware");
  // The same version with other files: not an update, so somebody or something changed them.
  // Only for extensions: in a server the user works on, that is normal.
  const edited = (found?.servers ?? []).filter((s) => s.extension && s.state === "changed" && s.changes.some((c) => c.startsWith("WARNING: the files changed, but not the version")));
  useEffect(() => { const read = () => void readServers(backend), timer = setInterval(read, 3_600_000); read(); return () => clearInterval(timer); }, [backend]);
  const waits: Record<string, number> = { Question: questions.length, Review: ready.length, Discover: bad.length + edited.length, Evidence: Number(log?.state === "changed") }, { data, problem, message } = useData(), address = useAddress(), { go } = address;
  const [name, , pages] = screens.find(([, , p]) => address.page in p) ?? screens[0], page = address.page in pages ? address.page : "home";
  // Only the sandbox fills these two. Without it, or before it has something, they are not in the way.
  const empty: Record<string, boolean> = { Live: !runs.length, Review: !ready.length };
  const off = problem && (message ?? "Thrianta does not answer.");
  return (
    <div className="grid h-full grid-cols-[6rem_minmax(0,1fr)]">
      <nav aria-label="Screens" className="flex flex-col items-center gap-3 overflow-y-auto border-r border-line bg-panel-2 py-4">
        <Rabbit className="mb-1 size-7 shrink-0" />
        {screens.filter(([s]) => s === name || !empty[s]).map(([s, Icon, p]) => (
          <button key={s} type="button" onClick={() => go(Object.keys(p)[0])} aria-current={s === name ? "page" : undefined} className={"relative grid w-20 justify-items-center gap-1 rounded-xl text-xs font-medium hover:text-text " + (s === name ? "text-text" : "text-soft")}>
            <span className={"grid size-9 place-items-center rounded-full " + (s === name ? "bg-text text-panel" : "bg-raised")}><Icon className="size-[18px]" aria-hidden /></span>{s}
            {waits[s] > 0 && <span className="absolute -top-1 right-3 min-w-5 rounded-full bg-accent text-center font-bold text-page">{waits[s]}</span>}
          </button>
        ))}
      </nav>
      <main key={page} className="overflow-auto p-7">
        {off && <p role="alert" className="mb-5 rounded-2xl bg-failed-wash px-5 py-3 font-medium text-failed-text">{off} {data ? "What is below may be old." : "Questions still come up here."}</p>}
        {data?.paused && <p role="status" className="mb-5 rounded-2xl bg-failed-wash px-5 py-3 font-medium text-failed-text">All agents are stopped since {data.paused}. Thrianta refuses every new action.</p>}
        {Object.keys(pages).length > 1 && <div role="group" aria-label={name} className="surface mb-6 inline-flex gap-1 rounded-full p-1">
          {Object.entries(pages).map(([id, title]) => <button key={id} type="button" aria-pressed={id === page} onClick={() => go(id)} className={"h-9 rounded-full px-4 text-sm font-medium whitespace-nowrap " + (id === page ? "bg-text text-panel" : "text-soft hover:text-text")}>{title}{id === "problems" && !!data?.problems.length && ` (${data.problems.length})`}{id === "servers" && bad.length + edited.length > 0 && ` (${bad.length + edited.length})`}</button>)}
        </div>}
        {page === "question" ? <Asked backend={backend} /> : page === "review" ? <ReviewPage backend={backend} /> : page === "live" ? <LivePage backend={backend} go={go} /> : page === "log" ? <LogPage data={data} backend={backend} />
          : page === "home" ? <><Home go={go} bad={bad} edited={edited} error={off ? "" : error} side={data && <Stop paused={!!data.paused} />} />{data && <Pages page={page} data={data} address={address} backend={backend} />}</>
          : data ? <Pages page={page} data={data} address={address} backend={backend} /> : !off && <p className="text-soft">Reading what is on this computer.</p>}
      </main>
    </div>
  );
}

function Pages({ page, data, address: { params, go }, backend }: { backend: Backend; page: string; data: Data; address: ReturnType<typeof useAddress> }) {
  const props = useProps(data, params, go);
  switch (page) {
    case "home": return <Recent {...props} />;
    case "agents": return <AgentsPage {...props} />;
    case "servers": return <ServersPage {...props} backend={backend} />;
    case "changes": return <ChangesPage {...props} />;
    case "activity": return <ActivityPage {...props} />;
    case "problems": return <ProblemsPage {...props} />;
    case "tools": return <ToolsPage {...props} />;
    case "memory": return <MemoryPage {...props} />;
    case "coverage": return <CoveragePage {...props} />;
    default: return <SystemPage data={data} backend={backend} />;
  }
}

function Home({ go, bad, edited, error, side }: { go: ReturnType<typeof useAddress>["go"]; bad: Server[]; edited: Server[]; error: string; side: ReactNode }) {
  const { task, questions: [q], ready, runs, log } = useView(), now = useNow(), working = runs.filter((r) => !r.ended);
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4"><Heading title="Home" about="What your agents do, and what waits for you." />{side}</div>
      {bad.length > 0 ? <Warning title={bad.length > 1 ? `Known malware in ${bad.length} servers of your agents` : `Known malware in the server ${bad[0].name}`} onLook={() => go("servers", { open: bad[0].id })}>{bad.every((s) => s.guarded) ? "Thrianta does not start it." : "Remove it from the settings of your agents, and replace the keys and passwords that it could read."}</Warning>
        : error && <Warning title="Your servers could not be checked for malware" onLook={() => go("servers")}>{error}</Warning>}
      {edited.length > 0 && <Warning title={edited.length > 1 ? `The files of ${edited.length} servers changed` : `The files of the server ${edited[0].name} changed`} onLook={() => go("servers", { open: edited[0].id })}>Their version is still the one you approved, so this was no update. If you did not change them, install it again.</Warning>}
      {log?.state === "changed" && <Warning title="The log of the sandbox was changed" onLook={() => go("log")}>Do not apply its changes before you know why.</Warning>}
      {ready.length > 0 && <div className="mb-4 flex items-center gap-4 rounded-2xl bg-good-wash px-4 py-3 text-good"><p className="min-w-0 flex-1"><strong className="block font-semibold">An agent has ended and left changes</strong><span className="text-sm">They are not in {ready[0].project} until you apply them.</span></p><Button main onClick={() => go("review")}>Review</Button></div>}
      {working.length > 0 && <div className="surface mb-4 flex items-center gap-4 rounded-2xl px-4 py-3"><p className="min-w-0 flex-1"><strong className="block font-semibold">{working.length > 1 ? `${working.length} agents work in the sandbox` : working[0].paused ? `${working[0].agent} is paused` : `${working[0].agent} works in the sandbox`}</strong><span className="text-sm text-soft">On a copy of {working[0].project}. See what it says, and what it really does.</span></p><Button onClick={() => go("live")}>Watch</Button></div>}
      {!task ? q ? <Waits q={q} go={go} /> : <p className="surface rounded-2xl px-6 py-3 text-sm text-soft"><strong className="mr-2 font-semibold text-text">No open questions</strong>When Thrianta has one, it is here and in the island.</p> : (
        <Panel title={task.text} side={<div className="flex items-center gap-3"><Badge status={q ? "asked" : task.flagged ? "failed" : "normal"}>{q ? "Waiting for you" : { running: "Running", paused: "Paused", ready: "Ready to review" }[task.status]}</Badge>{task.status === "running" && <span className="text-sm text-soft">{clock(now - task.since)}</span>}</div>}>
          <div className="mb-4"><Way><Plate icon={Bot} name={task.agent} about="works on a copy" /><Plate icon={ShieldCheck} look="text-accent" name="Thrianta" about={`${task.allowed} things allowed`} /><Plate icon={FileText} name={task.project} about="unchanged until you apply" /></Way></div>
          {q ? (
            <Waits q={q} go={go} />
          ) : <p className="text-sm text-soft">{result(task)}</p>}
        </Panel>
      )}
    </>
  );
}

// Names and errors can be long, and the button has to stay in sight.
const Warning = ({ title, children, onLook }: { title: string; children: ReactNode; onLook: () => void }) => <div role="alert" className="mb-4 flex items-center gap-4 rounded-2xl bg-failed-wash px-4 py-3 text-failed-text"><p className="min-w-0 flex-1 break-words"><strong className="line-clamp-2 font-semibold">{title}</strong><span className="line-clamp-3 text-sm">{children}</span></p><Button main onClick={onLook}>Look</Button></div>;

function Waits({ q, go }: { q: Question; go: (s: Screen) => void }) {
  const now = useNow();
  return (
    <div className="flex items-center gap-4 rounded-2xl bg-asked-wash px-4 py-3 text-asked-text">
      <div className="min-w-0 flex-1"><strong className="font-semibold">{q.title}</strong><p className="text-sm">{q.why} Denied in {clock(q.ends - now)}.</p></div>
      <Button main onClick={() => go("question")}>Answer</Button>
    </div>
  );
}

function Asked({ backend }: { backend: Backend }) {
  const { questions } = useView(), q = questions[0];
  if (!q) return <Heading title="No open questions" about="When Thrianta pauses an agent, you decide here or in the island." />;
  return (
    <>
      <Heading title={q.title} about={questions.length > 1 ? `The agent is paused. This is question 1 of ${questions.length}.` : "The agent is paused until you answer."} />
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
        <Panel title="What it tried">
          <Code>{q.what}</Code>
          <div className="my-4"><Way><Plate icon={Bot} name={q.agent} about={q.project} /><Plate icon={ShieldCheck} look="text-accent" name="Thrianta" about="stopped it" /><Plate icon={kinds[q.kind]} look="text-asked" name={{ file: "A file", host: "Another computer", program: "A program" }[q.kind]} about="not allowed for this task" /></Way></div>
          {q.before.length > 0 ? <><h3 className="font-semibold">What led to this</h3><ol>{q.before.map((b, i) => <li key={i} className="border-t border-line py-2 text-sm first:border-t-0"><strong className="block font-medium">{b.what}</strong><span className="text-soft">{b.about}</span></li>)}</ol></> : <p className="text-sm text-soft">Nothing else unusual happened in this task.</p>}
        </Panel>
        <Panel title="Why it was stopped">
          <p>{q.why}</p>
          <dl className="mt-3 grid gap-3 text-sm">{([["What Thrianta noticed", q.rule], ["Second opinion of the local model", q.model], ["Allow once means", q.once], ["Allow for this task means", q.task]] as const).filter(([, v]) => v).map(([k, v]) => <div key={k}><dt className="text-soft">{k}</dt><dd className="break-words whitespace-pre-line">{v}</dd></div>)}</dl>
          <Answers key={q.id} q={q} backend={backend} />
        </Panel>
      </div>
    </>
  );
}
