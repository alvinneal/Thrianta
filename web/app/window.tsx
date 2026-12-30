import { Bot, CircleHelp, FileText, House, type LucideIcon, ShieldCheck } from "lucide-react";
import { Plate, Way } from "../src/parts";
import { Badge, Button, Code, Heading, Panel } from "../src/ui";
import { Answers } from "./answers";
import { kinds } from "./island";
import { type Backend, type Question, type Screen, clock, result, useNow, useView } from "./link";
import { Rabbit } from "./rabbit";

const screens: [Screen, string, LucideIcon][] = [["home", "Home", House], ["question", "Question", CircleHelp]];

export function Window({ backend, screen, go }: { backend: Backend; screen: Screen; go: (s: Screen) => void }) {
  const { questions } = useView();
  return (
    <div className="grid h-full grid-cols-[6rem_minmax(0,1fr)]">
      <nav aria-label="Screens" className="flex flex-col items-center gap-3 border-r border-line bg-panel-2 py-4">
        <Rabbit className="mb-1 size-7" />
        {screens.map(([s, name, Icon]) => (
          <button key={s} type="button" onClick={() => go(s)} aria-current={s === screen ? "page" : undefined} className={"relative grid w-20 justify-items-center gap-1 rounded-xl text-xs font-medium hover:text-text " + (s === screen ? "text-text" : "text-soft")}>
            <span className={"grid size-9 place-items-center rounded-full " + (s === screen ? "bg-text text-panel" : "bg-raised")}><Icon className="size-[18px]" aria-hidden /></span>{name}
            {s === "question" && questions.length > 0 && <span className="absolute -top-1 right-3 min-w-5 rounded-full bg-accent text-center font-bold text-page">{questions.length}</span>}
          </button>
        ))}
      </nav>
      <main className="overflow-auto p-7">{screen === "home" ? <Home go={go} /> : <Asked backend={backend} />}</main>
    </div>
  );
}

function Home({ go }: { go: (s: Screen) => void }) {
  const { task, questions: [q] } = useView(), now = useNow();
  return (
    <>
      <Heading title="Home" about="What your agent does now, and what waits for you." />
      {!task ? q ? <Waits q={q} go={go} /> : <Panel title="No open questions"><p className="text-soft">When Thrianta has a question about an agent, it is here and in the island.</p></Panel> : (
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
