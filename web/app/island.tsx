import { Check, FileText, Globe, type LucideIcon, SquareTerminal, TriangleAlert, X } from "lucide-react";
import { type CSSProperties, type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { Answers } from "./answers";
import { type Backend, type Question, clock, files, long, result, useNow, useView } from "./link";
import { Rabbit } from "./rabbit";

export const kinds: Record<Question["kind"], LucideIcon> = { file: FileText, host: Globe, program: SquareTerminal };
export type Notch = { width: number; height: number } | null; // of a Mac that has one
type Look = "asked" | "failed" | "good";
const washes: Record<Look, string> = { asked: "bg-asked-wash text-asked-text", failed: "bg-failed-wash text-failed-text", good: "bg-good-wash text-good" };

export function Island({ backend, notch }: { backend: Backend; notch: Notch }) {
  const { task, questions, note } = useView(), q = questions[0];
  // A question comes first and stays. Then what just happened, then the task.
  let key = "idle", width = 46, say = "", look: Look | undefined, body: ReactNode = <Small label="Open Thrianta" onClick={() => backend.open("home")}><Rabbit /></Small>;
  if (q) {
    key = q.id; width = 470; look = "asked"; say = `${q.title}. ${q.why}`;
    body = (
      <div role="group" aria-label="Question from Thrianta" className="p-4 pt-3.5">
        <Line icon={kinds[q.kind]} look="asked" title={q.title} onClick={() => backend.open("question")} side={questions.length > 1 && <span className="rounded-full bg-asked-wash px-2.5 py-0.5 text-sm font-medium whitespace-nowrap text-asked-text">1 of {questions.length}</span>}>
          <span className="line-clamp-3 font-mono text-sm break-all whitespace-pre-wrap text-asked-text">{q.what}</span>
          <span className="line-clamp-2 text-sm text-soft">{q.why}</span>
        </Line>
        <Answers key={q.id} q={q} backend={backend} look={long(q) ? () => backend.open("question") : undefined} />
      </div>
    );
  } else if (note) {
    key = "note" + note.id; width = 410; look = note.kind === "applied" ? "good" : "failed";
    const [title, text] = { stopped: ["Stopped", note.what], late: ["Denied, because nobody answered", note.what], applied: ["Applied", `${files(note.count)} copied into the project`] }[note.kind];
    say = `${title}: ${text}`;
    body = <div className="p-4"><Line icon={note.kind === "applied" ? Check : X} look={look} title={title} onClick={() => backend.open("home")} side={note.kind === "stopped" && note.count > 1 && <span className="rounded-full bg-raised px-2.5 py-0.5 text-sm text-soft">{note.count} times</span>}><span className="block truncate text-sm text-soft">{text}</span></Line></div>;
  } else if (task?.status === "ready") {
    key = "ready"; width = 400; look = task.flagged ? "failed" : "good"; say = `Done. ${result(task)}`;
    body = <div className="p-4"><Line icon={task.flagged ? TriangleAlert : Check} look={look} title="Done" onClick={() => backend.open("home")}><span className={"block truncate text-sm " + (task.flagged ? "text-failed-text" : "text-soft")}>{result(task)}</span></Line></div>;
  } else if (task) {
    key = "working"; width = 300;
    body = (
      <Small label={`${task.text}. Open Thrianta`} onClick={() => backend.open("home")}>
        <Rabbit className={"size-[18px] " + (task.status === "running" ? "breathe" : "")} /><span className="min-w-0 flex-1 truncate text-left">{task.text}</span>
        {notch && <span style={{ width: notch.width }} />}<Since task={task.since} paused={task.status === "paused"} />
      </Small>
    );
  }
  const small = key === "idle" || key === "working";
  if (notch) width = key === "idle" ? notch.width : small ? notch.width + 430 : Math.max(width, notch.width + 40);
  return <Frame backend={backend} notch={notch} name={key} width={width} space={small ? 0 : notch?.height ?? 0} look={look} say={say}>{notch && key === "idle" ? <div style={{ height: notch.height }} /> : body}</Frame>;
}

// Measures what is in it, grows to that size, and tells the backend, because the
// part of the screen beside the island must stay usable.
function Frame({ backend, notch, name, width, space, look, say, children }: { backend: Backend; notch: Notch; name: string; width: number; space: number; look?: Look; say: string; children: ReactNode }) {
  const inner = useRef<HTMLDivElement>(null), [height, setHeight] = useState(0);
  useLayoutEffect(() => {
    const box = inner.current!, read = () => setHeight(box.offsetHeight), o = new ResizeObserver(read);
    o.observe(box); read();
    return () => o.disconnect();
  }, []);
  useLayoutEffect(() => { if (height) backend.resize(width, height + 2); }, [backend, width, height]);
  return (
    <section aria-label="Thrianta" className={"island relative mx-auto max-w-full overflow-clip text-text " + (notch ? "island-notch" : "")} style={{ width, height: height && height + 2, "--edge": look && `var(--${look})` } as CSSProperties}>
      <div ref={inner} className="absolute top-0 left-1/2 -translate-x-1/2" style={{ width: width - 2, paddingTop: space }}><div key={name} className="come">{children}</div></div>
      <p role="status" className="sr-only">{say}</p>
    </section>
  );
}

function Small({ label, onClick, children }: { label: string; onClick: () => void; children: ReactNode }) {
  return <button type="button" aria-label={label} onClick={onClick} className="flex h-9 w-full items-center justify-center gap-2.5 px-3 text-sm font-medium">{children}</button>;
}

function Line({ icon: Icon, look, title, side, onClick, children }: { icon: LucideIcon; look: Look; title: string; side?: ReactNode; onClick: () => void; children: ReactNode }) {
  return (
    <div className="flex items-center gap-2.5">
      <span className={"grid size-9 shrink-0 place-items-center rounded-full " + washes[look]}><Icon className="size-[18px]" aria-hidden /></span>
      <button type="button" onClick={onClick} className="group min-w-0 flex-1 rounded-lg text-left"><strong className="block truncate font-semibold underline-offset-3 group-hover:underline">{title}</strong>{children}</button>
      {side}
    </div>
  );
}

function Since({ task, paused }: { task: number; paused: boolean }) {
  const now = useNow();
  return <span className="text-soft">{paused ? "Paused" : clock(now - task)}</span>;
}
