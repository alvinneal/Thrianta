import { FileText, Globe, type LucideIcon, SquareTerminal } from "lucide-react";
import { type CSSProperties, type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { Answers } from "./answers";
import { type Backend, type Question, clock, long, useNow, useView } from "./link";
import { Rabbit } from "./rabbit";

export const kinds: Record<Question["kind"], LucideIcon> = { file: FileText, host: Globe, program: SquareTerminal };
export type Notch = { width: number; height: number } | null; // of a Mac that has one
export const over = 4; // how far it reaches over the edge of the screen there, so that no gap can show. As in main.rs
const flare = 10; // the curves at the upper corners
const wide = 470;

// Only here when a person has to answer. Then it grows out of the notch, or
// appears below the edge of the screen. The backend hides its window otherwise.
export function Island({ backend, notch }: { backend: Backend; notch: Notch }) {
  const { questions } = useView(), q = questions[0];
  const inner = useRef<HTMLDivElement>(null), [tall, setTall] = useState(0);
  useLayoutEffect(() => {
    const box = inner.current!, read = () => setTall(box.offsetHeight), o = new ResizeObserver(read);
    o.observe(box); read();
    return () => o.disconnect();
  }, []);
  const edge = notch ? 0 : 2, beside = notch ? 2 * flare : 0;
  const width = q || !notch ? wide : notch.width, height = (q ? tall : notch ? notch.height + over : 0) + edge;
  // The part of the screen beside the island must stay usable, so its window has its
  // size, and a little more, so that its lower line is never cut.
  useLayoutEffect(() => { if (height > edge) backend.resize(width + beside, height + 2); }, [backend, width, height, edge, beside]);
  const style = { width, height, "--over": `${over}px`, "--flare": `${flare}px` } as CSSProperties;
  return (
    <section aria-label="Thrianta" data-rest={!q || undefined} className={"island relative mx-auto max-w-full text-text " + (notch ? "island-notch" : "island-pill")} style={style}>
      <div className="absolute inset-0 overflow-clip rounded-[inherit]">
        <div ref={inner} className="absolute top-0 left-1/2 -translate-x-1/2" style={{ width: wide - edge, paddingTop: notch ? over : 0 }}>
          {q && (
            <div key={q.id} role="group" aria-label="Question from Thrianta" className="come">
              {notch && <Beside notch={notch} side={<Left ends={q.ends} />} />}
              <div className="p-4 pt-3.5">
                <Line icon={kinds[q.kind]} title={q.title} onClick={() => backend.open("question")} side={questions.length > 1 && <span className="rounded-full bg-asked-wash px-2.5 py-0.5 text-sm font-medium whitespace-nowrap text-asked-text">1 of {questions.length}</span>}>
                  <span className="line-clamp-3 font-mono text-sm break-all whitespace-pre-wrap text-asked-text">{q.what}</span>
                  <span className="line-clamp-2 text-sm text-soft">{q.why}</span>
                </Line>
                <Answers q={q} backend={backend} look={long(q) ? () => backend.open("question") : undefined} brief={!!notch} />
              </div>
            </div>
          )}
        </div>
      </div>
      <p role="status" className="sr-only">{q && `${q.title}. ${q.why}`}</p>
    </section>
  );
}

// The space on both sides of the notch.
function Beside({ notch, side }: { notch: { width: number; height: number }; side: ReactNode }) {
  return (
    <div className="flex items-center justify-between px-4 text-sm font-medium" style={{ height: notch.height }}>
      <span className="flex items-center gap-1.5"><Rabbit className="size-4" />Thrianta</span>{side}
    </div>
  );
}

function Left({ ends }: { ends: number }) {
  const now = useNow();
  return <span className="text-asked-text" title="Without an answer">Denied in {clock(ends - now)}</span>;
}

function Line({ icon: Icon, title, side, onClick, children }: { icon: LucideIcon; title: string; side?: ReactNode; onClick: () => void; children: ReactNode }) {
  return (
    <div className="flex items-center gap-2.5">
      <span className="grid size-9 shrink-0 place-items-center rounded-full bg-asked-wash text-asked-text"><Icon className="size-[18px]" aria-hidden /></span>
      <button type="button" onClick={onClick} className="group min-w-0 flex-1 rounded-lg text-left"><strong className="block truncate font-semibold underline-offset-3 group-hover:underline">{title}</strong>{children}</button>
      {side}
    </div>
  );
}
