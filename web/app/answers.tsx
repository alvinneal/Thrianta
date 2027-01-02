import { useEffect, useState } from "react";
import { type Answer, type Backend, type Question, clock, useNow, waitFor } from "./link";

const settle = 700; // milliseconds

// The buttons for one question, the same in the island and in the window. Give it
// the id of the question as key. When the next question takes the place of one that
// was just answered, a second click must not allow it unseen: so nothing can be
// allowed in the first moment. Denying always works.
// With brief, the time is shown elsewhere. With look, the person has to see more before they can allow it.
export function Answers({ q, backend, look, brief }: { q: Question; backend: Backend; look?: () => void; brief?: boolean }) {
  const now = useNow();
  const [seen, setSeen] = useState(false), [sent, setSent] = useState(false);
  useEffect(() => { const t = setTimeout(() => setSeen(true), settle); return () => clearTimeout(t); }, []);
  const left = Math.max(0, q.ends - now);
  const button = (how: Answer, text: string, about: string) => (
    <button type="button" title={about} disabled={sent || (how !== "deny" && !seen)} onClick={() => { setSent(true); backend.answer(q.id, how); }}
      className={"h-9 rounded-full border border-transparent px-2.5 text-sm font-medium whitespace-nowrap transition-opacity disabled:opacity-50 " + (how === "deny" ? "bg-text text-panel hover:opacity-85" : "bg-raised hover:border-stopped")}>
      {text}
    </button>
  );
  return (
    <div className="mt-3.5">
      <div className={"grid gap-2 " + (q.task || look ? "grid-cols-[1fr_1fr_1.35fr]" : "grid-cols-2")}>
        {button("deny", "Deny", "Nothing is allowed")}
        {look ? <button type="button" onClick={look} className="col-span-2 h-9 rounded-full border border-transparent bg-raised text-sm font-medium hover:border-line">See all of it</button>
          : <>{button("once", "Allow once", q.once)}{q.task && button("task", "Allow for this task", q.task)}</>}
      </div>
      <div aria-hidden className="mt-3.5 h-[3px] overflow-clip rounded-full bg-raised"><div className="h-full origin-left bg-asked" style={{ transform: `scaleX(${Math.min(1, left / waitFor)})` }} /></div>
      {!brief && <p className="mt-1.5 text-sm text-soft">Denied in {clock(left)} if you do not answer</p>}
    </div>
  );
}
