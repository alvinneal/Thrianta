import type { ReactNode } from "react";
import { type Status, statuses } from "./data";

export function Panel({ title, about, side, children, flush }: { title: string; about?: ReactNode; side?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className="min-w-0 rounded-lg border border-line bg-panel">
      <header className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 px-5 pt-4 pb-3">
        <div className="min-w-0">
          <h2 className="font-semibold">{title}</h2>
          {about && <p className="text-sm text-soft">{about}</p>}
        </div>
        {side}
      </header>
      <div className={flush ? "" : "px-5 pb-5"}>{children}</div>
    </section>
  );
}

export function Heading({ title, about }: { title: string; about: ReactNode }) {
  return (
    <div className="mb-5">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      <p className="max-w-[75ch] text-soft">{about}</p>
    </div>
  );
}

export function Button({ children, onClick, main, pressed, label }: { children: ReactNode; onClick: () => void; main?: boolean; pressed?: boolean; label?: string }) {
  const look = main ? "border-text bg-text text-panel hover:opacity-85" : pressed ? "border-text bg-raised" : "border-line bg-panel hover:bg-raised";
  return (
    <button type="button" onClick={onClick} aria-pressed={pressed} aria-label={label} className={"inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm font-medium whitespace-nowrap transition-colors " + look}>
      {children}
    </button>
  );
}

export function Select({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className="h-9 max-w-44 rounded-md border border-line bg-panel px-2.5 text-sm font-medium hover:bg-raised">
      {options.map(([v, name]) => <option key={v} value={v}>{name}</option>)}
    </select>
  );
}

const washes: Record<Status, string> = { normal: "bg-raised text-soft", stopped: "bg-raised text-soft", asked: "bg-asked-wash text-asked-text", failed: "bg-failed-wash text-failed-text" };
export function Badge({ status, children }: { status: Status; children: ReactNode }) {
  return <span className={"inline-block rounded px-2 py-0.5 text-sm font-medium whitespace-nowrap " + washes[status]}>{children}</span>;
}

export function Swatch({ status }: { status: Status }) {
  return <span aria-hidden className="inline-block size-2.5 shrink-0 rounded-[2px]" style={{ background: statuses[status].color }} />;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="px-5 py-10 text-center text-soft">{children}</p>;
}

export function Code({ children }: { children: string }) {
  return <pre className="max-h-72 overflow-auto rounded-md bg-raised px-3.5 py-3 font-mono text-sm break-words whitespace-pre-wrap">{children}</pre>;
}

export function Facts({ list }: { list: [string, string][] }) {
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-1.5 text-sm">
      {list.filter(([, v]) => v).map(([k, v]) => <div key={k} className="contents"><dt className="text-soft">{k}</dt><dd className="break-words">{v}</dd></div>)}
    </dl>
  );
}
