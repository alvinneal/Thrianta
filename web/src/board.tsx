import { Ban, ChevronRight, Hand, type LucideIcon, ShieldCheck } from "lucide-react";
import { type ComponentProps, lazy, type ReactNode, Suspense } from "react";
import { number } from "./data";
import type { Look } from "./shelf-data";

// What the pages with a board have in common.

const Shelf = lazy(() => import("./Shelf"));

export const washes: Record<Look, string> = { normal: "bg-raised text-soft", good: "bg-good-wash text-good", asked: "bg-asked-wash text-asked-text", failed: "bg-failed-wash text-failed-text" };
const colours: Record<Look, string> = { normal: "bg-normal", good: "bg-good", asked: "bg-asked", failed: "bg-failed" };

// The picture with its key, and the details beside it.
export function Stage({ title, about, legend, left, picture, children }: { title: string; about: string; legend: [Look, string][]; left: number; picture: ComponentProps<typeof Shelf>; children: ReactNode }) {
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_23rem]">
      <section aria-label={title} className="surface relative h-[26rem] overflow-hidden rounded-3xl sm:h-[34rem] xl:h-auto xl:min-h-[36rem]">
        <div className="pointer-events-none absolute inset-x-6 top-5 z-10 flex flex-wrap items-start justify-between gap-x-6 gap-y-1">
          <div className="max-w-80"><h2 className="text-lg font-semibold tracking-tight">{title}</h2><p className="text-sm text-soft max-sm:hidden">{about}{picture.shelves.full && " Point at one to see its name."}{left > 0 && ` ${number(left)} more in the list below.`}</p></div>
          <ul className="flex flex-wrap gap-x-4 text-sm text-soft">{legend.map(([l, name]) => <li key={l} className="flex items-center gap-2"><span aria-hidden className={"size-2.5 rounded-[2px] " + colours[l]} />{name}</li>)}</ul>
        </div>
        <Suspense fallback={<p className="grid size-full place-items-center text-soft">Building the picture</p>}><Shelf {...picture} /></Suspense>
      </section>
      <aside id="detail" aria-label="Details" aria-live="polite" className="surface flex min-w-0 scroll-mt-5 flex-col gap-5 rounded-3xl p-6">{children}</aside>
    </div>
  );
}

export function Filter({ options, value, onPick }: { options: [string, string, number][]; value: string; onPick: (v: string) => void }) {
  return (
    <div role="group" aria-label="Which ones" className="surface inline-flex max-w-full gap-1 overflow-x-auto rounded-full p-1">
      {options.map(([v, name, n]) => <button key={v} type="button" aria-pressed={value === v} onClick={() => onPick(v)} className={"flex h-9 items-center gap-2 rounded-full px-4 text-sm font-medium whitespace-nowrap " + (value === v ? "bg-text text-panel" : "text-soft hover:text-text")}>{name}<span className={"min-w-6 rounded-full px-1.5 text-center leading-5 " + (value === v ? "bg-panel/20" : "bg-raised")}>{number(n)}</span></button>)}
    </div>
  );
}

export function Row({ icon: Icon, look, name, about, middle, end, open, onClick }: { icon: LucideIcon; look: Look; name: string; about: string; middle: ReactNode; end: string; open: boolean; onClick: () => void }) {
  return (
    <button type="button" aria-current={open || undefined} onClick={() => { onClick(); document.getElementById("detail")?.scrollIntoView({ block: "nearest" }); }} className={"grid w-full grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 border-t border-line px-6 py-3 text-left hover:bg-raised lg:grid-cols-[auto_minmax(0,2fr)_minmax(0,2fr)_minmax(0,1fr)_auto] " + (open ? "bg-raised" : "")}>
      <span className={"grid size-10 place-items-center rounded-full " + washes[look]}><Icon className="size-[18px]" aria-hidden /></span>
      <span className="min-w-0"><span className="block font-medium break-words">{name}</span><span className="text-sm break-words text-soft">{about}</span></span>
      <span className="text-sm break-words text-soft max-lg:hidden [&>span]:inline-block [&>span]:first-letter:uppercase"><span>{middle}</span></span>
      <span className="text-sm text-soft max-lg:hidden">{end}</span>
      <ChevronRight className="size-4 text-soft" aria-hidden />
    </button>
  );
}

export const Lines = ({ list }: { list: string[] }) => <>{list.filter(Boolean).map((s, i) => <p key={i} className={i ? "text-soft first-letter:uppercase" : "font-semibold break-words"}>{s}</p>)}</>;

export function State({ look, icon, children }: { look: Look; icon?: LucideIcon; children: ReactNode }) {
  const Icon = icon ?? (look === "failed" ? Ban : look === "asked" ? Hand : ShieldCheck);
  return <p className={"flex items-center gap-3 rounded-2xl px-4 py-3 font-medium " + (look === "normal" ? "bg-raised" : washes[look])}><Icon className="size-5 shrink-0" aria-hidden /><span className="min-w-0 [&>span]:inline-block [&>span]:first-letter:uppercase"><span>{children}</span></span></p>;
}
