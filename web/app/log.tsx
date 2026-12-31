import { CircleCheck, CircleDashed, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { type Data, count, exact, number } from "../src/data";
import { Button, Facts, Heading } from "../src/ui";
import { type Backend, useNow, useView } from "./link";

const looks = { good: [CircleCheck, "bg-good-wash text-good"], changed: [ShieldAlert, "bg-failed-wash text-failed-text"], unknown: [CircleDashed, "bg-raised text-soft"] } as const;

export function LogPage({ data, backend }: { data?: Data; backend: Backend }) {
  const { log } = useView(), now = useNow(), [asked, setAsked] = useState(false), [error, setError] = useState("");
  useEffect(() => setAsked(false), [log?.at]);
  const check = () => { setAsked(true); setError(""); backend.checkLog().catch((e) => { setAsked(false); setError(String(e)); }); };
  const own = data?.health.find((h) => h.name === "Logs"), bad = log?.state === "changed" || own?.state === "fix";
  const ago = log ? Math.max(0, Math.round((now - log.at) / 1000)) : 0;
  return (
    <>
      <Heading title={bad ? "A log was changed" : log?.state === "good" || own ? "Nobody changed the logs" : "The logs"} about="Thrianta writes down what agents do. Each entry is tied to the one before it, so a change shows." />
      <Entry state={log?.state ?? "unknown"} name="Log of the sandbox" side={log && <Button onClick={check}>{asked ? "Checking" : "Check now"}</Button>}
        text={!log ? "It is checked every minute while a sandbox runs. None runs now, or the first check is not done yet."
          : log.state === "changed" ? `${log.records ? `The first ${count(log.records, "entry is", "entries are")} as written.` : "No entry can be trusted."} After that, somebody changed the log or it is damaged. Do not trust what this sandbox did.`
          : log.state === "good" ? `All ${count(log.records, "entry is", "entries are")} as written.` : "It could not be checked. Thrianta tries again within a minute."}>
        {error && <p role="alert" className="mb-3 text-sm text-failed-text">{error}</p>}
        {log && <Facts list={[
          ...(log.why ? [[log.state === "changed" ? "What is wrong" : "Why", log.why]] as [string, string][] : []),
          ...(log.signed ? [["Signed", `Up to entry ${number(log.signed)}. This Mac also remembers the last entry, so a shortened or a new log is noticed too.`]] as [string, string][] : []),
          ...(log.key ? [["Key", log.key]] as [string, string][] : []),
          ["Checked", ago < 60 ? `${count(ago, "second")} ago` : exact(log.at / 1000)],
        ]} />}
      </Entry>
      {own && <Entry state={own.state === "good" ? "good" : "changed"} name="Logs of this computer" text={own.state === "good" ? "Your scans and what agents did outside of a sandbox: every entry is as written." : own.text}>
        <p className="text-sm text-soft">These have no signature. A program that runs as you could write a whole new one.</p>
      </Entry>}
    </>
  );
}

function Entry({ state, name, text, side, children }: { state: keyof typeof looks; name: string; text: string; side?: React.ReactNode; children: React.ReactNode }) {
  const [Icon, look] = looks[state];
  return (
    <section className="surface mb-5 flex items-start gap-4 rounded-3xl px-6 py-5">
      <span className={"grid size-10 shrink-0 place-items-center rounded-full " + look}><Icon className="size-[18px]" aria-hidden /></span>
      <div className="min-w-0 flex-1"><h2 className="font-medium">{name}</h2><p className={"mb-3 " + (state === "changed" ? "text-failed-text" : "text-soft")}>{text}</p><div className="break-words">{children}</div></div>
      {side}
    </section>
  );
}
