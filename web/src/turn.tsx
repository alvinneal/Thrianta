import { RotateCcw } from "lucide-react";
import { limits } from "./stage";

export function Turn({ angle, first, onTurn }: { angle: number; first: number; onTurn: (a: number) => void }) {
  return (
    <div className="absolute inset-x-0 bottom-0 mx-auto flex w-64 items-center gap-2">
      <input type="range" aria-label="Turn the picture" className="turn min-w-0 flex-1" min={limits[0]} max={limits[1]} step={0.01} value={angle} onChange={(e) => onTurn(Number(e.target.value))} />
      <button type="button" aria-label="Back to the first view" title="Back to the first view" onClick={() => onTurn(first)} className="grid size-8 place-items-center rounded-full text-soft hover:bg-raised hover:text-text"><RotateCcw className="size-4" aria-hidden /></button>
    </div>
  );
}
