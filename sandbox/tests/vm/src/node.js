// E50: Node starts itself and other programs, as npm and test runners do. Prints what
// each of them could do, as JSON. Node does not even start where it cannot compile
// (E49), so one that answers has what it needs. In `exec.jit`: node and java.
const { execFileSync, execSync, spawn, spawnSync } = require("child_process");
const { Worker } = require("worker_threads");
const LOOP = `let s = 0; for (let i = 0; i < 3e6; i++) s += i % 3; console.log(s > 0 ? "ok" : "")`;
const CHECK = `import mmap
try: mmap.mmap(-1, 4096, prot=7); print("ok")
except PermissionError: print("EPERM")`;
const node = process.execPath;
const by = (code) => `process.stdout.write(require("child_process").execFileSync(process.execPath, ["-e", ${JSON.stringify(code)}]))`;
const said = (program, ...args) => {
  const p = spawnSync(program, args);
  return p.status === 0 ? p.stdout.toString().trim() : `${p.error ?? p.signal ?? p.status} ${p.stderr}`;
};
const shell = (command, code) => execSync(command, { env: { ...process.env, CODE: code } }).toString().trim();
const answer = (from) => new Promise((done) => {
  from.on("message", done);
  from.on("error", (e) => done(String(e)));
  from.on("exit", (code, signal) => done(`ended: ${code} ${signal}`));
});

(async () => {
  const r = {};
  r["works: node by node"] = said(node, "-e", LOOP);
  r["works: node by node by node"] = said(node, "-e", by(LOOP));
  r["works: node by node by node by node"] = said(node, "-e", by(by(LOOP)));
  // As `npm run` does. The shell in between is not in `exec.jit`.
  r["works: node by a shell by node"] = shell('node -e "$CODE"', LOOP);
  r["works: node with a channel to node"] = await answer(
    spawn(node, ["-e", `${LOOP.replace("console.log(", "process.send(")}; process.disconnect()`], { stdio: ["ignore", "ignore", "inherit", "ipc"] }));
  r["works: a thread of node"] = await answer(
    new Worker(LOOP.replace("console.log(", `require("worker_threads").parentPort.postMessage(`), { eval: true }));
  const modules = execFileSync("java", ["--list-modules"]).toString();
  r["works: java by node"] = /^java\.base@/m.test(modules) ? "ok" : modules;
  // Those that are only listed get nothing from it.
  r["python by node"] = said("python3", "-I", "-c", CHECK);
  r["python by a shell by node"] = shell('python3 -I -c "$CODE"', CHECK);
  r["works: node after all that"] = said(node, "-e", LOOP);
  console.log(JSON.stringify(r));
})();
