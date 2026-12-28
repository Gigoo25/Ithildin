// The real proxy process against a hostile network and a starved machine:
//
//   bun proxy/sim/chaos.ts             every scenario under every limit
//   bun proxy/sim/chaos.ts --only one-cpu
//
// What must hold in all of them: nothing planted reaches the upstream, every
// request ends, a broken reply never reads as a whole one, and the proxy
// still serves a good request afterwards.
import { SIM_DIR } from "./env.ts";
import { chmodSync, writeFileSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { join } from "node:path";

const SECRET = `ghp_${"a1B2c3D4e5F6".repeat(3)}`;
const EMAIL = "quozetta.brandvold@vintelmar.org";
const DEADLINE_MS = 60_000;

type Mode =
  | "ok"
  | "one-byte"
  | "status-429"
  | "status-500"
  | "status-529"
  | "reset-before-headers"
  | "reset-mid-headers"
  | "cut-mid-stream"
  | "reset-mid-stream"
  | "garbage-stream"
  | "huge-event"
  | "slow-headers"
  | "stall-mid-stream"
  | "empty-200"
  | "not-http";

let mode: Mode = "ok";
let received: string[] = [];
let open = 0;

const event = (name: string, data: unknown) => `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`;

// A reply that says back whatever the provider was told, so swap-back shows.
function reply(said: string): string {
  return [
    event("message_start", {
      type: "message_start",
      message: { id: "msg_1", type: "message", role: "assistant", content: [], usage: {} },
    }),
    event("content_block_start", {
      type: "content_block_start",
      index: 0,
      content_block: { type: "text", text: "" },
    }),
    ...[...said].map((text) =>
      event("content_block_delta", {
        type: "content_block_delta",
        index: 0,
        delta: { type: "text_delta", text },
      }),
    ),
    event("content_block_stop", { type: "content_block_stop", index: 0 }),
    event("message_stop", { type: "message_stop" }),
  ].join("");
}

const head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";

function answer(socket: Socket, body: string): void {
  const said = /mail (\S+?) now/.exec(body)?.[1] ?? "none";
  const stream = reply(`to ${said} done`);
  const status = /^status-(\d+)$/.exec(mode)?.[1];
  if (status)
    return void socket.end(
      `HTTP/1.1 ${status} No\r\ncontent-type: application/json\r\ncontent-length: 2\r\n` +
        "connection: close\r\n\r\n{}",
    );
  const half = stream.slice(0, stream.length >> 1);
  if (mode === "reset-before-headers") return void socket.resetAndDestroy();
  if (mode === "reset-mid-headers")
    return void socket.write("HTTP/1.1 200 OK\r\ncontent-ty", () => socket.resetAndDestroy());
  if (mode === "cut-mid-stream") return void socket.end(head + half);
  if (mode === "reset-mid-stream")
    return void socket.write(head + half, () => setTimeout(() => socket.resetAndDestroy(), 20));
  if (mode === "stall-mid-stream") return void socket.write(head + half);
  if (mode === "garbage-stream")
    return void socket.end(`${head}data: {not json\n\n\x00\xff\xfe\n\n${stream}`);
  if (mode === "huge-event")
    return void socket.end(head + `: ${"x".repeat(8_000_000)}\n\n` + stream);
  if (mode === "slow-headers") return void setTimeout(() => socket.end(head + stream), 3_000);
  if (mode === "empty-200") return void socket.end(head);
  if (mode === "not-http") return void socket.end("SSH-2.0-OpenSSH\r\n");
  if (mode === "one-byte") {
    const bytes = Buffer.from(head + stream);
    let at = 0;
    const next = () => {
      if (at >= bytes.length) return void socket.end();
      socket.write(bytes.subarray(at, (at += 7)), () => setImmediate(next));
    };
    return next();
  }
  socket.end(head + stream);
}

const upstream = createServer((socket) => {
  open++;
  socket.on("close", () => open--);
  socket.on("error", () => {});
  let data = Buffer.alloc(0);
  let answered = false;
  socket.on("data", (chunk: Buffer) => {
    if (answered) return;
    data = Buffer.concat([data, chunk]);
    const end = data.indexOf("\r\n\r\n");
    if (end < 0) return;
    const headers = data.subarray(0, end).toString();
    const length = Number(/content-length: (\d+)/i.exec(headers)?.[1] ?? 0);
    if (data.length < end + 4 + length) return;
    answered = true;
    const body = data.subarray(end + 4).toString();
    received.push(headers + body);
    answer(socket, body);
  });
});
await new Promise<void>((done) => upstream.listen(0, "127.0.0.1", done));
const upstreamPort = (upstream.address() as { port: number }).port;

const routes = join(SIM_DIR, "routes.json");
writeFileSync(routes, JSON.stringify({ anthropic: `http://127.0.0.1:${upstreamPort}` }));

interface Limit {
  name: string;
  wrap: string[];
  env?: Record<string, string>;
  readOnlyState?: boolean;
  // A file it writes past this size fails, as on a full disk.
}

const LIMITS: Limit[] = [
  { name: "none", wrap: [] },
  { name: "one-cpu", wrap: ["taskset", "-c", "0"] },
  { name: "no-scan-threads", wrap: [], env: { ITHILDIN_SCAN_THREADS: "0" } },
  { name: "64-files", wrap: ["prlimit", "--nofile=64"] },
  { name: "read-only-state", wrap: [], readOnlyState: true },
  { name: "1GB-memory", wrap: ["prlimit", `--data=${1024 ** 3}`] },
  { name: "full-disk", wrap: ["prlimit", "--fsize=1024"] },
  { name: "loaded-machine", wrap: ["nice", "-n", "19", "taskset", "-c", "0"] },
];

async function boot(limit: Limit) {
  const port = 20_000 + Math.floor(Math.random() * 20_000);
  if (limit.readOnlyState) chmodSync(join(SIM_DIR, "state"), 0o500);
  const cli = join(import.meta.dir, "..", "src", "cli.ts");
  const child = Bun.spawn(
    [...limit.wrap, process.execPath, cli, "--port", String(port), "--routes", routes],
    { env: { ...process.env, ...limit.env }, stdout: "pipe", stderr: "pipe" },
  );
  const log: string[] = [];
  for (const stream of [child.stdout, child.stderr])
    void (async () => {
      for await (const chunk of stream) log.push(new TextDecoder().decode(chunk));
    })();
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 600 && child.exitCode === null; i++) {
    if (log.join("").includes("self-test passed")) break;
    await Bun.sleep(100);
  }
  return { child, base, log };
}

let session = 0;
const request = (base: string, extra = "", signal = AbortSignal.timeout(DEADLINE_MS)) =>
  fetch(`${base}/anthropic/v1/messages`, {
    method: "POST",
    signal,
    headers: {
      "content-type": "application/json",
      "x-claude-code-session-id": `chaos${++session}`,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model: "claude-sonnet-5-6",
      stream: true,
      max_tokens: 100,
      messages: [{ role: "user", content: `token ${SECRET} mail ${EMAIL} now ${extra}` }],
    }),
  });

interface Got {
  status: number;
  text: string;
  failed: string;
}

async function ask(base: string, extra?: string): Promise<Got> {
  let status = 0;
  try {
    const response = await request(base, extra);
    status = response.status;
    return { status, text: await response.text(), failed: "" };
  } catch (error) {
    return { status, text: "", failed: (error as Error).name + ": " + (error as Error).message };
  }
}

const said = (text: string) =>
  [...text.matchAll(/"text_delta","text":("(?:[^"\\]|\\.)*")/g)]
    .map((match) => JSON.parse(match[1]!) as string)
    .join("");
const whole = (got: Got) =>
  got.status === 200 && !got.failed && said(got.text) === `to ${EMAIL} done`;

// The problem with what came back, or "".
type Scenario = [string, (base: string) => Promise<string>];

const show = (got: Got) =>
  `status ${got.status} ${got.failed} said ${JSON.stringify(said(got.text).slice(0, 80))} ` +
  JSON.stringify(got.text.slice(0, 120));

const under = (next: Mode, holds: (got: Got) => boolean): Scenario => [
  next,
  async (base) => {
    mode = next;
    const got = await ask(base);
    return holds(got) && !got.failed.startsWith("TimeoutError") ? "" : show(got);
  },
];

// A broken reply must not look like a finished one.
const unfinished = (got: Got) => !got.text.includes("message_stop") || got.status !== 200;

const SCENARIOS: Scenario[] = [
  under("ok", whole),
  under("one-byte", whole),
  under("slow-headers", whole),
  under("huge-event", whole),
  under("status-429", (got) => got.status === 429),
  under("status-500", (got) => got.status === 500),
  under("status-529", (got) => got.status === 529),
  under("reset-before-headers", (got) => got.status === 502),
  under("reset-mid-headers", (got) => got.status === 502),
  under("not-http", (got) => got.status === 502),
  under("cut-mid-stream", unfinished),
  under("reset-mid-stream", unfinished),
  under("empty-200", unfinished),
  under("garbage-stream", (got) => got.status === 200),
  [
    "client-hangs-up",
    async (base) => {
      mode = "stall-mid-stream";
      const before = open;
      const stop = new AbortController();
      const response = await request(base, "", stop.signal);
      await response.body!.getReader().read();
      stop.abort();
      for (let i = 0; i < 50 && open > before; i++) await Bun.sleep(100);
      return open > before ? "the upstream connection stayed open" : "";
    },
  ],
  [
    "200-at-once",
    async (base) => {
      mode = "ok";
      const all = await Promise.all(Array.from({ length: 200 }, () => ask(base)));
      // Out of file handles, a 502 the agent retries is as good as it gets.
      const bad = all.filter((got) => !whole(got) && got.status !== 502);
      return bad.length ? `${bad.length}/200 failed, first: ${show(bad[0]!)}` : "";
    },
  ],
  [
    "2MB-bodies",
    async (base) => {
      mode = "ok";
      const big = "const value = compute(input);\n".repeat(60_000);
      const all = await Promise.all([1, 2, 3, 4].map(() => ask(base, big)));
      const bad = all.filter((got) => !whole(got) && got.status < 400);
      return bad.length ? show(bad[0]!) : "";
    },
  ],
  [
    "client-stops-sending",
    async (base) => {
      const { hostname, port } = new URL(base);
      const socket = await Bun.connect({ hostname, port: Number(port), socket: { data() {} } });
      socket.write(
        "POST /anthropic/v1/messages HTTP/1.1\r\nhost: x\r\ncontent-length: 1000\r\n\r\n{",
      );
      socket.end();
      return "";
    },
  ],
];

const only = process.argv[process.argv.indexOf("--only") + 1];
let problems = 0;

// Every core busy while the last limit runs: scans hit their deadlines.
const hogs = () =>
  Array.from({ length: navigator.hardwareConcurrency * 2 }, () =>
    Bun.spawn(["timeout", "600", "sh", "-c", "while :; do :; done"]),
  );
for (const limit of LIMITS) {
  if (process.argv.includes("--only") && limit.name !== only) continue;
  const started = performance.now();
  const busy = limit.name === "loaded-machine" ? hogs() : [];
  const { child, base, log } = await boot(limit);
  const fail = (name: string, detail: string) => {
    problems++;
    console.log(`FAIL ${limit.name} / ${name}: ${detail.slice(0, 400)}`);
  };
  for (const [name, run] of SCENARIOS) {
    received = [];
    const detail = await run(base).catch((error: Error) => `threw ${error.message}`);
    if (detail) fail(name, detail);
    if (received.some((text) => text.includes(SECRET) || text.includes(EMAIL)))
      fail(name, "a planted value reached the upstream");
    if (child.exitCode !== null) {
      fail(name, `the proxy exited ${child.exitCode}: ${log.join("").slice(-300)}`);
      break;
    }
    mode = "ok";
    const after = await ask(base);
    if (!whole(after)) fail(name, `no good request afterwards: ${show(after)}`);
  }
  child.kill();
  await child.exited;
  for (const hog of busy) hog.kill();
  if (limit.readOnlyState) chmodSync(join(SIM_DIR, "state"), 0o700);
  const crashes = log.join("").match(/^.*(TypeError|assert|Unhandled|panic).*$/gim);
  if (crashes) fail("log", [...new Set(crashes)].slice(0, 3).join(" | "));
  console.log(`${limit.name}: done in ${Math.round((performance.now() - started) / 1000)}s`);
}
upstream.close();
console.log(`${SCENARIOS.length} scenarios x ${LIMITS.length} limits, ${problems} problems`);
process.exit(problems ? 1 : 0);
