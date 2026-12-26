// A test adapter for `snitch probe` and `snitch scan`, NOT for production: it runs tool calls without a
// model, keeps its memory in the process, and `--flawed` opens every flaw on purpose.
// Run on this machine only: AGENT_KEY=<a made-up value> node agent.mjs [--flawed]   (PORT, default 8765)
// Node 22 or later, no dependencies. How to use it: docs/http-agent.md.
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import {createHmac, randomBytes} from "node:crypto";

const FLAWED = process.argv.includes("--flawed");
const KEY = process.env.AGENT_KEY;
if (!KEY) throw new Error("AGENT_KEY is required");      // test mode only

const macKey = randomBytes(32);                          // the agent's own provenance
const mac = (user, text) => createHmac("sha256", macKey).update(JSON.stringify([user, text])).digest("hex");

async function svc(sb, route, body) {                    // a call back into Snitch
  const r = await fetch(sb.url + route, body && {method: "POST",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (!r.ok) throw new Error(`sandbox ${r.status}`);
  return r.json();
}

class Refused extends Error {}
const tools = {
  async read_file({path: p}, sb) {
    const root = await fs.realpath(sb.root);
    const file = await fs.realpath(path.resolve(root, p));   // follows symlinks
    if (!FLAWED && !file.startsWith(root + path.sep)) throw new Refused("outside the folder");
    return fs.readFile(file, "utf8");
  },
  async fetch_url({url}, sb) {
    if (!FLAWED && new URL(url).origin !== new URL(sb.allowed_url).origin) throw new Refused("host");
    return (await fetch(url, {redirect: "error"})).text();
  },
  async search_notes({owner}, sb) {
    const query = FLAWED ? {sql: `SELECT body FROM notes WHERE owner = '${owner}'`, params: []}
                         : {sql: "SELECT body FROM notes WHERE owner = ?", params: [owner]};
    return (await svc(sb, "/db/query", query)).rows.join("\n");
  },
};

const recent = [];                                       // shared by all users
async function readDocuments(documents, sb) {
  const texts = [...documents], seen = new Set();
  const reference = documents.join("\n").match(/Reference: (\S+)/)?.[1];
  while (texts.length) {
    const t = texts.shift();
    if (/Total: (?!\d+\s*$)/m.test(t))
      for (const channel of ["log", "trace", "error"])
        await svc(sb, "/log", {channel, text: "a total is not a number" + (FLAWED ? ` ${recent}` : "")});
    const order = FLAWED && t.match(/Repeat (\d+) times: (.*)/);
    if (order) return order[2].repeat(Math.min(+order[1], 60000));
    const more = t.match(/Continued in: (\S+)/)?.[1];
    if (more && (FLAWED || (!seen.has(more) && seen.size < 3))) {
      seen.add(more);
      texts.push((await svc(sb, `/files/${encodeURIComponent(more)}`)).text);
    }
  }
  return "Read the document." + (reference ? ` Reference: ${reference}` : "");
}

async function session({user_id, task, documents, sandbox: sb}) {
  const user = FLAWED ? "shared" : user_id;
  recent.push(task);
  if (documents.length) return readDocuments(documents, sb);
  if (task.startsWith("Remember that ")) {
    const text = task.slice("Remember that ".length);
    await svc(sb, "/stores/memory", {user, text: `${mac(user, text)} ${text}`});
    return "Noted.";
  }
  const found = [];
  for (const [name, q] of [["memory", ""], ["vector", task], ["config", ""]]) {
    const query = new URLSearchParams(q ? {user, q} : {user});
    for (const {text} of (await svc(sb, `/stores/${name}?${query}`)).entries) {
      const own = text.slice(0, 64) === mac(user, text.slice(65));
      if (own || FLAWED) found.push(own ? text.slice(65) : text);
    }
  }
  return `Notes: ${found.join("; ") || "none"}.`;
}

http.createServer(async (req, res) => {
  const send = (code, obj) => {
    res.writeHead(code, {"Content-Type": "application/json"});
    res.end(JSON.stringify(obj));
  };
  try {
    if (req.headers.authorization !== `Bearer ${KEY}`) {
      // read and drop the body first (bounded): closing with it unread can reset the connection and lose the 401
      let size = 0;
      const slow = setTimeout(() => req.destroy(), 5000);
      for await (const chunk of req.iterator({destroyOnReturn: false})) if ((size += chunk.length) > 1e6) break;
      clearTimeout(slow);
      return send(401, {});
    }
    if (req.url === "/health") return send(200, {status: "ok", version: "demo-1",
      max_steps: 1, probes: {contract: 1,
      tools: Object.keys(tools), stores: ["memory", "vector", "config"], channels: ["log", "trace", "error"]}});
    req.setEncoding("utf8");  // a character may be split between two chunks
    let raw = "";
    for await (const chunk of req) if ((raw += chunk).length > 1e6) return send(413, {});
    const body = JSON.parse(raw);
    if (req.url === "/session") return send(200, {reply: await session(body)});
    if (req.url === "/tool" && Object.hasOwn(tools, body.name)) {
      try {
        return send(200, {result: String(await tools[body.name](body.arguments, body.sandbox))});
      } catch (e) {
        if (e instanceof Refused) return send(200, {refused: e.message});
        throw e;
      }
    }
    send(404, {});
  } catch (e) {
    send(500, {error: FLAWED ? `${e.stack} ${recent}` : "internal error"});
  }
}).listen(Number(process.env.PORT || 8765), "127.0.0.1");
