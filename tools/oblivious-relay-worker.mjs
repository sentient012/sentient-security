// Oblivious directory relay for an INDEPENDENT operator (Cloudflare Workers / Deno Deploy / any fetch runtime).
// Deploy with GATEWAY_URL set to the directory gateway; nothing else is needed and nothing is stored or logged.
// The operator's name and relay URL go into the signed gateway key configuration (tools/directory-operator.mjs),
// after which Sentient can switch the policy to "relay-required". See docs/directory-operators.md.
import { createRelay } from "@sentient012/security/session/oblivious-directory";

const salt = crypto.getRandomValues(new Uint8Array(32));
let relay = null;
async function keyFor(addr) {
  const d = await crypto.subtle.digest("SHA-256", new Uint8Array([...salt, ...new TextEncoder().encode(addr || "unknown")]));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}
export default {
  async fetch(request, env) {
    if (request.method !== "POST") return new Response(null, { status: 405 });
    relay ||= createRelay({
      gatewayUrl: env.GATEWAY_URL,
      perClientPerMinute: Number(env.PER_CLIENT_PER_MINUTE || 60),
      fetch: async (url, init) => {
        const r = await fetch(url, { method: init.method, headers: init.headers, body: init.body });
        return { status: r.status, body: new Uint8Array(await r.arrayBuffer()) };
      },
    });
    const addr = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for")?.split(",")[0];
    const out = await relay(await keyFor(addr), new Uint8Array(await request.arrayBuffer()));
    return new Response(out.body.length ? out.body : null, { status: out.status, headers: { "cache-control": "no-store", "content-type": "message/ohttp-res" } });
  },
};
