// Password lock for aneldabotes.com (Cloudflare Worker with static assets).
// Passwords are NOT stored here. They live in Cloudflare settings:
//   PASSWORDS       - Secret. Passwords separated by commas.
//   SESSION_SECRET  - Secret. Long random text; change it to log everyone out.
//   PASSWORD_GATE   - Text. "on" or "off". "off" opens the site to everyone.

const COOKIE = "site_pass";
const DAYS = 30;
const ALWAYS_OPEN = ["/favicon.png"];

export default {
  async fetch(request, env) {
    return handle(request, env, () => env.ASSETS.fetch(request));
  },
};

async function handle(request, env, next) {
  const url = new URL(request.url);

  if ((env.PASSWORD_GATE || "on").trim().toLowerCase() === "off") return next();
  if (ALWAYS_OPEN.includes(url.pathname)) return next();
  if (!env.PASSWORDS || !env.SESSION_SECRET) {
    return new Response("Site is locked: the password settings are missing in Cloudflare.", {
      status: 503,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  }

  // Handle the login form
  if (url.pathname === "/__login" && request.method === "POST") {
    const form = await request.formData();
    const pw = String(form.get("password") || "");
    const ticked = form.get("ok") === "yes";
    const back = safePath(String(form.get("next") || "/"));

    if (ticked && (await passwordMatches(pw, env.PASSWORDS))) {
      const expires = Date.now() + DAYS * 864e5;
      const token = expires + "." + (await sign(String(expires), env.SESSION_SECRET));
      return new Response(null, {
        status: 303,
        headers: {
          location: back,
          "set-cookie": `${COOKIE}=${token}; Path=/; Max-Age=${DAYS * 86400}; HttpOnly; Secure; SameSite=Lax`,
        },
      });
    }
    await new Promise((r) => setTimeout(r, 800)); // slows down guessing
    return loginPage(back, ticked ? "wrong" : "tick");
  }

  // Already unlocked?
  if (await validCookie(request, env.SESSION_SECRET)) return next();

  return loginPage(safePath(url.pathname + url.search), "");
}

function safePath(p) {
  return p.startsWith("/") && !p.startsWith("//") && !p.startsWith("/__login") ? p : "/";
}

async function sha(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return new Uint8Array(buf);
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function passwordMatches(pw, list) {
  const given = await sha(pw);
  let ok = false;
  for (const p of list.split(",")) {
    const want = p.trim();
    if (want && sameBytes(given, await sha(want))) ok = true;
  }
  return ok;
}

async function sign(text, secret) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function validCookie(request, secret) {
  const raw = request.headers.get("cookie") || "";
  const m = raw.match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)"));
  if (!m) return false;
  const [expires, sig] = m[1].split(".");
  if (!expires || !sig || Number(expires) < Date.now()) return false;
  const want = await sign(expires, secret);
  return sameBytes(new TextEncoder().encode(sig), new TextEncoder().encode(want));
}

function esc(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function loginPage(next, problem) {
  const msg =
    problem === "wrong" ? "That password didn't work. Try again." :
    problem === "tick" ? "Please tick the box to continue." : "";
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Anelda Botes – Welcome</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@500;600&family=Inter:wght@400;500&display=swap">
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;color:#1d1b2e;
font:400 17px/1.6 Inter,system-ui,sans-serif;background:linear-gradient(160deg,#f7f6fb,#e9e7f3 60%,#f3eef6);overflow:hidden}
.orb{position:fixed;border-radius:50%;z-index:0;pointer-events:none;
background:radial-gradient(circle at 30% 26%,#fff 0 5%,rgba(255,255,255,0) 14%),radial-gradient(circle at 35% 32%,var(--a),var(--b) 58%,var(--c));
box-shadow:-34px 44px 60px rgba(90,80,140,.22),inset -12px -16px 34px rgba(255,255,255,.4)}
.o1{width:min(34vw,340px);aspect-ratio:1;right:-6%;top:6%;--a:#7be3d4;--b:#a98ae0;--c:#e7a4d9}
.o2{width:min(24vw,220px);aspect-ratio:1;left:-5%;bottom:10%;--a:#ffd6a8;--b:#e9a5d6;--c:#b9b0f0}
.card{position:relative;z-index:1;width:100%;max-width:400px;padding:36px 30px;border-radius:28px;text-align:center;
background:rgba(255,255,255,.42);border:1px solid rgba(255,255,255,.8);
backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);box-shadow:0 20px 50px rgba(90,80,140,.15)}
h1{font:600 clamp(30px,8vw,42px)/1.05 "Cormorant Garamond",Georgia,serif;letter-spacing:.04em;text-transform:uppercase;margin:0 0 8px;color:#2a2745}
p{margin:0 0 20px;color:#4c4a63;font-size:15px}
input[type=password]{width:100%;padding:12px 16px;border-radius:999px;border:1px solid rgba(255,255,255,.9);
background:rgba(255,255,255,.7);font:inherit;color:inherit;text-align:center}
label{display:flex;gap:10px;align-items:center;justify-content:center;margin:16px 0;font-size:15px;cursor:pointer}
input[type=checkbox]{width:18px;height:18px;accent-color:#5b45c4}
button{padding:10px 28px;border-radius:999px;border:1px solid rgba(255,255,255,.9);background:#2a2745;color:#fff;font:500 15px Inter,system-ui,sans-serif;cursor:pointer}
button:hover{background:#5b45c4}
:focus-visible{outline:3px solid #5b45c4;outline-offset:3px}
.err{color:#a3245a;font-weight:500;margin:14px 0 0}
</style>
</head>
<body>
<i class="orb o1" aria-hidden="true"></i><i class="orb o2" aria-hidden="true"></i>
<form class="card" method="post" action="/__login">
<h1>Anelda Botes</h1>
<p>This site is private. Please enter the password you were given.</p>
<input type="hidden" name="next" value="${esc(next)}">
<input type="password" name="password" aria-label="Password" placeholder="Password" required autofocus autocomplete="current-password">
<label><input type="checkbox" name="ok" value="yes" required> Thanks, I got it.</label>
<button type="submit">Enter</button>
${msg ? `<p class="err" role="alert">${msg}</p>` : ""}
</form>
</body>
</html>`;
  return new Response(html, {
    status: 401,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" },
  });
}
