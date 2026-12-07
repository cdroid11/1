import { getDatabase } from "@netlify/database";
import { randomBytes, createHash, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const db = getDatabase();
const scrypt = promisify(scryptCallback);
const COOKIE = "pmgo_session";
const SESSION_DAYS = 30;

function json(body, status = 200, headers = {}) {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
}
function parseCookies(header = "") {
  return Object.fromEntries(header.split(";").map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf("="); return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
  }));
}
function cookieHeader(token, maxAge = SESSION_DAYS * 86400) {
  return `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function hashToken(token) { return createHash("sha256").update(token).digest("hex"); }
function safeEqual(a, b) {
  const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  return aa.length === bb.length && timingSafeEqual(aa, bb);
}
async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const derived = await scrypt(password, salt, 64);
  return `${salt}:${Buffer.from(derived).toString("hex")}`;
}
async function verifyPassword(password, stored) {
  const [salt, expected] = String(stored || "").split(":");
  if (!salt || !expected) return false;
  const actual = Buffer.from(await scrypt(password, salt, 64)).toString("hex");
  return safeEqual(actual, expected);
}
async function body(req) {
  const text = await req.text();
  if (text.length > 2_000_000) throw new Error("Dados enviados excedem o limite permitido.");
  return text ? JSON.parse(text) : {};
}
function cleanUser(row) { return { id: row.id, username: row.username, role: row.role, active: row.active }; }
async function createSession(userId) {
  const token = randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000);
  await db.sql`INSERT INTO pmgo_sessions (token_hash, user_id, expires_at) VALUES (${hashToken(token)}, ${userId}, ${expires.toISOString()})`;
  return token;
}
async function currentUser(req) {
  const token = parseCookies(req.headers.get("cookie") || "")[COOKIE];
  if (!token) return null;
  const rows = await db.sql`SELECT u.id, u.username, u.role, u.active FROM pmgo_sessions s JOIN pmgo_users u ON u.id=s.user_id WHERE s.token_hash=${hashToken(token)} AND s.expires_at > NOW() LIMIT 1`;
  if (!rows[0] || !rows[0].active) return null;
  return { ...cleanUser(rows[0]), token };
}
function unauthorized() { return json({ error: "Faça login para continuar." }, 401); }
function forbidden() { return json({ error: "Acesso permitido somente ao administrador." }, 403); }

export const config = { path: "/api/*" };

export default async (req) => {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method.toUpperCase();
  try {
    if (path === "/api/auth/status" && method === "GET") {
      const rows = await db.sql`SELECT COUNT(*)::int AS count FROM pmgo_users`;
      return json({ initialized: Number(rows[0]?.count || 0) > 0 });
    }

    if (path === "/api/auth/setup" && method === "POST") {
      const input = await body(req);
      const secret = process.env.PMGO_SETUP_SECRET || "";
      if (!secret) return json({ error: "A variável PMGO_SETUP_SECRET não está configurada no Netlify." }, 503);
      if (!safeEqual(input.setupSecret || "", secret)) return json({ error: "A chave inicial do Netlify está incorreta." }, 401);
      const username = String(input.username || "").trim().toLowerCase();
      const password = String(input.password || "");
      if (!/^[a-z0-9._-]{3,24}$/.test(username)) return json({ error: "Use um usuário de 3 a 24 caracteres: letras, números, ponto, hífen ou sublinhado." }, 400);
      if (password.length < 12) return json({ error: "A senha do administrador precisa ter pelo menos 12 caracteres." }, 400);
      const existing = await db.sql`SELECT COUNT(*)::int AS count FROM pmgo_users`;
      if (Number(existing[0]?.count || 0) !== 0) return json({ error: "A conta administradora já foi configurada. Entre com seu usuário e senha." }, 409);
      const id = randomBytes(16).toString("hex");
      await db.sql`INSERT INTO pmgo_users (id, username, password_hash, role, active) VALUES (${id}, ${username}, ${await hashPassword(password)}, 'admin', TRUE)`;
      const token = await createSession(id);
      return json({ ok: true }, 201, { "Set-Cookie": cookieHeader(token) });
    }

    if (path === "/api/auth/login" && method === "POST") {
      const input = await body(req);
      const username = String(input.username || "").trim().toLowerCase();
      const rows = await db.sql`SELECT id, username, password_hash, role, active FROM pmgo_users WHERE username=${username} LIMIT 1`;
      const user = rows[0];
      if (!user || !user.active || !(await verifyPassword(String(input.password || ""), user.password_hash))) return json({ error: "Usuário ou senha incorretos." }, 401);
      const token = await createSession(user.id);
      return json({ user: cleanUser(user) }, 200, { "Set-Cookie": cookieHeader(token) });
    }

    if (path === "/api/auth/logout" && method === "POST") {
      const token = parseCookies(req.headers.get("cookie") || "")[COOKIE];
      if (token) await db.sql`DELETE FROM pmgo_sessions WHERE token_hash=${hashToken(token)}`;
      return json({ ok: true }, 200, { "Set-Cookie": cookieHeader("", 0) });
    }

    const user = await currentUser(req);
    if (path === "/api/auth/me" && method === "GET") return user ? json({ user: cleanUser(user) }) : unauthorized();
    if (!user) return unauthorized();

    if (path === "/api/data" && method === "GET") {
      const rows = await db.sql`SELECT data FROM pmgo_user_data WHERE user_id=${user.id} LIMIT 1`;
      return json({ data: rows[0]?.data ?? null });
    }
    if (path === "/api/data" && method === "PUT") {
      const input = await body(req);
      if (!input.data || typeof input.data !== "object" || Array.isArray(input.data)) return json({ error: "Formato de dados inválido." }, 400);
      const serialized = JSON.stringify(input.data);
      await db.sql`INSERT INTO pmgo_user_data (user_id, data, updated_at) VALUES (${user.id}, ${serialized}::jsonb, NOW()) ON CONFLICT (user_id) DO UPDATE SET data=EXCLUDED.data, updated_at=NOW()`;
      return json({ ok: true });
    }

    if (path === "/api/admin/users" && user.role === "admin" && method === "GET") {
      const rows = await db.sql`SELECT id, username, role, active FROM pmgo_users ORDER BY created_at ASC`;
      return json({ users: rows.map(cleanUser) });
    }
    if (path === "/api/admin/users" && user.role === "admin" && method === "POST") {
      const input = await body(req);
      const username = String(input.username || "").trim().toLowerCase();
      const password = String(input.password || "");
      if (!/^[a-z0-9._-]{3,24}$/.test(username)) return json({ error: "Nome de usuário inválido (3 a 24 caracteres)." }, 400);
      if (password.length < 12) return json({ error: "A senha precisa ter pelo menos 12 caracteres." }, 400);
      const id = randomBytes(16).toString("hex");
      try {
        await db.sql`INSERT INTO pmgo_users (id, username, password_hash, role, active) VALUES (${id}, ${username}, ${await hashPassword(password)}, 'student', TRUE)`;
      } catch (e) {
        if (String(e.message).toLowerCase().includes("unique")) return json({ error: "Esse nome de usuário já existe." }, 409);
        throw e;
      }
      return json({ ok: true }, 201);
    }
    const toggle = path.match(/^\/api\/admin\/users\/([a-f0-9]+)$/);
    if (toggle && user.role === "admin" && method === "PATCH") {
      const input = await body(req);
      const targetId = toggle[1];
      await db.sql`UPDATE pmgo_users SET active=${Boolean(input.active)} WHERE id=${targetId} AND role='student'`;
      if (!input.active) await db.sql`DELETE FROM pmgo_sessions WHERE user_id=${targetId}`;
      return json({ ok: true });
    }
    if (path.startsWith("/api/admin/")) return user.role === "admin" ? json({ error: "Rota administrativa não encontrada." }, 404) : forbidden();
    return json({ error: "Rota não encontrada." }, 404);
  } catch (error) {
    console.error("Erro na API Mentoria PMGO:", error);
    if (error instanceof SyntaxError) return json({ error: "Não foi possível interpretar os dados enviados." }, 400);
    return json({ error: "Erro interno no servidor. Verifique os logs do Netlify." }, 500);
  }
};
