import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const ADMIN_GATEWAY = "https://vuszqzgldbsscuxdfhdz.supabase.co/functions/v1/aqx-admin-gateway";
const ALLOWED_ORIGIN = "https://control.alqurmanix.com";
const cors = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : "null",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
});
const json = (body: unknown, status = 200, origin: string | null = null) =>
  new Response(JSON.stringify(body), { status, headers: cors(origin) });
function findRows(payload: unknown): unknown[] | null {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== "object") return null;
  const obj = payload as Record<string, unknown>;
  for (const key of ["data", "results", "rows", "stats", "items"]) {
    const value = obj[key];
    if (Array.isArray(value)) return value;
    if (value && typeof value === "object") {
      const nested = findRows(value);
      if (nested) return nested;
    }
  }
  return null;
}
function rowDate(row: unknown): string | null {
  if (!row || typeof row !== "object") return null;
  const obj = row as Record<string, unknown>;
  for (const key of ["date", "day", "report_date"]) {
    const value = obj[key];
    if (typeof value === "string" && /^\d{4}-\d{2}-\d{2}/.test(value)) return value.slice(0, 10);
  }
  return null;
}
function validDate(s: unknown): s is string {
  return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s);
}
async function requireAdmin(req: Request) {
  const authorization = req.headers.get("authorization") || "";
  if (!/^Bearer\s+\S+/i.test(authorization)) return false;
  const response = await fetch(ADMIN_GATEWAY, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": authorization },
    body: JSON.stringify({ action: "session.validate" }),
    signal: AbortSignal.timeout(12000),
  });
  if (!response.ok) return false;
  const result = await response.json().catch(() => null);
  // The central gateway is the authorization authority; its explicit ok=true
  // already means session_check accepted the live admin session.
  return result?.ok === true;
}
Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(origin) });
  if (origin !== ALLOWED_ORIGIN) return json({ success: false, error: "ORIGIN_NOT_ALLOWED" }, 403, origin);
  if (req.method !== "POST") return json({ success: false, error: "POST_REQUIRED" }, 405, origin);
  try {
    if (!(await requireAdmin(req))) return json({ success: false, error: "ADMIN_SESSION_INVALID_OR_FORBIDDEN" }, 403, origin);
    const token = Deno.env.get("ONCLICKA_AGENT_TOKEN");
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const secretKeysRaw = Deno.env.get("SUPABASE_SECRET_KEYS");
    let serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!serviceKey && secretKeysRaw) {
      try { serviceKey = JSON.parse(secretKeysRaw).default; } catch { /* handled below */ }
    }
    if (!token || !supabaseUrl || !serviceKey) {
      return json({ success: false, error: "SERVER_CONFIGURATION_MISSING" }, 503, origin);
    }
    const body = await req.json().catch(() => ({})) as Record<string, unknown>;
    const action = typeof body.action === "string" ? body.action : "stats";
    const today = new Date().toISOString().slice(0, 10);
    const date1 = validDate(body.date1) ? body.date1 : new Date(Date.now() - 29 * 86400000).toISOString().slice(0, 10);
    const date2 = validDate(body.date2) ? body.date2 : today;
    if (date1 > date2) return json({ success: false, error: "INVALID_DATE_RANGE" }, 400, origin);
    if (action === "spots") {
      const spotsUrl = new URL("https://partners.onclicka.com/backend/api/public/user-spots");
      spotsUrl.searchParams.set("token", token);
      const upstream = await fetch(spotsUrl.toString(), {
        method: "GET",
        headers: { "Accept": "application/json" },
        signal: AbortSignal.timeout(25000),
      });
      const responseText = await upstream.text();
      let payload: unknown;
      try { payload = JSON.parse(responseText); } catch {
        return json({ success: false, error: "ONCLICKA_SPOTS_NON_JSON", upstreamStatus: upstream.status, responsePreview: responseText.slice(0, 1200) }, 502, origin);
      }
      if (!upstream.ok) {
        return json({ success: false, error: "ONCLICKA_SPOTS_REQUEST_FAILED", upstreamStatus: upstream.status, details: payload }, 502, origin);
      }
      return json({ success: true, action, upstreamStatus: upstream.status, data: payload, source: "OnClickA user-spots" }, 200, origin);
    }
    if (action === "sync") {
      const params = new URLSearchParams({
        date1, date2, fields: "date,impressions,clicks,money",
        filters: "device=Desktop,device=Tablet", orderBy: "-date", limit: "500", offset: "0",
      });
      const upstream = await fetch("https://partners.onclicka.com/backend/api/public/stats?" + params.toString(), {
        headers: { "Accept": "application/json", "X-AUTH-TOKEN": token },
        signal: AbortSignal.timeout(25000),
      });
      const text = await upstream.text();
      let payload: unknown;
      try { payload = JSON.parse(text); } catch {
        return json({ success: false, error: "ONCLICKA_NON_JSON", upstreamStatus: upstream.status }, 502, origin);
      }
      if (!upstream.ok) return json({ success: false, error: "ONCLICKA_REQUEST_FAILED", upstreamStatus: upstream.status, details: payload }, 502, origin);
      const rows = findRows(payload);
      if (!rows) return json({ success: false, error: "ONCLICKA_RESPONSE_SHAPE_UNRECOGNIZED", responsePreview: payload }, 502, origin);
      const records = [];
      for (const row of rows) {
        const serialized = JSON.stringify(row);
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(serialized));
        const key = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, "0")).join("");
        records.push({ external_key: key, report_date: rowDate(row), record: row, source_system: "onclicka", fetched_at: new Date().toISOString() });
      }
      let saved = 0;
      for (let i = 0; i < records.length; i += 100) {
        const batch = records.slice(i, i + 100);
        const write = await fetch(`${supabaseUrl}/rest/v1/onclicka_stats_archive?on_conflict=external_key`, {
          method: "POST",
          headers: { "apikey": serviceKey, "Authorization": `Bearer ${serviceKey}`, "Content-Type": "application/json", "Prefer": "resolution=merge-duplicates,return=minimal" },
          body: JSON.stringify(batch),
        });
        if (!write.ok) return json({ success: false, error: "DATABASE_WRITE_FAILED", status: write.status, detail: await write.text(), savedBeforeError: saved }, 502, origin);
        saved += batch.length;
      }
      const totals = rows.reduce((acc, item) => {
        if (item && typeof item === "object") {
          const row = item as Record<string, unknown>;
          for (const key of ["impressions", "clicks", "money"]) {
            const n = Number(row[key]); if (Number.isFinite(n)) acc[key] += n;
          }
        }
        return acc;
      }, { impressions: 0, clicks: 0, money: 0 });
      return json({ success: true, action, saved, rows: rows.length, date1, date2, totals, records: rows.slice(0, 200).map((item) => { const r = item && typeof item === "object" ? item as Record<string, unknown> : {}; return { date: rowDate(item), impressions: Number(r.impressions) || 0, clicks: Number(r.clicks) || 0, money: Number(r.money) || 0 }; }), source: "OnClickA Partners API" }, 200, origin);
    }
    if (action === "stats") {
      const query = new URLSearchParams({
        select: "id,report_date,record,fetched_at",
        and: `(report_date.gte.${date1},report_date.lte.${date2})`,
        order: "report_date.desc",
        limit: "5000",
      });
      const response = await fetch(`${supabaseUrl}/rest/v1/onclicka_stats_archive?${query.toString()}`, {
        headers: { "apikey": serviceKey, "Authorization": `Bearer ${serviceKey}` },
      });
      if (!response.ok) return json({ success: false, error: "DATABASE_READ_FAILED", detail: await response.text() }, 502, origin);
      const rows = await response.json();
      const totals = rows.reduce((acc: { impressions: number; clicks: number; money: number }, item: Record<string, unknown>) => {
        const row = item.record && typeof item.record === "object" ? item.record as Record<string, unknown> : {};
        for (const key of ["impressions", "clicks", "money"] as const) {
          const n = Number(row[key]); if (Number.isFinite(n)) acc[key] += n;
        }
        return acc;
      }, { impressions: 0, clicks: 0, money: 0 });
      return json({ success: true, action, date1, date2, count: rows.length, totals, rows }, 200, origin);
    }
    return json({ success: false, error: "UNKNOWN_ACTION" }, 400, origin);
  } catch (error) {
    return json({ success: false, error: error instanceof Error ? error.message : "UNEXPECTED_ERROR" }, 500, origin);
  }
});