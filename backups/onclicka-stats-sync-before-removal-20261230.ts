import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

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

function extractDate(row: unknown): string | null {
  if (!row || typeof row !== "object") return null;
  const obj = row as Record<string, unknown>;
  for (const key of ["date", "day", "report_date"]) {
    const value = obj[key];
    if (typeof value === "string" && /^\d{4}-\d{2}-\d{2}/.test(value)) return value.slice(0, 10);
  }
  return null;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "POST required" }), { status: 405, headers: cors });
  }

  try {
    const token = Deno.env.get("ONCLICKA_AGENT_TOKEN");
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const secretKeysRaw = Deno.env.get("SUPABASE_SECRET_KEYS");
    const legacyServiceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    let serviceKey = legacyServiceKey;
    if (!serviceKey && secretKeysRaw) {
      try { serviceKey = JSON.parse(secretKeysRaw).default; } catch { /* handled below */ }
    }
    if (!token || !supabaseUrl || !serviceKey) {
      return new Response(JSON.stringify({
        error: "Missing server configuration",
        configured: { onclickaToken: !!token, supabaseUrl: !!supabaseUrl, databaseKey: !!serviceKey }
      }), { status: 503, headers: cors });
    }

    const body = await req.json().catch(() => ({})) as Record<string, unknown>;
    const today = new Date().toISOString().slice(0, 10);
    const date1 = typeof body.date1 === "string" ? body.date1 : today;
    const date2 = typeof body.date2 === "string" ? body.date2 : date1;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date1) || !/^\d{4}-\d{2}-\d{2}$/.test(date2) || date1 > date2) {
      return new Response(JSON.stringify({ error: "Invalid date range; use YYYY-MM-DD and date1 <= date2" }), { status: 400, headers: cors });
    }

    const params = new URLSearchParams({
      date1, date2,
      fields: "date,impressions,clicks,money",
      filters: "device=Desktop,device=Tablet",
      orderBy: "-date",
      limit: "500",
      offset: "0",
    });
    const upstream = await fetch("https://partners.onclicka.com/backend/api/public/stats?" + params.toString(), {
      headers: { "Accept": "application/json", "X-AUTH-TOKEN": token },
      signal: AbortSignal.timeout(25000),
    });
    const responseText = await upstream.text();
    let payload: unknown;
    try { payload = JSON.parse(responseText); } catch {
      return new Response(JSON.stringify({ error: "OnClickA returned non-JSON", upstreamStatus: upstream.status }), { status: 502, headers: cors });
    }
    if (!upstream.ok) {
      return new Response(JSON.stringify({ error: "OnClickA request failed", upstreamStatus: upstream.status, details: payload }), { status: 502, headers: cors });
    }

    const rows = findRows(payload);
    if (!rows) {
      return new Response(JSON.stringify({
        success: true, saved: 0, date1, date2,
        message: "Connected to OnClickA, but its response structure needs mapping before storage.",
        responsePreview: payload
      }), { status: 200, headers: cors });
    }

    const records = [];
    for (const row of rows) {
      const serialized = JSON.stringify(row);
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(serialized));
      const key = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
      records.push({ external_key: key, report_date: extractDate(row), record: row, source_system: "onclicka", fetched_at: new Date().toISOString() });
    }

    let saved = 0;
    for (let i = 0; i < records.length; i += 100) {
      const batch = records.slice(i, i + 100);
      const write = await fetch(`${supabaseUrl}/rest/v1/onclicka_stats_archive?on_conflict=external_key`, {
        method: "POST",
        headers: {
          "apikey": serviceKey,
          "Authorization": `Bearer ${serviceKey}`,
          "Content-Type": "application/json",
          "Prefer": "resolution=merge-duplicates,return=minimal",
        },
        body: JSON.stringify(batch),
      });
      if (!write.ok) {
        const detail = await write.text();
        return new Response(JSON.stringify({ error: "Database write failed", status: write.status, detail, savedBeforeError: saved }), { status: 502, headers: cors });
      }
      saved += batch.length;
    }

    return new Response(JSON.stringify({
      success: true, saved, date1, date2,
      totals: rows.reduce((acc, item) => {
        if (item && typeof item === "object") {
          const row = item as Record<string, unknown>;
          for (const key of ["impressions", "clicks", "money"]) {
            const n = Number(row[key]);
            if (Number.isFinite(n)) acc[key] += n;
          }
        }
        return acc;
      }, { impressions: 0, clicks: 0, money: 0 }),
      source: "OnClickA Partners API"
    }), { status: 200, headers: cors });
  } catch (error) {
    return new Response(JSON.stringify({ error: error instanceof Error ? error.message : "Unexpected error" }), { status: 500, headers: cors });
  }
});