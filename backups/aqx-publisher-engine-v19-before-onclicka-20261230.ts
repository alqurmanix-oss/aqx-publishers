import "jsr:@supabase/functions-js/edge-runtime.d.ts";

const ORIGIN = "https://publishers.alqurmanix.com";
const IDENTITY_BRIDGE = "https://fkiokwwztbyztleeuwks.supabase.co/functions/v1/aqx-publisher-identity-bridge";
const encoder = new TextEncoder();

function json(body: unknown, status = 200, origin: string | null = null) {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Pragma": "no-cache",
      "Vary": "Origin",
      ...(origin === ORIGIN ? {
        "Access-Control-Allow-Origin": ORIGIN,
        "Access-Control-Allow-Headers": "content-type, x-aqx-service-session, x-request-id",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      } : {}),
    },
  });
}

function randomHex(bytes = 32): string {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(value).map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function cleanText(value: unknown, max = 160): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}
function validUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}
function normalizeDomain(value: string): string {
  const raw = value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/$/, "");
  if (!raw || raw.length > 253 || raw.includes("/") || raw.includes(":") || raw.includes("@")) return "";
  const host = raw.startsWith("www.") ? raw.slice(4) : raw;
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) return "";
  return host;
}
function originForDomain(domain: string): string {
  return "https://" + domain;
}
const supabaseUrl = Deno.env.get("SUPABASE_URL") || "";
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
function restUrl(path: string): string {
  return supabaseUrl.replace(/\/$/, "") + "/rest/v1/" + path;
}
async function db(path: string, method = "GET", body?: unknown, prefer?: string) {
  if (!supabaseUrl || !serviceKey) throw new Error("BACKEND_NOT_CONFIGURED");
  const headers: Record<string,string> = {
    "apikey": serviceKey,
    "Authorization": "Bearer " + serviceKey,
    "Content-Type": "application/json",
  };
  if (prefer) headers["Prefer"] = prefer;
  const response = await fetch(restUrl(path), {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!response.ok) {
    const error = new Error("DATABASE_OPERATION_FAILED");
    (error as any).status = response.status;
    (error as any).details = data;
    throw error;
  }
  return data;
}
async function rpc(name: string, args: Record<string,unknown>) {
  return await db("rpc/" + name, "POST", args);
}
async function authenticate(req: Request) {
  const token = req.headers.get("x-aqx-service-session") || "";
  if (token.length < 40 || token.length > 200) return null;
  const response = await fetch(IDENTITY_BRIDGE, {
    method: "POST",
    headers: { "Origin": ORIGIN, "x-aqx-service-session": token },
  });
  if (!response.ok) return null;
  const identity = await response.json();
  if (identity?.valid !== true || !validUuid(identity?.aqx_user_id)) return null;
  return { userId: identity.aqx_user_id as string };
}
async function authenticateAdmin(req: Request) {
  const token = req.headers.get("x-aqx-service-session") || "";
  if (token.length < 40 || token.length > 200) return null;
  const response = await fetch(IDENTITY_BRIDGE, {
    method: "POST",
    headers: {
      "Origin": ORIGIN,
      "x-aqx-service-session": token,
      "x-aqx-bridge-mode": "admin",
    },
  });
  if (!response.ok) return null;
  const identity = await response.json();
  if (identity?.valid !== true || !validUuid(identity?.aqx_user_id) ||
      identity?.admin_role !== "owner") return null;
  return { userId: identity.aqx_user_id as string, role: identity.admin_role as string };
}
async function ownedAccount(userId: string) {
  const rows = await db("publisher_accounts?select=*&aqx_user_id=eq." + encodeURIComponent(userId) + "&limit=1");
  return Array.isArray(rows) ? rows[0] ?? null : null;
}
async function audit(userId: string, publisherId: string, action: string, entityType: string, entityId: string | null, details: Record<string,unknown> = {}) {
  await db("publisher_audit_log", "POST", {
    actor_aqx_user_id: userId, publisher_id: publisherId, action,
    entity_type: entityType, entity_id: entityId, request_id: crypto.randomUUID(),
    details,
  }, "return=minimal");
}
async function propertyOwned(propertyId: string, publisherId: string) {
  if (!validUuid(propertyId)) return null;
  const rows = await db("publisher_properties?select=*&id=eq." + propertyId + "&publisher_id=eq." + publisherId + "&limit=1");
  return Array.isArray(rows) ? rows[0] ?? null : null;
}
function allowedPayoutMethod(value: string) {
  return ["bank_transfer","mobile_wallet","binance","other"].includes(value);
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (req.method === "OPTIONS") {
    if (origin !== ORIGIN) return json({ error: "ORIGIN_NOT_ALLOWED" }, 403, origin);
    return json({}, 204, origin);
  }
  if (origin !== ORIGIN) return json({ error: "ORIGIN_NOT_ALLOWED" }, 403, origin);
  if (!["GET","POST"].includes(req.method)) return json({ error: "METHOD_NOT_ALLOWED" }, 405, origin);

  const pathname = new URL(req.url).pathname;
  const path = pathname.replace(/^\/functions\/v1\/aqx-publisher-engine(?=\/|$)/, "").replace(/^\/publisher-engine(?=\/|$)/, "").replace(/\/$/, "") || "/";
  const requestId = req.headers.get("x-request-id") || crypto.randomUUID();

  try {
    const identity = await authenticate(req);
    if (!identity) return json({ error: "AQX_SESSION_INVALID_OR_EXPIRED" }, 401, origin);
    const userId = identity.userId;
    if (path.startsWith("/v1/admin/")) {
      // The admin branch below revalidates the same service token against central-admin authorization.
    }
    let account = await ownedAccount(userId);

    if (path.startsWith("/v1/admin/")) {
      const admin = await authenticateAdmin(req);
      if (!admin) return json({ error: "AQX_CENTRAL_ADMIN_REQUIRED" }, 403, origin);

      if (req.method === "GET" && path === "/v1/admin/queue") {
        const [accounts, properties, units, integrations, payoutProfiles, payoutRequests] = await Promise.all([
          db("publisher_accounts?select=id,display_name,account_kind,country_code,status,verification_status,created_at&status=in.(pending,under_review)&order=created_at.asc&limit=200"),
          db("publisher_properties?select=id,publisher_id,property_name,canonical_domain,property_type,status,ownership_verification_status,created_at&status=eq.pending&order=created_at.asc&limit=200"),
          db("publisher_ad_units?select=id,property_id,unit_name,format,status,created_at&status=in.(draft,pending_review)&order=created_at.asc&limit=200"),
          db("publisher_integrations?select=id,publisher_id,property_id,integration_type,public_key,status,created_at&status=eq.pending&order=created_at.asc&limit=200"),
          db("publisher_payout_profiles?select=id,publisher_id,payout_method,provider,country_code,currency,status,created_at&status=eq.pending&order=created_at.asc&limit=200"),
          db("publisher_payout_requests?select=id,publisher_id,payout_profile_id,amount,currency,status,created_at&status=in.(requested,under_review,approved,processing)&order=created_at.asc&limit=200"),
        ]);
        return json({ accounts, properties, ad_units: units, integrations, payout_profiles: payoutProfiles, payout_requests: payoutRequests }, 200, origin);
      }

      if (req.method === "POST" && path === "/v1/admin/reviews") {
        const body = await req.json().catch(() => null);
        const type = cleanText(body?.entity_type, 32);
        const entityId = cleanText(body?.entity_id, 40);
        const decision = cleanText(body?.decision, 20);
        const reason = cleanText(body?.reason_code, 80) || null;
        const notes = cleanText(body?.reviewer_notes, 1000) || null;
        if (!validUuid(entityId) ||
            !["account","property","ad_unit","integration","payout_profile"].includes(type) ||
            !["approved","rejected","restricted"].includes(decision)) {
          return json({ error: "INVALID_REVIEW_INPUT" }, 400, origin);
        }

        const result = await rpc("publisher_admin_review", {
          p_entity_type: type,
          p_entity_id: entityId,
          p_decision: decision,
          p_actor_aqx_user_id: admin.userId,
          p_reason_code: reason,
          p_reviewer_notes: notes,
        });
        if (result?.success !== true) {
          const status = result?.error === "INVALID_REVIEW_INPUT" ? 400 : 409;
          return json(result, status, origin);
        }
        return json(result, 200, origin);
      }

      if (req.method === "POST" && path === "/v1/admin/manage-entity") {
        const body = await req.json().catch(() => null);
        const entityType = cleanText(body?.entity_type, 32);
        const entityId = cleanText(body?.entity_id, 40);
        const action = cleanText(body?.action, 24);
        const notes = cleanText(body?.notes, 1000) || null;
        const allowed: Record<string,string[]> = {
          account: ["suspend","reactivate"],
          property: ["suspend","reactivate","archive"],
          ad_unit: ["pause","resume","archive"],
          integration: ["revoke"],
          payout_profile: ["disable","enable"],
        };
        if (!validUuid(entityId) || !allowed[entityType]?.includes(action)) {
          return json({ error: "INVALID_MANAGEMENT_INPUT" }, 400, origin);
        }
        const result = await rpc("publisher_admin_manage_entity", {
          p_entity_type: entityType,
          p_entity_id: entityId,
          p_action: action,
          p_actor_aqx_user_id: admin.userId,
          p_notes: notes,
        });
        if (result?.success !== true) {
          const status = result?.error === "ENTITY_NOT_FOUND" ? 404 :
            result?.error === "INVALID_MANAGEMENT_INPUT" ? 400 : 409;
          return json(result, status, origin);
        }
        return json(result, 200, origin);
      }

      const payoutStatusMatch = path.match(/^\/v1\/admin\/payout-requests\/([0-9a-f-]+)\/status$/i);
      if (req.method === "POST" && payoutStatusMatch) {
        const body = await req.json().catch(() => null);
        const status = cleanText(body?.status, 24);
        const referenceHash = cleanText(body?.external_reference_hash, 64) || null;
        const notes = cleanText(body?.notes, 1000) || null;
        const result = await rpc("publisher_finalize_payout_request", {
          p_request_id: payoutStatusMatch[1],
          p_new_status: status,
          p_actor_aqx_user_id: admin.userId,
          p_external_reference_hash: referenceHash,
          p_notes: notes,
        });
        return json(result, result?.success ? 200 : 409, origin);
      }
      return json({ error: "ADMIN_ROUTE_NOT_FOUND" }, 404, origin);
    }

    if (req.method === "POST" && path === "/v1/account") {
      const body = await req.json().catch(() => null);
      const displayName = cleanText(body?.display_name, 120);
      const accountKind = cleanText(body?.account_kind, 20) || "individual";
      const country = cleanText(body?.country_code, 2).toUpperCase();
      if (displayName.length < 2 || !["individual","business"].includes(accountKind) || (country && !/^[A-Z]{2}$/.test(country))) {
        return json({ error: "INVALID_ACCOUNT_INPUT" }, 400, origin);
      }
      if (account) return json({ account, already_exists: true }, 200, origin);
      const created = await db("publisher_accounts", "POST", {
        aqx_user_id: userId, account_kind: accountKind, display_name: displayName,
        legal_name: cleanText(body?.legal_name, 160) || null,
        contact_email: cleanText(body?.contact_email, 254).toLowerCase() || null,
        country_code: country || null,
      }, "return=representation");
      account = Array.isArray(created) ? created[0] : null;
      if (!account) throw new Error("ACCOUNT_CREATE_FAILED");
      await audit(userId, account.id, "publisher_account_created", "publisher_account", account.id);
      return json({ account }, 201, origin);
    }

    if (!account && path !== "/v1/account") {
      return json({ error: "PUBLISHER_ACCOUNT_REQUIRED" }, 409, origin);
    }
    if (account && ["suspended","closed","rejected"].includes(account.status)) {
      return json({ error: "PUBLISHER_ACCOUNT_RESTRICTED" }, 403, origin);
    }

    if (req.method === "GET" && path === "/v1/account") {
      return json({ account }, 200, origin);
    }

    if (req.method === "GET" && path === "/v1/overview") {
      const [properties, units, integrations, metrics, ledger, reviews, payoutRequests] = await Promise.all([
        db("publisher_properties?select=id,property_name,property_type,canonical_domain,app_identifier,primary_url,country_code,status,ownership_verification_status,created_at&publisher_id=eq." + account.id + "&order=created_at.desc"),
        db("publisher_ad_units?select=id,property_id,unit_name,unit_code,placement_key,format,width_px,height_px,floor_cpm,allowed_categories,status,created_at&property_id=in.(" +
          (await db("publisher_properties?select=id&publisher_id=eq." + account.id)).map((x:any)=>x.id).join(",") + ")&order=created_at.desc").catch(()=>[]),
        db("publisher_integrations?select=id,property_id,integration_type,public_key,allowed_origins,status,created_at,last_used_at&publisher_id=eq." + account.id + "&order=created_at.desc"),
        db("publisher_daily_metrics?select=metric_date,requests,impressions,qualified_impressions,clicks,invalid_events,gross_revenue,publisher_revenue,currency&publisher_id=eq." + account.id + "&order=metric_date.desc&limit=90"),
        db("publisher_earnings_ledger?select=entry_type,amount,currency,entry_status,occurred_at&publisher_id=eq." + account.id + "&order=occurred_at.desc&limit=100"),
        db("publisher_reviews?select=review_type,decision,reason_code,reviewer_notes,created_at&publisher_id=eq." + account.id + "&order=created_at.desc&limit=50"),
        db("publisher_payout_requests?select=id,payout_profile_id,amount,currency,status,created_at,updated_at&publisher_id=eq." + account.id + "&order=created_at.desc&limit=50"),
      ]);
      return json({ account, properties, ad_units: units, integrations, metrics, earnings_ledger: ledger, reviews, payout_requests: payoutRequests }, 200, origin);
    }

    if (req.method === "POST" && path === "/v1/properties") {
      const body = await req.json().catch(() => null);
      const type = cleanText(body?.property_type, 24);
      const name = cleanText(body?.property_name, 140);
      const domain = normalizeDomain(cleanText(body?.canonical_domain, 260));
      const url = cleanText(body?.primary_url, 2048);
      let safeUrl = "";
      if (url) {
        try {
          const parsed = new URL(url);
          const host = parsed.hostname.toLowerCase();
          const domainMatches = domain && (host === domain || host.endsWith("." + domain));
          if (parsed.protocol !== "https:" || parsed.username || parsed.password ||
              parsed.port || parsed.hash || parsed.href.length > 2048 ||
              ((type === "website" || type === "blog") && !domainMatches)) {
            return json({ error: "INVALID_PROPERTY_INPUT" }, 400, origin);
          }
          safeUrl = parsed.toString();
        } catch {
          return json({ error: "INVALID_PROPERTY_INPUT" }, 400, origin);
        }
      }
      const propertyCountry = cleanText(body?.country_code, 2).toUpperCase();
      if (!["website","blog","mobile_app","other"].includes(type) || name.length < 2 ||
          ((type === "website" || type === "blog") && !domain) ||
          (propertyCountry && !/^[A-Z]{2}$/.test(propertyCountry))) {
        return json({ error: "INVALID_PROPERTY_INPUT" }, 400, origin);
      }
      const created = await db("publisher_properties", "POST", {
        publisher_id: account.id, property_type: type, property_name: name,
        canonical_domain: domain || null, primary_url: safeUrl || (domain ? originForDomain(domain) : null),
        app_identifier: cleanText(body?.app_identifier, 180) || null,
        country_code: propertyCountry || null,
        metadata: {},
      }, "return=representation");
      const property = created?.[0];
      await audit(userId, account.id, "publisher_property_created", "property", property.id);
      return json({ property }, 201, origin);
    }

    const startMatch = path.match(/^\/v1\/properties\/([0-9a-f-]+)\/verification\/start$/i);
    if (req.method === "POST" && startMatch) {
      const property = await propertyOwned(startMatch[1], account.id);
      if (!property || !property.canonical_domain) return json({ error: "PROPERTY_NOT_FOUND_OR_DOMAIN_REQUIRED" }, 404, origin);
      const token = "aqx-publisher-verification=" + randomHex(32);
      const challengeName = "_aqx-publisher-verification." + property.canonical_domain;
      const created = await db("publisher_ownership_challenges", "POST", {
        publisher_id: account.id, property_id: property.id, method: "dns_txt",
        challenge_hash: await sha256(token), challenge_name: challengeName,
        expires_at: new Date(Date.now() + 24*60*60*1000).toISOString(),
      }, "return=representation");
      return json({
        challenge_id: created?.[0]?.id,
        method: "dns_txt",
        record_type: "TXT",
        record_name: challengeName,
        record_value: token,
        expires_at: created?.[0]?.expires_at,
      }, 201, origin);
    }

    const verifyMatch = path.match(/^\/v1\/properties\/([0-9a-f-]+)\/verification\/check$/i);
    if (req.method === "POST" && verifyMatch) {
      const property = await propertyOwned(verifyMatch[1], account.id);
      if (!property || !property.canonical_domain) return json({ error: "PROPERTY_NOT_FOUND_OR_DOMAIN_REQUIRED" }, 404, origin);
      const challenges = await db("publisher_ownership_challenges?select=*&property_id=eq." + property.id +
        "&publisher_id=eq." + account.id + "&verified_at=is.null&expires_at=gt." + encodeURIComponent(new Date().toISOString()) +
        "&order=created_at.desc&limit=1");
      const challenge = challenges?.[0];
      if (!challenge) return json({ error: "NO_ACTIVE_VERIFICATION_CHALLENGE" }, 409, origin);
      if (challenge.attempts >= 10) return json({ error: "VERIFICATION_ATTEMPTS_EXHAUSTED" }, 429, origin);
      let txt: string[] = [];
      try {
        const answers = await Deno.resolveDns(challenge.challenge_name, "TXT");
        txt = (answers as unknown[]).map((v:any)=>Array.isArray(v) ? v.join("") : String(v));
      } catch { txt = []; }
      // Compare the supplied DNS TXT value by hash; the expected token itself is never stored.
      let verified = false;
      for (const value of txt) {
        if (await sha256(value.replace(/^"|"$/g, "")) === challenge.challenge_hash) verified = true;
      }
      await db("publisher_ownership_challenges?id=eq." + challenge.id, "PATCH", {
        attempts: challenge.attempts + 1,
        ...(verified ? { verified_at: new Date().toISOString() } : {}),
      }, "return=minimal");
      if (!verified) return json({ verified: false, error: "DNS_RECORD_NOT_FOUND_OR_MISMATCH" }, 200, origin);
      const updated = await db("publisher_properties?id=eq." + property.id + "&publisher_id=eq." + account.id, "PATCH", {
        ownership_verification_status: "verified",
        verification_method: "dns_txt",
        verified_at: new Date().toISOString(),
      }, "return=representation");
      await audit(userId, account.id, "property_ownership_verified", "property", property.id);
      return json({ verified: true, property: updated?.[0] }, 200, origin);
    }

    if (req.method === "POST" && path === "/v1/ad-units") {
      const body = await req.json().catch(() => null);
      const propertyId = cleanText(body?.property_id, 40);
      const property = await propertyOwned(propertyId, account.id);
      if (!property || property.status !== "active" || property.ownership_verification_status !== "verified") {
        return json({ error: "PROPERTY_NOT_APPROVED_AND_VERIFIED" }, 409, origin);
      }
      const name = cleanText(body?.unit_name, 120);
      const placement = cleanText(body?.placement_key, 80).toLowerCase();
      const format = cleanText(body?.format, 24);
      const width = Number(body?.width_px || 0);
      const height = Number(body?.height_px || 0);
      if (name.length < 2 || !/^[a-z0-9][a-z0-9_-]{1,79}$/.test(placement) ||
          !["display","native","video","interstitial","rewarded","other"].includes(format) ||
          (width && (!Number.isInteger(width) || width < 1 || width > 4096)) ||
          (height && (!Number.isInteger(height) || height < 1 || height > 4096))) {
        return json({ error: "INVALID_AD_UNIT_INPUT" }, 400, origin);
      }
      const unitCode = "aqxu_" + randomHex(12);
      const created = await db("publisher_ad_units", "POST", {
        property_id: property.id, unit_name: name, unit_code: unitCode,
        placement_key: placement, format, width_px: width || null, height_px: height || null,
        floor_cpm: 0, currency: "USD", status: "draft", settings: {},
      }, "return=representation");
      await audit(userId, account.id, "publisher_ad_unit_created", "ad_unit", created?.[0]?.id);
      return json({ ad_unit: created?.[0] }, 201, origin);
    }

    if (req.method === "POST" && path === "/v1/integrations") {
      const body = await req.json().catch(() => null);
      const propertyId = cleanText(body?.property_id, 40);
      const property = await propertyOwned(propertyId, account.id);
      if (!property || property.status !== "active" || property.ownership_verification_status !== "verified") {
        return json({ error: "PROPERTY_NOT_APPROVED_AND_VERIFIED" }, 409, origin);
      }
      const type = cleanText(body?.integration_type, 24);
      if (type !== "server_api") {
        return json({ error: "SERVER_API_ONLY_UNTIL_CLIENT_SDK_SECURITY_READY" }, 409, origin);
      }
      const requestedOrigins = Array.isArray(body?.allowed_origins) ? body.allowed_origins.slice(0,20) : [];
      const allowedOrigins = requestedOrigins.map((v:unknown)=>cleanText(v,255)).filter((v:string)=> {
        try {
          const u = new URL(v);
          return u.protocol === "https:" && u.origin === v && (u.hostname === property.canonical_domain || u.hostname.endsWith("." + property.canonical_domain));
        } catch { return false; }
      });
      if (requestedOrigins.length !== allowedOrigins.length || !allowedOrigins.length) {
        return json({ error: "INVALID_ALLOWED_ORIGINS" }, 400, origin);
      }
      const publicKey = "aqxp_" + randomHex(16);
      const secret = "aqxs_" + randomHex(32);
      const vaultId = await rpc("publisher_vault_store_secret", {
        p_secret: secret, p_name: "publisher-integration-" + publicKey,
        p_description: "AQX publisher integration secret; generated once and never returned by retrieval APIs.",
      });
      const created = await db("publisher_integrations", "POST", {
        publisher_id: account.id, property_id: property.id, integration_type: type,
        public_key: publicKey, secret_vault_id: String(vaultId),
        allowed_origins: allowedOrigins, status: "pending",
      }, "return=representation");
      await audit(userId, account.id, "publisher_integration_created", "integration", created?.[0]?.id);
      return json({
        integration: created?.[0],
        credentials: { public_key: publicKey, secret },
        warning: "The secret is shown once. Store it securely; it cannot be retrieved later.",
      }, 201, origin);
    }

    if (req.method === "GET" && path === "/v1/payout-profiles") {
      const profiles = await db("publisher_payout_profiles?select=id,payout_method,provider,country_code,currency,is_default,status,created_at,updated_at&publisher_id=eq." +
        account.id + "&order=created_at.desc&limit=50");
      return json({ payout_profiles: profiles }, 200, origin);
    }

    const payoutProfileUpdateMatch = path.match(/^\/v1\/payout-profiles\/([0-9a-f-]+)\/update$/i);
    if (req.method === "POST" && payoutProfileUpdateMatch) {
      if (!validUuid(payoutProfileUpdateMatch[1])) return json({ error: "INVALID_PAYOUT_PROFILE_ID" }, 400, origin);
      const rows = await db("publisher_payout_profiles?select=id,publisher_id,status&id=eq." +
        payoutProfileUpdateMatch[1] + "&publisher_id=eq." + account.id + "&limit=1").catch(() => []);
      const profileRows = Array.isArray(rows) ? rows : [];
      const profile = profileRows[0];
      if (!profile) return json({ error: "PAYOUT_PROFILE_NOT_FOUND" }, 404, origin);
      if (profile.status === "disabled") return json({ error: "PAYOUT_PROFILE_DISABLED" }, 409, origin);
      const body = await req.json().catch(() => null);
      const patch: Record<string,unknown> = {};
      if (Object.prototype.hasOwnProperty.call(body || {}, "provider")) {
        patch.provider = cleanText(body?.provider, 80) || null;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "country_code")) {
        const value = cleanText(body?.country_code, 2).toUpperCase();
        if (value && !/^[A-Z]{2}$/.test(value)) return json({ error: "INVALID_COUNTRY_CODE" }, 400, origin);
        patch.country_code = value || null;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "currency")) {
        const value = cleanText(body?.currency, 3).toUpperCase();
        if (!/^[A-Z]{3}$/.test(value)) return json({ error: "INVALID_PAYOUT_CURRENCY" }, 400, origin);
        patch.currency = value;
      }
      if (!Object.keys(patch).length) return json({ error: "NO_UPDATE_FIELDS" }, 400, origin);
      patch.updated_at = new Date().toISOString();
      const updated = await db("publisher_payout_profiles?id=eq." + payoutProfileUpdateMatch[1] +
        "&publisher_id=eq." + account.id, "PATCH", patch, "return=representation");
      if (!updated?.[0]) return json({ error: "PAYOUT_PROFILE_UPDATE_FAILED" }, 409, origin);
      await audit(userId, account.id, "payout_profile_updated", "payout_profile", updated[0].id,
        { fields: Object.keys(patch).filter((key)=>key !== "updated_at") });
      const { external_reference_token: _privateToken, ...safeProfile } = updated[0];
      return json({ payout_profile: safeProfile }, 200, origin);
    }

    if (req.method === "GET" && path === "/v1/audit-log") {
      const events = await db("publisher_audit_log?select=id,action,entity_type,entity_id,request_id,details,created_at&publisher_id=eq." +
        account.id + "&order=created_at.desc&limit=100");
      return json({ events }, 200, origin);
    }

    const integrationUpdateMatch = path.match(/^\/v1\/integrations\/([0-9a-f-]+)\/update$/i);
    if (req.method === "POST" && integrationUpdateMatch) {
      if (!validUuid(integrationUpdateMatch[1])) return json({ error: "INVALID_INTEGRATION_ID" }, 400, origin);
      const rows = await db("publisher_integrations?select=id,publisher_id,property_id,status&id=eq." +
        integrationUpdateMatch[1] + "&publisher_id=eq." + account.id + "&limit=1");
      const integration = Array.isArray(rows) ? rows[0] : null;
      if (!integration) return json({ error: "INTEGRATION_NOT_FOUND" }, 404, origin);
      if (integration.status === "revoked" || integration.status === "disabled") {
        return json({ error: "INTEGRATION_NOT_ACTIVE" }, 409, origin);
      }
      const body = await req.json().catch(() => null);
      const requestedOrigins = Array.isArray(body?.allowed_origins) ? body.allowed_origins.slice(0, 20) : null;
      if (!requestedOrigins || requestedOrigins.length === 0) return json({ error: "INVALID_ALLOWED_ORIGINS" }, 400, origin);
      const allowedOrigins: string[] = [];
      for (const value of requestedOrigins) {
        if (typeof value !== "string" || value.length > 300) return json({ error: "INVALID_ALLOWED_ORIGIN" }, 400, origin);
        try {
          const parsed = new URL(value);
          if (parsed.protocol !== "https:" || parsed.origin !== value.replace(/\/$/, "") ||
              parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash) {
            return json({ error: "INVALID_ALLOWED_ORIGIN" }, 400, origin);
          }
          if (!allowedOrigins.includes(parsed.origin)) allowedOrigins.push(parsed.origin);
        } catch {
          return json({ error: "INVALID_ALLOWED_ORIGIN" }, 400, origin);
        }
      }
      const updated = await db("publisher_integrations?id=eq." + integration.id +
        "&publisher_id=eq." + account.id, "PATCH",
        { allowed_origins: allowedOrigins, updated_at: new Date().toISOString() }, "return=representation");
      if (!updated?.[0]) return json({ error: "INTEGRATION_UPDATE_FAILED" }, 409, origin);
      await audit(userId, account.id, "integration_origins_updated", "integration", integration.id,
        { origin_count: allowedOrigins.length });
      return json({ integration: { id: integration.id, allowed_origins: allowedOrigins, status: updated[0].status } }, 200, origin);
    }

    const integrationRotateMatch = path.match(/^\/v1\/integrations\/([0-9a-f-]+)\/rotate$/i);
    if (req.method === "POST" && integrationRotateMatch) {
      if (!validUuid(integrationRotateMatch[1])) return json({ error: "INVALID_INTEGRATION_ID" }, 400, origin);
      const rows = await db("publisher_integrations?select=id,publisher_id,status&id=eq." +
        integrationRotateMatch[1] + "&publisher_id=eq." + account.id + "&limit=1");
      if (!Array.isArray(rows) || !rows[0]) return json({ error: "INTEGRATION_NOT_FOUND" }, 404, origin);
      const result = await rpc("publisher_rotate_integration_secret", {
        p_integration_id: integrationRotateMatch[1],
        p_publisher_id: account.id,
        p_actor_aqx_user_id: userId,
      });
      if (result?.success !== true) {
        const status = result?.error === "INTEGRATION_NOT_FOUND" ? 404 :
          result?.error === "PUBLISHER_NOT_ACTIVE" ? 403 : 409;
        return json(result, status, origin);
      }
      return json({
        integration_id: result.integration_id,
        credentials: { public_key: result.public_key, secret: result.secret },
        warning: result.warning,
      }, 200, origin);
    }

    const defaultPayoutMatch = path.match(/^\/v1\/payout-profiles\/([0-9a-f-]+)\/default$/i);
    if (req.method === "POST" && defaultPayoutMatch) {
      if (!validUuid(defaultPayoutMatch[1])) {
        return json({ error: "INVALID_PAYOUT_PROFILE_ID" }, 400, origin);
      }
      const result = await rpc("publisher_set_default_payout_profile", {
        p_aqx_user_id: userId,
        p_payout_profile_id: defaultPayoutMatch[1],
      });
      if (result?.success !== true) {
        const status = result?.error === "PUBLISHER_NOT_ACTIVE" ? 403 : 409;
        return json(result, status, origin);
      }
      return json(result, 200, origin);
    }
    if (req.method === "POST" && path === "/v1/payout-requests") {
      const body = await req.json().catch(() => null);
      const profileId = cleanText(body?.payout_profile_id, 40);
      const amount = Number(body?.amount);
      const idempotencyKey = cleanText(body?.idempotency_key, 128);
      if (!validUuid(profileId) || !Number.isFinite(amount) || amount <= 0 ||
          amount > 100000000 || !/^[A-Za-z0-9_-]{16,128}$/.test(idempotencyKey)) {
        return json({ error: "INVALID_PAYOUT_REQUEST" }, 400, origin);
      }
      const result = await rpc("publisher_request_payout", {
        p_aqx_user_id: userId,
        p_payout_profile_id: profileId,
        p_amount: amount,
        p_idempotency_key: idempotencyKey,
      });
      if (result?.success !== true) {
        const status = result?.error === "INSUFFICIENT_AVAILABLE_BALANCE" ? 409 :
          result?.error === "PUBLISHER_NOT_ACTIVE" ? 403 : 400;
        return json(result, status, origin);
      }
      await audit(userId, account.id, "payout_requested", "payout_request", result?.request?.id, {
        amount: result?.request?.amount, currency: result?.request?.currency,
      });
      return json(result, result?.duplicate ? 200 : 201, origin);
    }

    if (req.method === "POST" && path === "/v1/payout-profiles") {
      const body = await req.json().catch(() => null);
      const method = cleanText(body?.payout_method, 32);
      const currency = cleanText(body?.currency, 3).toUpperCase() || "USD";
      const country = cleanText(body?.country_code, 2).toUpperCase();
      if (!allowedPayoutMethod(method) || !/^[A-Z]{3}$/.test(currency) || (country && !/^[A-Z]{2}$/.test(country))) {
        return json({ error: "INVALID_PAYOUT_PROFILE" }, 400, origin);
      }
      if (body?.is_default === true) {
        const currentDefault = await db("publisher_payout_profiles?select=id&publisher_id=eq." + account.id + "&is_default=eq.true&status=neq.disabled&limit=1");
        if (Array.isArray(currentDefault) && currentDefault.length) {
          return json({ error: "DEFAULT_PAYOUT_PROFILE_ALREADY_EXISTS" }, 409, origin);
        }
      }
      const created = await db("publisher_payout_profiles", "POST", {
        publisher_id: account.id, payout_method: method,
        provider: cleanText(body?.provider, 80) || null,
        country_code: country || null, currency,
        is_default: body?.is_default === true, status: "pending",
      }, "return=representation");
      await audit(userId, account.id, "payout_profile_created", "payout_profile", created?.[0]?.id);
      return json({ payout_profile: created?.[0] }, 201, origin);
    }

    if (req.method === "POST" && path === "/v1/account/update") {
      const body = await req.json().catch(() => null);
      const patch: Record<string,unknown> = {};
      if (Object.prototype.hasOwnProperty.call(body || {}, "display_name")) {
        const value = cleanText(body?.display_name, 120);
        if (value.length < 2) return json({ error: "INVALID_ACCOUNT_INPUT" }, 400, origin);
        patch.display_name = value;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "legal_name")) {
        patch.legal_name = cleanText(body?.legal_name, 160) || null;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "contact_email")) {
        const value = cleanText(body?.contact_email, 254).toLowerCase();
        if (value && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
          return json({ error: "INVALID_CONTACT_EMAIL" }, 400, origin);
        }
        patch.contact_email = value || null;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "country_code")) {
        const value = cleanText(body?.country_code, 2).toUpperCase();
        if (value && !/^[A-Z]{2}$/.test(value)) return json({ error: "INVALID_COUNTRY_CODE" }, 400, origin);
        patch.country_code = value || null;
      }
      if (!Object.keys(patch).length) return json({ error: "NO_UPDATE_FIELDS" }, 400, origin);
      patch.updated_at = new Date().toISOString();
      const updated = await db("publisher_accounts?id=eq." + account.id + "&aqx_user_id=eq." + userId,
        "PATCH", patch, "return=representation");
      if (!updated?.[0]) return json({ error: "ACCOUNT_UPDATE_FAILED" }, 409, origin);
      await audit(userId, account.id, "publisher_account_updated", "account", account.id,
        { fields: Object.keys(patch).filter((key)=>key !== "updated_at") });
      return json({ account: updated[0] }, 200, origin);
    }

    const propertyUpdateMatch = path.match(/^\/v1\/properties\/([0-9a-f-]+)\/update$/i);
    if (req.method === "POST" && propertyUpdateMatch) {
      const property = await propertyOwned(propertyUpdateMatch[1], account.id);
      if (!property) return json({ error: "PROPERTY_NOT_FOUND" }, 404, origin);
      const body = await req.json().catch(() => null);
      const patch: Record<string,unknown> = {};
      if (Object.prototype.hasOwnProperty.call(body || {}, "property_name")) {
        const value = cleanText(body?.property_name, 140);
        if (value.length < 2) return json({ error: "INVALID_PROPERTY_INPUT" }, 400, origin);
        patch.property_name = value;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "primary_url")) {
        const value = cleanText(body?.primary_url, 2048);
        if (value) {
          try {
            const parsed = new URL(value);
            const host = parsed.hostname.toLowerCase();
            const domainMatches = property.canonical_domain &&
              (host === property.canonical_domain || host.endsWith("." + property.canonical_domain));
            if (parsed.protocol !== "https:" || parsed.username || parsed.password ||
                parsed.port || parsed.hash || parsed.href.length > 2048 ||
                ((property.property_type === "website" || property.property_type === "blog") && !domainMatches)) {
              return json({ error: "INVALID_PROPERTY_URL" }, 400, origin);
            }
            patch.primary_url = parsed.toString();
          } catch {
            return json({ error: "INVALID_PROPERTY_URL" }, 400, origin);
          }
        } else {
          if (!property.canonical_domain && !property.app_identifier) {
            return json({ error: "PROPERTY_REQUIRES_A_VALID_IDENTIFIER" }, 409, origin);
          }
          patch.primary_url = null;
        }
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "country_code")) {
        const value = cleanText(body?.country_code, 2).toUpperCase();
        if (value && !/^[A-Z]{2}$/.test(value)) return json({ error: "INVALID_COUNTRY_CODE" }, 400, origin);
        patch.country_code = value || null;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "app_identifier")) {
        if (property.property_type !== "mobile_app" && property.property_type !== "other") {
          return json({ error: "APP_IDENTIFIER_NOT_ALLOWED_FOR_PROPERTY_TYPE" }, 400, origin);
        }
        patch.app_identifier = cleanText(body?.app_identifier, 180) || null;
      }
      if (!Object.keys(patch).length) return json({ error: "NO_UPDATE_FIELDS" }, 400, origin);
      patch.updated_at = new Date().toISOString();
      const updated = await db("publisher_properties?id=eq." + property.id + "&publisher_id=eq." + account.id,
        "PATCH", patch, "return=representation");
      if (!updated?.[0]) return json({ error: "PROPERTY_UPDATE_FAILED" }, 409, origin);
      await audit(userId, account.id, "publisher_property_updated", "property", property.id,
        { fields: Object.keys(patch).filter((key)=>key !== "updated_at") });
      return json({ property: updated[0] }, 200, origin);
    }

    const adUnitUpdateMatch = path.match(/^\/v1\/ad-units\/([0-9a-f-]+)\/update$/i);
    if (req.method === "POST" && adUnitUpdateMatch) {
      if (!validUuid(adUnitUpdateMatch[1])) return json({ error: "INVALID_AD_UNIT_ID" }, 400, origin);
      const rows = await db("publisher_ad_units?select=*&id=eq." + adUnitUpdateMatch[1] + "&limit=1");
      const unit = Array.isArray(rows) ? rows[0] : null;
      if (!unit || !(await propertyOwned(unit.property_id, account.id))) {
        return json({ error: "AD_UNIT_NOT_FOUND" }, 404, origin);
      }
      const body = await req.json().catch(() => null);
      const patch: Record<string,unknown> = {};
      if (Object.prototype.hasOwnProperty.call(body || {}, "unit_name")) {
        const value = cleanText(body?.unit_name, 120);
        if (value.length < 2) return json({ error: "INVALID_AD_UNIT_INPUT" }, 400, origin);
        patch.unit_name = value;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "floor_cpm")) {
        const value = Number(body?.floor_cpm);
        if (!Number.isFinite(value) || value < 0 || value > 10000) {
          return json({ error: "INVALID_FLOOR_CPM" }, 400, origin);
        }
        patch.floor_cpm = value;
      }
      if (Object.prototype.hasOwnProperty.call(body || {}, "allowed_categories")) {
        if (!Array.isArray(body?.allowed_categories) || body.allowed_categories.length > 30) {
          return json({ error: "INVALID_ALLOWED_CATEGORIES" }, 400, origin);
        }
        const categories = [...new Set(body.allowed_categories.map((v:unknown)=>cleanText(v,40).toLowerCase()))];
        if (categories.some((v:string)=>!v || !/^[a-z0-9_-]{2,40}$/.test(v))) {
          return json({ error: "INVALID_ALLOWED_CATEGORIES" }, 400, origin);
        }
        patch.allowed_categories = categories;
      }
      const layoutFields = ["format","width_px","height_px"];
      if (layoutFields.some((key)=>Object.prototype.hasOwnProperty.call(body || {}, key))) {
        if (!["draft","paused"].includes(unit.status)) {
          return json({ error: "PAUSE_OR_DRAFT_UNIT_BEFORE_LAYOUT_CHANGE" }, 409, origin);
        }
        if (Object.prototype.hasOwnProperty.call(body || {}, "format")) {
          const value = cleanText(body?.format, 24);
          if (!["display","native","video","interstitial","rewarded","other"].includes(value)) {
            return json({ error: "INVALID_AD_UNIT_FORMAT" }, 400, origin);
          }
          patch.format = value;
        }
        for (const key of ["width_px","height_px"]) {
          if (Object.prototype.hasOwnProperty.call(body || {}, key)) {
            const value = body[key] === null || body[key] === "" ? null : Number(body[key]);
            if (value !== null && (!Number.isInteger(value) || value < 1 || value > 4096)) {
              return json({ error: "INVALID_AD_UNIT_DIMENSIONS" }, 400, origin);
            }
            patch[key] = value;
          }
        }
      }
      if (!Object.keys(patch).length) return json({ error: "NO_UPDATE_FIELDS" }, 400, origin);
      patch.updated_at = new Date().toISOString();
      const updated = await db("publisher_ad_units?id=eq." + unit.id, "PATCH", patch, "return=representation");
      if (!updated?.[0]) return json({ error: "AD_UNIT_UPDATE_FAILED" }, 409, origin);
      await audit(userId, account.id, "publisher_ad_unit_updated", "ad_unit", unit.id,
        { fields: Object.keys(patch).filter((key)=>key !== "updated_at") });
      return json({ ad_unit: updated[0] }, 200, origin);
    }

    return json({ error: "ROUTE_NOT_FOUND", request_id: requestId }, 404, origin);
  } catch (error) {
    const status = Number((error as any)?.status) || 500;
    const safeStatus = status >= 400 && status < 500 ? status : 500;
    console.error("publisher-engine failure", {
      request_id: requestId,
      error: (error as any)?.message || "UNKNOWN",
    });
    return json({
      error: safeStatus === 500 ? "PUBLISHER_BACKEND_ERROR" : "REQUEST_REJECTED",
      request_id: requestId,
    }, safeStatus, origin);
  }
});
