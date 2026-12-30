import "jsr:@supabase/functions-js/edge-runtime.d.ts";
const CRON_KEY = "[REDACTED - backed up securely in prior deployment metadata]";
function extractRows(payload: unknown): Record<string, unknown>[] {
 if (Array.isArray(payload)) return payload.filter((x): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x));
 if (!payload || typeof payload !== "object") return [];
 const obj=payload as Record<string,unknown>;
 for (const k of ["data","spots","results","items","rows"]) {
  const v=obj[k];
  if (Array.isArray(v)) return v.filter((x): x is Record<string,unknown> => !!x && typeof x==="object" && !Array.isArray(x));
  if (v && typeof v==="object") { const nested=extractRows(v); if(nested.length) return nested; }
 }
 return ("id" in obj || "spot_id" in obj || "spotId" in obj) ? [obj] : [];
}
async function stableKey(row:Record<string,unknown>):Promise<string>{
 for(const k of ["spot_id","spotId","id","code_id","unit_id","placement_id"]){const v=row[k];if(typeof v==="string"||typeof v==="number")return String(v);}
 const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(JSON.stringify(row)));
 return Array.from(new Uint8Array(hash)).map(b=>b.toString(16).padStart(2,"0")).join("");
}
Deno.serve(async(req:Request)=>{
 if(req.method!=="POST")return Response.json({success:false,error:"POST_REQUIRED"},{status:405});
 if(req.headers.get("x-aqx-cron-key")!==CRON_KEY)return Response.json({success:false,error:"UNAUTHORIZED"},{status:401});
 try{
  const token=Deno.env.get("ONCLICKA_AGENT_TOKEN"),url=Deno.env.get("SUPABASE_URL");
  let serviceKey=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const rawSecrets=Deno.env.get("SUPABASE_SECRET_KEYS");
  if(!serviceKey&&rawSecrets){try{serviceKey=JSON.parse(rawSecrets).default;}catch{}}
  if(!token||!url||!serviceKey)return Response.json({success:false,error:"SERVER_CONFIGURATION_MISSING"},{status:503});
  const upstream=await fetch("https://partners.onclicka.com/backend/api/public/user-spots",{headers:{"Accept":"application/json","X-AUTH-TOKEN":token},signal:AbortSignal.timeout(25000)});
  const raw=await upstream.text();let payload:unknown;
  try{payload=JSON.parse(raw);}catch{return Response.json({success:false,error:"ONCLICKA_NON_JSON",upstreamStatus:upstream.status,preview:raw.slice(0,700)},{status:502});}
  if(!upstream.ok)return Response.json({success:false,error:"ONCLICKA_REQUEST_FAILED",upstreamStatus:upstream.status,details:payload},{status:502});
  const rows=extractRows(payload);
  if(!rows.length)return Response.json({success:false,error:"ONCLICKA_SPOTS_SHAPE_UNKNOWN",upstreamStatus:upstream.status,response:payload},{status:502});
  const records=[];
  for(const row of rows)records.push({spot_key:await stableKey(row),spot_data:row,source_system:"onclicka",synced_at:new Date().toISOString()});
  let saved=0;
  for(let i=0;i<records.length;i+=100){
   const response=await fetch(`${url}/rest/v1/onclicka_user_spots?on_conflict=spot_key`,{method:"POST",headers:{"apikey":serviceKey,"Authorization":`Bearer ${serviceKey}`,"Content-Type":"application/json","Prefer":"resolution=merge-duplicates,return=minimal"},body:JSON.stringify(records.slice(i,i+100))});
   if(!response.ok)return Response.json({success:false,error:"DATABASE_WRITE_FAILED",status:response.status,detail:await response.text(),saved},{status:502});
   saved+=Math.min(100,records.length-i);
  }
  return Response.json({success:true,source:"OnClickA user-spots",received:rows.length,saved,updatedAt:new Date().toISOString()});
 }catch(e){return Response.json({success:false,error:e instanceof Error?e.message:"UNEXPECTED_ERROR"},{status:500});}
});