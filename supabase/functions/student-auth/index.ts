// Supabase Edge Function: student-auth
// Deploy with: supabase functions deploy student-auth
// Required Edge Function secret: SUPABASE_SERVICE_ROLE_KEY
// The anon/publishable key is supplied by the request's apikey header.
// Never place the service-role key in GitHub Pages or browser code.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2) throw new Error("Invalid stored hash.");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

async function derivePinHash(pin: string, saltHex: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: fromHex(saltHex), iterations: 310000, hash: "SHA-256" },
    key,
    256,
  );
  return toHex(new Uint8Array(bits));
}

async function sha256Hex(value: string): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value))));
}

function equalHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const url = Deno.env.get("SUPABASE_URL")!;
const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const admin = createClient(url, serviceKey, { auth: { persistSession: false } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);

  try {
    const body = await req.json();
    const action = String(body?.action ?? "");

    if (action === "set_pin") {
      const authHeader = req.headers.get("Authorization") ?? "";
      const jwt = authHeader.replace(/^Bearer\s+/i, "");
      if (!jwt) return json({ error: "Teacher sign-in required." }, 401);
      const teacherClient = createClient(url, anonKey, {
        global: { headers: { Authorization: `Bearer ${jwt}` } },
        auth: { persistSession: false },
      });
      const { data: authData, error: authError } = await teacherClient.auth.getUser(jwt);
      if (authError || !authData.user) return json({ error: "Teacher sign-in required." }, 401);

      const studentId = String(body?.student_id ?? "");
      const pin = String(body?.pin ?? "");
      if (!/^[0-9a-f-]{36}$/i.test(studentId)) return json({ error: "Choose a valid student." }, 400);
      if (!/^\d{6}$/.test(pin)) return json({ error: "PIN must contain exactly 6 digits." }, 400);

      // RLS on students/classes is the authority for whether this teacher can see the student.
      const { data: student, error: studentError } = await teacherClient
        .from("students").select("id,username").eq("id", studentId).maybeSingle();
      if (studentError || !student?.id || !student.username) {
        return json({ error: "Student not found or you do not have permission." }, 404);
      }

      const salt = crypto.getRandomValues(new Uint8Array(16));
      const saltHex = toHex(salt);
      const pinHash = await derivePinHash(pin, saltHex);
      const username = String(student.username).trim().toLowerCase();
      const { error: saveError } = await admin.from("student_credentials").upsert({
        student_id: student.id,
        username,
        pin_salt: saltHex,
        pin_hash: pinHash,
        failed_attempts: 0,
        locked_until: null,
        updated_at: new Date().toISOString(),
      }, { onConflict: "student_id" });
      if (saveError) {
        console.error("set_pin failed", saveError);
        return json({ error: "Could not save student sign-in. Check that the database migration has been applied and the username is unique." }, 400);
      }
      return json({ success: true, message: "Student sign-in has been set up." });
    }

    if (action === "login") {
      const username = String(body?.username ?? "").trim().toLowerCase();
      const pin = String(body?.pin ?? "");
      if (!/^[a-z0-9._-]{3,40}$/.test(username) || !/^\d{6}$/.test(pin)) {
        return json({ error: "Enter your username and 6-digit PIN." }, 400);
      }
      const { data: credential, error: lookupError } = await admin
        .from("student_credentials")
        .select("id,student_id,pin_salt,pin_hash,failed_attempts,locked_until")
        .eq("username", username).maybeSingle();
      if (lookupError || !credential) return json({ error: "Username or PIN is incorrect." }, 401);
      if (credential.locked_until && new Date(credential.locked_until).getTime() > Date.now()) {
        return json({ error: "Too many attempts. Please wait 15 minutes before trying again." }, 429);
      }
      const suppliedHash = await derivePinHash(pin, credential.pin_salt);
      if (!equalHex(suppliedHash, credential.pin_hash)) {
        await admin.rpc("student_login_failure", { p_credential_id: credential.id });
        return json({ error: "Username or PIN is incorrect." }, 401);
      }

      const { data: student, error: studentError } = await admin
        .from("students").select("id,display_name,username,class_id,madrasah_id")
        .eq("id", credential.student_id).maybeSingle();
      if (studentError || !student) return json({ error: "Student account is unavailable." }, 401);

      await admin.rpc("student_login_success", { p_credential_id: credential.id });
      const rawToken = toHex(crypto.getRandomValues(new Uint8Array(32)));
      const tokenHash = await sha256Hex(rawToken);
      const expiresAt = new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString();
      const { error: sessionError } = await admin.from("student_sessions").insert({
        student_id: student.id, token_hash: tokenHash, expires_at: expiresAt,
      });
      if (sessionError) {
        console.error("session creation failed", sessionError);
        return json({ error: "Could not start a student session. Please try again." }, 500);
      }
      return json({
        success: true,
        token: rawToken,
        expires_at: expiresAt,
        student: { id: student.id, display_name: student.display_name, username: student.username },
      });
    }

    if (action === "me") {
      const token = String(body?.token ?? "");
      if (!/^[0-9a-f]{64}$/i.test(token)) return json({ error: "Student sign-in required." }, 401);
      const tokenHash = await sha256Hex(token);
      const { data: session } = await admin.from("student_sessions")
        .select("student_id,expires_at,revoked_at")
        .eq("token_hash", tokenHash).maybeSingle();
      if (!session || session.revoked_at || new Date(session.expires_at).getTime() <= Date.now()) {
        return json({ error: "Your session has expired. Please sign in again." }, 401);
      }
      const { data: student, error } = await admin.from("students")
        .select("id,display_name,username,class_id,madrasah_id")
        .eq("id", session.student_id).maybeSingle();
      if (error || !student) return json({ error: "Student account unavailable." }, 401);
      await admin.from("student_sessions").update({ last_seen_at: new Date().toISOString() }).eq("token_hash", tokenHash);
      const { data: progress } = await admin.from("student_lesson_progress")
        .select("lesson_number,status,updated_at")
        .eq("student_id", student.id).order("lesson_number");
      return json({
        success: true,
        student: { id: student.id, display_name: student.display_name, username: student.username },
        progress: progress ?? [],
      });
    }

    if (action === "logout") {
      const token = String(body?.token ?? "");
      if (!/^[0-9a-f]{64}$/i.test(token)) return json({ success: true });
      const tokenHash = await sha256Hex(token);
      await admin.from("student_sessions").update({ revoked_at: new Date().toISOString() }).eq("token_hash", tokenHash);
      return json({ success: true });
    }

    return json({ error: "Unknown action." }, 400);
  } catch (error) {
    console.error("student-auth error", error);
    return json({ error: "Something went wrong. Please try again." }, 500);
  }
});
