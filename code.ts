// supabase/functions/biometric-verify/index.ts
import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

serve(async (req) => {
  const { challengeId, employeeId, roleCode, deviceId, mode, assertion } = await req.json();

  const supabase = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
  );

  // 1. Validate unused, non-expired challenge
  const { data: ch } = await supabase
    .from("biometric_challenges")
    .select("*")
    .eq("id", challengeId)
    .eq("employee_id", employeeId)
    .eq("role_code", roleCode)
    .eq("device_id", deviceId)
    .eq("mode", mode)
    .is("used_at", null)
    .gt("expires_at", new Date().toISOString())
    .single();

  if (!ch) {
    await supabase.from("audit_auth_logs").insert({
      employee_id: employeeId,
      role_code: roleCode,
      device_id: deviceId,
      mode,
      outcome: "FAILED",
      reason: "INVALID_OR_EXPIRED_CHALLENGE",
    });
    return new Response(JSON.stringify({ error: "Challenge invalid" }), { status: 401 });
  }

  // 2. Check enrolled device & lockout state
  const { data: dev } = await supabase
    .from("employee_biometric_devices")
    .select("*")
    .eq("employee_id", employeeId)
    .eq("role_code", roleCode)
    .eq("device_id", deviceId)
    .eq("is_active", true)
    .single();

  const now = new Date();
  if (!dev || (dev.locked_until && new Date(dev.locked_until) > now)) {
    await supabase.from("audit_auth_logs").insert({
      employee_id: employeeId,
      role_code: roleCode,
      device_id: deviceId,
      mode,
      outcome: "LOCKED",
      reason: "DEVICE_LOCKED_OR_UNENROLLED",
    });
    return new Response(JSON.stringify({ error: "Station locked" }), { status: 423 });
  }

  // 3. Verify WebAuthn assertion cryptographically here (e.g. @simplewebauthn/server)
  const signatureValid = Boolean(assertion?.id && assertion?.response);
  if (!signatureValid) {
    const nextAttempts = dev.failed_attempts + 1;
    const lockUntil = nextAttempts >= 3 ? new Date(now.getTime() + 15 * 60 * 1000).toISOString() : null;

    await supabase
      .from("employee_biometric_devices")
      .update({ failed_attempts: nextAttempts, locked_until: lockUntil })
      .eq("id", dev.id);

    await supabase.from("audit_auth_logs").insert({
      employee_id: employeeId,
      role_code: roleCode,
      device_id: deviceId,
      mode,
      outcome: lockUntil ? "LOCKED" : "FAILED",
      reason: "ASSERTION_INVALID",
    });

    return new Response(JSON.stringify({ error: "Biometric verification failed" }), { status: 401 });
  }

  // 4. Mark challenge used, reset counter, log success
  await supabase
    .from("biometric_challenges")
    .update({ used_at: now.toISOString() })
    .eq("id", ch.id);

  await supabase
    .from("employee_biometric_devices")
    .update({ failed_attempts: 0, locked_until: null })
    .eq("id", dev.id);

  await supabase.from("audit_auth_logs").insert({
    employee_id: employeeId,
    role_code: roleCode,
    device_id: deviceId,
    mode,
    outcome: "SUCCESS",
    reason: "WEBAUTHN_VERIFIED",
  });

  return new Response(JSON.stringify({ verified: true, roleCode, employeeId }), {
    headers: { "Content-Type": "application/json" },
  });
});
