# Student login backend (early-access implementation)

This folder contains the first backend implementation for student username + 6-digit PIN sign-in.

## Important
- Do not use real children's details yet.
- Do not deploy this as production-ready. It still needs security review, cross-Madrasah isolation tests, rate-limit testing and privacy/safeguarding review.
- The Supabase service-role key is required only as an Edge Function secret. Never add it to GitHub Pages, HTML, JavaScript served to browsers, or this repository.
- The browser must call the Edge Function for student operations. It must not query student credentials or sessions directly.

## Setup
1. Review and run `supabase/migrations/202612260001_student_login.sql` in the Supabase SQL Editor.
2. Install the Supabase CLI and link this repository to the correct Supabase project.
3. Set the Edge Function secret `SUPABASE_SERVICE_ROLE_KEY` using the Supabase CLI secret command. Never paste it into this repository or chat.
4. Deploy `student-auth` with the Supabase CLI.
5. Only after deployment, connect the teacher dashboard's student PIN setup and the student login page to the function URL.

The function supports:
- `set_pin`: signed-in teacher sets/resets a student's PIN; the student must be visible under the teacher's existing RLS policies.
- `login`: student signs in and receives an opaque 12-hour session token.
- `me`: returns the signed-in student's basic profile and lesson progress.
- `logout`: revokes the session.

PIN hashing uses PBKDF2-HMAC-SHA-256 with a random per-student salt and 310,000 iterations. Five incorrect PIN attempts lock that credential for 15 minutes. Session tokens are random 256-bit values; only their SHA-256 hashes are stored.

## Remaining before real student use
- Add per-IP and global abuse controls at an edge/gateway layer; the current lockout is per student credential.
- Add teacher audit logging for PIN resets and session revocation.
- Add explicit student session heartbeat/idle timeout and privacy-conscious learning-time aggregation.
- Review CORS allowlist, database constraints, RLS and all RPC grants.
- Test that one Madrasah cannot access another Madrasah's students or progress.
