-- QRL registry — canonical Supabase schema (project: qrl-registry / iohtkhenglwaotfyzmla)
-- Managed data layer: AES-256 encryption at rest is provided and key-managed by
-- Supabase. RLS is ENABLED with NO policies: the Flask backend uses the secret
-- service_role key (which bypasses RLS), so all other roles are denied by default.
-- Re-running this file is safe (idempotent).

-- ============================ credentials ============================
create table if not exists public.credentials (
  code_id            text primary key,
  entity             text not null,
  destination        text not null,
  usage_modes        jsonb not null default '[]'::jsonb,
  assurance          text  not null default 'Authentic',
  status             text  not null default 'active',
  verified           jsonb,                                   -- masked contact only (no raw PII)
  options            jsonb not null default '[]'::jsonb,
  authorized_actions jsonb not null default '[]'::jsonb,      -- scope for the authorize() protocol
  marketing_consent    boolean not null default false,        -- separate, optional promotional-contact opt-in
  marketing_consent_at bigint,                                -- epoch seconds; NULL unless consent given
  created            bigint not null,
  events             jsonb not null default '[]'::jsonb,      -- append-style audit trail
  signature          text  not null,                          -- Ed25519 signature over the canonical record
  updated_at         timestamptz not null default now()
);
comment on table public.credentials is
  'QRL signed/revocable credential registry (Ed25519-signed governing records).';

-- Idempotent for existing (pre-2026-08-21) projects where the table already
-- existed without these two columns -- safe no-op if already present via
-- the CREATE TABLE above (e.g. a brand-new project).
alter table public.credentials add column if not exists marketing_consent boolean not null default false;
alter table public.credentials add column if not exists marketing_consent_at bigint;

-- ============================ images ============================
-- Persistent storage for QR-with-logo images and (once built) member
-- identity photos, keyed by a namespaced string (e.g. "qr:<code_id>",
-- "photo:<code_id>") so multiple image kinds can share this table without
-- collision. Replaces a prior in-memory-only dict in app.py that lost
-- every image on restart and never shared data across multiple Cloud Run
-- instances. See qrl_engine/image_store.py.
create table if not exists public.images (
  image_key   text primary key,
  data_base64 text,  -- NULL after a soft-delete (see ImageStore.delete())
  updated_at  timestamptz not null default now()
);
comment on table public.images is
  'Persistent QR/member-photo image storage, base64-encoded, keyed by a namespaced string.';
alter table public.images enable row level security;
revoke all on public.images from anon, authenticated;

-- ============================ scan_events ============================
create table if not exists public.scan_events (
  event_id   bigint generated always as identity primary key,
  code_id    text not null,
  t          bigint not null,
  ua         text,          -- user-agent CLASS only (mobile/desktop/other)
  ipp        text,          -- salted-hash IP PREFIX only (no raw IP)
  result     text,
  created_at timestamptz not null default now()
);
comment on table public.scan_events is
  'QRL scan log: privacy-minimized (UA class + salted-hash IP prefix, no raw PII).';

-- ============================ security ============================
-- Enable RLS (deny-by-default). No policies are defined on purpose: the backend
-- uses the service_role key. Do NOT grant anon/authenticated access to these
-- tables unless a future client-direct read path is intentionally added.
alter table public.credentials enable row level security;
alter table public.scan_events enable row level security;

revoke all on public.credentials from anon, authenticated;
revoke all on public.scan_events from anon, authenticated;

-- ============================ audit_log (append-only) ============================
-- Immutable, hash-chained audit trail. UPDATE/DELETE/TRUNCATE are blocked by
-- triggers (fire for every role incl. service_role); each row hash-links to the
-- previous, so any tampering breaks the chain and is detectable. Credential
-- issue/revoke is captured automatically by a trigger on public.credentials.
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.audit_log (
  seq        bigint generated always as identity primary key,
  code_id    text,
  event      text not null,
  detail     jsonb not null default '{}'::jsonb,
  at         timestamptz not null default now(),
  prev_hash  text,
  entry_hash text not null
);
comment on table public.audit_log is
  'Append-only, hash-chained audit log of credential lifecycle events.';
alter table public.audit_log enable row level security;
revoke all on public.audit_log from anon, authenticated;

create or replace function public.audit_log_chain() returns trigger
language plpgsql as $$
declare last_hash text;
begin
  select entry_hash into last_hash from public.audit_log order by seq desc limit 1;
  new.prev_hash := last_hash;
  new.entry_hash := encode(extensions.digest(
    coalesce(last_hash,'') || coalesce(new.code_id,'') || new.event ||
    coalesce(new.detail::text,'{}') || (extract(epoch from new.at))::text,
    'sha256'), 'hex');
  return new;
end $$;
drop trigger if exists trg_audit_chain on public.audit_log;
create trigger trg_audit_chain before insert on public.audit_log
  for each row execute function public.audit_log_chain();

create or replace function public.audit_log_immutable() returns trigger
language plpgsql as $$
begin
  raise exception 'audit_log is append-only: % is not allowed', tg_op;
end $$;
drop trigger if exists trg_audit_no_update on public.audit_log;
create trigger trg_audit_no_update before update on public.audit_log
  for each row execute function public.audit_log_immutable();
drop trigger if exists trg_audit_no_delete on public.audit_log;
create trigger trg_audit_no_delete before delete on public.audit_log
  for each row execute function public.audit_log_immutable();
drop trigger if exists trg_audit_no_truncate on public.audit_log;
create trigger trg_audit_no_truncate before truncate on public.audit_log
  for each statement execute function public.audit_log_immutable();

create or replace function public.credentials_audit() returns trigger
language plpgsql as $$
begin
  if tg_op = 'INSERT' then
    insert into public.audit_log(code_id, event, detail)
    values (new.code_id, 'issued',
      jsonb_build_object('entity', new.entity, 'assurance', new.assurance,
                         'usage_modes', new.usage_modes, 'status', new.status,
                         'signature', new.signature));
  elsif tg_op = 'UPDATE' then
    if new.status is distinct from old.status then
      insert into public.audit_log(code_id, event, detail)
      values (new.code_id, 'status_change',
        jsonb_build_object('from', old.status, 'to', new.status, 'signature', new.signature));
    else
      insert into public.audit_log(code_id, event, detail)
      values (new.code_id, 'updated',
        jsonb_build_object('status', new.status, 'signature', new.signature));
    end if;
  end if;
  return null;
end $$;
drop trigger if exists trg_credentials_audit on public.credentials;
create trigger trg_credentials_audit after insert or update on public.credentials
  for each row execute function public.credentials_audit();
