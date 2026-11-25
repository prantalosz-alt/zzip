-- Licences issued after Stripe payments. Only the webhook (service role) touches it.
create table if not exists public.zzip_licenses (
  invoice_id   text primary key,              -- Stripe invoice id: makes webhooks idempotent
  email        text not null,
  license_key  text not null,
  expires_at   timestamptz not null,
  emailed_at   timestamptz,
  created_at   timestamptz not null default now()
);
create index if not exists zzip_licenses_email_idx on public.zzip_licenses (email);
alter table public.zzip_licenses enable row level security;  -- no policies: no public access
