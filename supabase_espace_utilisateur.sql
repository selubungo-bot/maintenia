-- 1. Table des organisations (compte principal)
create table if not exists public.organisations (
  id uuid primary key default gen_random_uuid(),
  nom text not null,
  code_invitation text unique not null default upper(substring(replace(gen_random_uuid()::text, '-', ''), 1, 8)),
  owner_id uuid not null references auth.users(id),
  created_at timestamptz not null default now()
);

-- 2. Profils utilisateurs liés à une organisation principale
create table if not exists public.profils_utilisateurs (
  id uuid primary key references auth.users(id) on delete cascade,
  organisation_id uuid not null references public.organisations(id) on delete cascade,
  nom_complet text not null,
  email text,
  role text not null default 'membre' check (role in ('admin', 'membre')),
  created_at timestamptz not null default now()
);

-- 3. Ajout de organisation_id et de la traçabilité (created_by / updated_by / auteur_nom) sur les tables existantes
alter table public.sites
  add column if not exists organisation_id uuid references public.organisations(id) on delete cascade,
  add column if not exists created_by uuid references auth.users(id),
  add column if not exists updated_by uuid references auth.users(id);

alter table public.equipements
  add column if not exists organisation_id uuid references public.organisations(id) on delete cascade,
  add column if not exists created_by uuid references auth.users(id),
  add column if not exists updated_by uuid references auth.users(id);

alter table public.techniciens
  add column if not exists organisation_id uuid references public.organisations(id) on delete cascade,
  add column if not exists created_by uuid references auth.users(id),
  add column if not exists updated_by uuid references auth.users(id);

alter table public.interventions
  add column if not exists organisation_id uuid references public.organisations(id) on delete cascade,
  add column if not exists created_by uuid references auth.users(id),
  add column if not exists updated_by uuid references auth.users(id);

alter table public.rapports_interventions
  add column if not exists organisation_id uuid references public.organisations(id) on delete cascade,
  add column if not exists created_by uuid references auth.users(id),
  add column if not exists updated_by uuid references auth.users(id);

alter table public.parametres
  add column if not exists organisation_id uuid references public.organisations(id) on delete cascade;

-- 4. Journal d'activité ("Qui a fait quoi")
create table if not exists public.journal_activite (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references public.organisations(id) on delete cascade,
  user_id uuid not null references auth.users(id),
  auteur_nom text not null,
  action text not null,
  table_cible text not null,
  element_id text,
  element_titre text,
  created_at timestamptz not null default now()
);

-- 5. Fonctions d'aide RLS (organisation courante de l'utilisateur)
create or replace function public.mon_organisation_id()
returns uuid
language sql
stable
security definer
as $$
  select organisation_id from public.profils_utilisateurs where id = auth.uid() limit 1;
$$;

-- 6. Activation RLS et politiques par organisation
alter table public.organisations enable row level security;
alter table public.profils_utilisateurs enable row level security;
alter table public.journal_activite enable row level security;

drop policy if exists "Lecture organisation" on public.organisations;
create policy "Lecture organisation" on public.organisations
  for select to authenticated using (true);

drop policy if exists "Creation organisation" on public.organisations;
create policy "Creation organisation" on public.organisations
  for insert to authenticated with check (owner_id = auth.uid());

drop policy if exists "Maj organisation admin" on public.organisations;
create policy "Maj organisation admin" on public.organisations
  for update to authenticated using (owner_id = auth.uid());

drop policy if exists "Lecture profils meme org" on public.profils_utilisateurs;
create policy "Lecture profils meme org" on public.profils_utilisateurs
  for select to authenticated using (id = auth.uid() or organisation_id = public.mon_organisation_id());

drop policy if exists "Creation son profil" on public.profils_utilisateurs;
create policy "Creation son profil" on public.profils_utilisateurs
  for insert to authenticated with check (id = auth.uid());

drop policy if exists "Maj son profil" on public.profils_utilisateurs;
create policy "Maj son profil" on public.profils_utilisateurs
  for update to authenticated using (id = auth.uid());

drop policy if exists "Acces journal meme org" on public.journal_activite;
create policy "Acces journal meme org" on public.journal_activite
  for all to authenticated
  using (organisation_id = public.mon_organisation_id())
  with check (organisation_id = public.mon_organisation_id() and user_id = auth.uid());

alter table public.equipements
  add column if not exists identifiant_equipement text,
  add column if not exists etat_connexion text not null default 'inconnu' check (etat_connexion in ('online', 'offline', 'inconnu'));
