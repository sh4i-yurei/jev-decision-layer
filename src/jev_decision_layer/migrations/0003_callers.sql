create table callers (
    id bigint generated always as identity primary key,
    name text not null,
    token_sha256 bytea not null unique,
    added_at timestamptz not null default now(),
    revoked_at timestamptz,
    constraint callers_name_pattern check (name ~ '^[a-z][a-z0-9-]{0,62}$'),
    constraint callers_token_sha256_length check (octet_length(token_sha256) = 32)
);

create unique index callers_active_name on callers(name) where revoked_at is null;

revoke all on callers from public;
grant select on callers to jev_runtime, jev_read;
grant select on sequence callers_id_seq to jev_read;
