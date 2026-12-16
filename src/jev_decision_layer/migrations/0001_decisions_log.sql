create table question_sets (
    version text primary key,
    form text not null,
    form_kind text not null,
    constraint question_sets_version_hash check (version = encode(sha256(convert_to(form, 'UTF8')), 'hex'))
);

create table records (
    id bigint generated always as identity primary key,
    received_at timestamptz not null,
    written_at timestamptz not null default now(),
    caller text not null,
    outcome text not null,
    set_version text references question_sets(version),
    cutoffs jsonb,
    cutoffs_named boolean,
    body text,
    replacements int not null default 0,
    model_sent text,
    model_answered text,
    raw_reply text,
    answers json,
    input_tokens int,
    output_tokens int,
    cost_usd numeric(14,9),
    request_id text,
    refusal text,
    error text,
    reused_from bigint references records(id),
    reuse_key text,
    purged_at timestamptz,
    constraint records_outcome_allowed check (outcome in ('answered', 'reused', 'refused', 'spend_cap', 'model_retired', 'timed_out', 'abandoned', 'error')),
    constraint records_replacements_nonnegative check (replacements >= 0),
    constraint records_input_tokens_nonnegative check (input_tokens >= 0),
    constraint records_output_tokens_nonnegative check (output_tokens >= 0),
    constraint records_cost_nonnegative check (cost_usd >= 0),
    constraint records_cutoffs_together check (
        (set_version is null and cutoffs is null and cutoffs_named is null) or
        (set_version is not null and cutoffs is not null and cutoffs_named is not null)
    ),
    constraint records_purge_clears_text check (purged_at is null or (body is null and raw_reply is null)),
    constraint records_answered_fields check (outcome <> 'answered' or (
        set_version is not null and (body is not null or purged_at is not null) and
        model_sent is not null and model_answered is not null and
        (raw_reply is not null or purged_at is not null) and answers is not null and
        input_tokens is not null and output_tokens is not null and cost_usd is not null and
        request_id is not null and reuse_key is not null and
        refusal is null and error is null and reused_from is null
    )),
    constraint records_reused_fields check (outcome <> 'reused' or (
        set_version is not null and (body is not null or purged_at is not null) and
        model_answered is not null and answers is not null and reused_from is not null and
        reuse_key is not null and raw_reply is null and refusal is null and error is null and
        request_id is null and input_tokens is null and output_tokens is null and cost_usd is null
    )),
    constraint records_refused_fields check (outcome <> 'refused' or (
        refusal is not null and body is null and answers is null and raw_reply is null and
        reused_from is null and error is null and reuse_key is null
    )),
    constraint records_spend_cap_fields check (outcome not in ('spend_cap', 'timed_out', 'abandoned') or (
        answers is null and refusal is null and reused_from is null and reuse_key is null
    )),
    constraint records_model_retired_fields check (outcome <> 'model_retired' or (
        model_sent is not null and answers is null and refusal is null and reused_from is null and reuse_key is null
    )),
    constraint records_error_fields check (outcome <> 'error' or (
        error is not null and answers is null and refusal is null and reused_from is null and reuse_key is null
    ))
);

create index records_reuse_key_idx on records(reuse_key);
create index records_set_time_idx on records(set_version, received_at);

create table attempts (
    record_id bigint not null references records(id),
    n int not null,
    started_at timestamptz not null,
    seconds double precision not null,
    status int,
    error text,
    primary key(record_id, n),
    constraint attempts_n_positive check (n >= 1),
    constraint attempts_seconds_nonnegative check (seconds >= 0),
    constraint attempts_status_range check (status is null or status between 100 and 599),
    constraint attempts_result_present check (status is not null or error is not null)
);

revoke all on schema public from public;
grant usage on schema public to jev_runtime, jev_read;
grant select, insert on question_sets, records, attempts to jev_runtime;
grant select on schema_migrations to jev_runtime;
grant select on question_sets, records, attempts, schema_migrations to jev_read;
grant usage on sequence records_id_seq to jev_runtime;
grant select on sequence records_id_seq to jev_read;
