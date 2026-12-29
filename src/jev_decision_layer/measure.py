"""Read-only measurements of questions in the decisions log."""

import json
from collections import defaultdict
from datetime import date
from decimal import Decimal

from .questions import Noul, _escape


OUTCOMES = (
    "answered",
    "reused",
    "refused",
    "spend_cap",
    "model_retired",
    "timed_out",
    "abandoned",
    "error",
)
MONEY = Decimal("0.000000001")
RATE = Decimal("0.0001")


class UnknownVersion(ValueError):
    """No stored question set has the requested version prefix."""


# The selected records, their answer families' newest labels, and the version
# existence check are parts of one statement and therefore one MVCC snapshot.
QUERY = """
with limits as (
    select %s::date as since_day, %s::date as until_day,
           %s::text as version_prefix
), selected as (
    select r.* from records r cross join limits l
    where (l.since_day is null or
           r.received_at >= (l.since_day::timestamp at time zone 'UTC'))
      and (l.until_day is null or
           r.received_at < ((l.until_day::timestamp + interval '1 day') at time zone 'UTC'))
      and (l.version_prefix is null or r.set_version like l.version_prefix || '%%')
), families as (
    select distinct coalesce(reused_from, id) as root_id from selected
    where outcome in ('answered', 'reused')
), latest_labels as (
    select distinct on (f.root_id, l.question)
           f.root_id, l.question, l.label
    from families f
    join records member on coalesce(member.reused_from, member.id) = f.root_id
    join labels l on l.record_id = member.id
    order by f.root_id, l.question, l.id desc
), labels_by_family as (
    select root_id, json_object_agg(question, label) as labels
    from latest_labels group by root_id
)
select r.id, r.outcome, r.set_version, r.cutoffs, r.answers,
       r.cost_usd, r.replacements, r.model_answered, r.reused_from,
       r.decided, lb.labels,
       (select exists(select 1 from question_sets q
                      where q.version like l.version_prefix || '%%'))
from limits l
left join selected r on true
left join labels_by_family lb on lb.root_id = coalesce(r.reused_from, r.id)
order by r.id
"""


def _rate(numerator, denominator):
    if not denominator:
        return None
    return float((Decimal(numerator) / Decimal(denominator)).quantize(RATE))


def _money(value):
    return f"{value.quantize(MONEY):.9f}"


def _readings():
    return {
        label: {reading: 0 for reading in ("yes", "no", "not_settled")}
        for label in ("true", "false")
    }


def _calibration(answers):
    labelled = [answer for answer in answers.values() if answer["label"] is not None]
    if len(labelled) < 30:
        return None
    bins = defaultdict(lambda: [Decimal(0), 0])
    for answer in labelled:
        probability = Decimal(str(answer["probability"]))
        total, correct = bins[min(9, int(probability * 10))]
        bins[min(9, int(probability * 10))] = [
            total + probability,
            correct + int(answer["calibration_true"]),
        ]
    gap = sum((abs(total - correct) for total, correct in bins.values()), Decimal(0))
    return _rate(gap, len(labelled))


async def report(
    conn, *, since: date | None, until: date | None, set_version: str | None
):
    """Return the complete report from one read of records and labels."""
    cursor = await conn.execute(QUERY, (since, until, set_version))
    columns = (
        "id",
        "outcome",
        "set_version",
        "cutoffs",
        "answers",
        "cost_usd",
        "replacements",
        "model",
        "reused_from",
        "decided",
        "labels",
        "version_exists",
    )
    records = [dict(zip(columns, row)) for row in await cursor.fetchall()]
    if set_version is not None and not records[0]["version_exists"]:
        raise UnknownVersion(set_version)

    result = {
        "since": since.isoformat() if since else None,
        "until": until.isoformat() if until else None,
        "set_version": set_version,
        "records": 0,
        "outcomes": {name: 0 for name in OUTCOMES},
        "undecided": 0,
        "cost_usd": "0.000000000",
        "questions": [],
    }
    rows = {}
    first_set_use = {}
    total_cost = Decimal(0)
    for record in records:
        if record["id"] is None:
            continue
        result["records"] += 1
        result["outcomes"][record["outcome"]] += 1
        total_cost += record["cost_usd"] or Decimal(0)
        if record["outcome"] not in ("answered", "reused"):
            continue
        if record["decided"] is None:
            result["undecided"] += 1
        first_set_use.setdefault(record["set_version"], record["id"])
        answers = record["answers"]
        for name, wire in answers.items():
            key = (name, record["set_version"], record["model"])
            if key not in rows:
                rows[key] = {
                    "set_version": record["set_version"],
                    "question": name,
                    "model": record["model"],
                    "type": wire["type"],
                    "asked": 0,
                    "answers": {},
                    "handed": 0,
                    "cost": Decimal(0),
                }
            row = rows[key]
            row["asked"] += 1
            row["cost"] += (record["cost_usd"] or Decimal(0)) / len(answers)
            if wire["type"] == "noul":
                yes_at, no_at = record["cutoffs"][name]
                reading = Noul(yes_at=yes_at, no_at=no_at).read(wire["p"])
                row["handed"] += reading == "not settled"
                probability = wire["p"]
            else:
                reading = None
                row["handed"] += _escape(wire["choice"])
                probability = wire["probabilities"][wire["choice"]]
            family = record["reused_from"] or record["id"]
            label = (record["labels"] or {}).get(name)
            answer = row["answers"].setdefault(
                family,
                {
                    "label": label,
                    "probability": probability,
                    "calibration_true": label
                    == ("true" if wire["type"] == "noul" else wire["choice"]),
                    "right": label
                    == (
                        ("true" if wire["p"] >= 0.5 else "false")
                        if wire["type"] == "noul"
                        else wire["choice"]
                    ),
                    "reading": reading,
                    "replaced": False,
                },
            )
            answer["reading"] = reading  # records arrive in id order
            answer["replaced"] |= record["replacements"] > 0

    result["cost_usd"] = _money(total_cost)
    for row in sorted(
        rows.values(),
        key=lambda r: (r["question"], first_set_use[r["set_version"]], r["model"]),
    ):
        answers = row.pop("answers")
        labelled = [a for a in answers.values() if a["label"] is not None]
        replaced = [a for a in answers.values() if a["replaced"]]
        replaced_labelled = [a for a in replaced if a["label"] is not None]
        readings = None
        if row["type"] == "noul":
            readings = _readings()
            for answer in labelled:
                readings[answer["label"]][answer["reading"].replace(" ", "_")] += 1
        result["questions"].append(
            {
                "set_version": row["set_version"],
                "question": row["question"],
                "model": row["model"],
                "type": row["type"],
                "asked": row["asked"],
                "answers": len(answers),
                "labelled": len(labelled),
                "accuracy": _rate(sum(a["right"] for a in labelled), len(labelled)),
                "calibration_error": _calibration(answers),
                "readings": readings,
                "hand_off_rate": _rate(row["handed"], row["asked"]),
                "cost_share_usd": _money(row["cost"]),
                "replaced": {
                    "answers": len(replaced),
                    "labelled": len(replaced_labelled),
                    "accuracy": _rate(
                        sum(a["right"] for a in replaced_labelled),
                        len(replaced_labelled),
                    ),
                },
            }
        )
    return result


def plain(report_data):
    """Render the report as a padded text table."""
    limits = []
    for key, label in (
        ("since", "since"),
        ("until", "until"),
        ("set_version", "set version"),
    ):
        if report_data[key] is not None:
            limits.append(f"{label} {report_data[key]}")
    lines = [
        "covers: " + (", ".join(limits) if limits else "every record"),
        f"records: {report_data['records']}",
        "outcomes: "
        + ", ".join(f"{name} {report_data['outcomes'][name]}" for name in OUTCOMES),
        f"answers with no decision recorded: {report_data['undecided']}",
        f"cost: {report_data['cost_usd']} USD",
        "",
    ]
    if not report_data["questions"]:
        return "\n".join([*lines, "no answers"])
    headings = [
        "set",
        "question",
        "model",
        "asked",
        "answers",
        "labelled",
        "accuracy",
        "calibration error",
        "true: yes/no/unsettled",
        "false: yes/no/unsettled",
        "hand-off rate",
        "cost share USD",
        "replaced",
        "replaced labelled",
        "replaced accuracy",
    ]
    cells = [headings]
    for row in report_data["questions"]:
        readings = row["readings"]

        def reading(label):
            if readings is None:
                return "-"
            return "/".join(
                str(readings[label][key]) for key in ("yes", "no", "not_settled")
            )

        def rate(value):
            return "-" if value is None else f"{value:.4f}"

        name = row["question"]
        model = row["model"]
        cells.append(
            [
                row["set_version"][:12],
                name if name.isprintable() else ascii(name),
                model if model.isprintable() else ascii(model),
                str(row["asked"]),
                str(row["answers"]),
                str(row["labelled"]),
                rate(row["accuracy"]),
                rate(row["calibration_error"])
                if row["calibration_error"] is not None
                else "too few labels",
                reading("true"),
                reading("false"),
                rate(row["hand_off_rate"]),
                row["cost_share_usd"],
                str(row["replaced"]["answers"]),
                str(row["replaced"]["labelled"]),
                rate(row["replaced"]["accuracy"]),
            ]
        )
    widths = [max(len(row[i]) for row in cells) for i in range(len(headings))]
    lines += [
        "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
        for row in cells
    ]
    return "\n".join(lines)
