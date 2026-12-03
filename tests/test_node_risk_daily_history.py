from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from logrisk.database import PostgresDatabase, SQLiteDatabase
from logrisk.node_risk import NodeRiskService
from tests.test_node_risk import record, services


@pytest.fixture(params=("sqlite", "postgres"))
def risk_database(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[SQLiteDatabase | PostgresDatabase]:
    if request.param == "sqlite":
        yield SQLiteDatabase(tmp_path / "logrisk.sqlite3")
        return

    base_url = os.getenv("LOGRISK_TEST_POSTGRES_URL")
    if not base_url:
        pytest.skip("未设置 LOGRISK_TEST_POSTGRES_URL")
    psycopg = pytest.importorskip("psycopg")
    from psycopg import sql
    from psycopg.conninfo import make_conninfo

    schema = "logrisk_daily_" + uuid.uuid4().hex
    with psycopg.connect(base_url, autocommit=True) as connection:
        connection.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    try:
        database = PostgresDatabase(
            make_conninfo(base_url, options=f"-c search_path={schema}"), state_root=tmp_path, migrate=False,
        )
        # Apply the migrations that own the two tables used by the daily writer.
        with database.transaction() as connection:
            for name in ("0005_node_risk_semantics.sql", "0027_node_projection_revisions.sql"):
                connection.executescript((database.migrations_dir / name).read_text(encoding="utf-8"))
        yield database
    finally:
        with psycopg.connect(base_url, autocommit=True) as connection:
            connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_daily_upsert_keeps_each_peak_independently(risk_database: SQLiteDatabase | PostgresDatabase) -> None:
    subject = NodeRiskService(risk_database, Path("configs/node_risk.yaml"))
    now = datetime.fromisoformat("2026-07-19T12:00:00+00:00")
    cluster, node_id = "prod-a", "gpu-node-01"
    event = {
        "last_seen": now.isoformat(), "status": "active", "severity": "high", "risk_domain": "gpu",
        "risk_type": "gpu.video_processor_exception", "occurrence_count": 1,
    }
    with risk_database.transaction() as connection:
        connection.execute(
            "INSERT INTO node_risk_score_samples(sample_id,cluster,node_id,revision,assessed_at,overall_score) "
            "VALUES ('sample',?,?,?,?,0)", (cluster, node_id, 0, now.isoformat()),
        )

    for event_score, overall_score, expected in (
        (60.5, 70.25, (60.5, 70.25)),
        (80.75, 50.0, (80.75, 70.25)),
        (20.0, 90.5, (80.75, 90.5)),
        (10.0, 30.0, (80.75, 90.5)),
    ):
        # Recompute the incoming peak from one sample so it can fall below the stored daily peak.
        with risk_database.transaction() as connection:
            connection.execute(
                "UPDATE node_risk_score_samples SET overall_score=? WHERE sample_id='sample'", (overall_score,),
            )
        subject._refresh_daily(cluster, node_id, [dict(event, base_score=event_score)], overall_score, now)
        with risk_database.transaction() as connection:
            row = connection.execute(
                "SELECT max_event_score, max_overall_score FROM node_risk_daily WHERE cluster=? AND node_id=? AND date=?",
                (cluster, node_id, now.date().isoformat()),
            ).fetchone()
        assert row is not None
        assert (row[0], row[1]) == expected


def test_daily_peak_does_not_decrease_after_later_lower_score(tmp_path):
    semantics, subject = services(tmp_path)
    critical = record("NVRM: Xid (0000:65:00): 79, GPU has fallen off the bus", line_id="critical")
    created = subject.ingest(semantics.match(critical), source_record=critical, source_job_id="job")
    peak = subject.daily("prod-a", "gpu-node-01")[0]["max_overall_score"]
    subject.recover_event(created["event_id"], operator="qa", reason="fixed")
    assert subject.daily("prod-a", "gpu-node-01")[0]["max_overall_score"] == peak
