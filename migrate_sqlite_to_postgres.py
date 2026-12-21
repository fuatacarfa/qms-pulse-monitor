"""One-time, non-destructive copy of QMS Pulse SQLite records into PostgreSQL.

Usage (PowerShell):
  $env:DATABASE_URL = "<Railway PostgreSQL connection URL>"
  py migrate_sqlite_to_postgres.py --source qms_pulse_v3.db

The script preserves row IDs and skips target rows with the same ID. It does not
modify or delete the SQLite source file.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys

import psycopg
from psycopg import sql


TABLES = (
    "endpoints",
    "measurements",
    "block_observations",
    "finality_observations",
    "block_times",
    "health_score_snapshots",
)


def sqlite_tables(connection: sqlite3.Connection) -> set[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    return {row[0] for row in rows}


def table_columns(connection: sqlite3.Connection, table: str) -> list[str]:
    rows = connection.execute(f'PRAGMA table_info("{table}")').fetchall()
    return [row[1] for row in rows]


def target_columns(connection: psycopg.Connection, table: str) -> list[str]:
    rows = connection.execute(
        """
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = %s
        ORDER BY ordinal_position
        """,
        (table,),
    ).fetchall()
    return [row[0] for row in rows]


def migrate(source_path: str, database_url: str) -> None:
    if not os.path.isfile(source_path):
        raise FileNotFoundError(f"SQLite database not found: {source_path}")

    with sqlite3.connect(source_path) as source, psycopg.connect(database_url) as target:
        source.row_factory = sqlite3.Row
        existing = sqlite_tables(source)
        summary: list[tuple[str, int, int]] = []

        for table in TABLES:
            if table not in existing:
                print(f"SKIP {table}: table is not present in the source database")
                continue

            src_columns = table_columns(source, table)
            dst_columns = target_columns(target, table)
            columns = [name for name in src_columns if name in dst_columns]
            if "id" not in columns:
                raise RuntimeError(f"Cannot safely preserve primary keys for {table}: id column missing")

            quoted_columns = sql.SQL(", ").join(sql.Identifier(name) for name in columns)
            placeholders = sql.SQL(", ").join(sql.Placeholder() for _ in columns)
            statement = sql.SQL(
                "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT (id) DO NOTHING"
            ).format(sql.Identifier(table), quoted_columns, placeholders)

            source_count = source.execute(
                f'SELECT COUNT(*) FROM "{table}"'
            ).fetchone()[0]

            cursor = source.execute(f'SELECT * FROM "{table}" ORDER BY id')
            copied = 0
            while True:
                batch = cursor.fetchmany(1000)
                if not batch:
                    break
                values = [
                    tuple(row[column] for column in columns)
                    for row in batch
                ]
                target.cursor().executemany(statement, values)
                copied += len(values)

            sequence_statement = sql.SQL(
                """
                SELECT setval(
                    pg_get_serial_sequence(%s, 'id'),
                    COALESCE((SELECT MAX(id) FROM {}), 1),
                    (SELECT MAX(id) FROM {}) IS NOT NULL
                )
                """
            ).format(sql.Identifier(table), sql.Identifier(table))
            target.execute(sequence_statement, (table,))

            target_count = target.execute(
                sql.SQL("SELECT COUNT(*) FROM {}").format(sql.Identifier(table))
            ).fetchone()[0]
            summary.append((table, source_count, target_count))
            print(f"{table}: source={source_count}, rows-read={copied}, target={target_count}")

        print("\nMigration check:")
        failed = False
        for table, source_count, target_count in summary:
            status = "OK" if target_count >= source_count else "CHECK"
            print(f"  {table}: {status} (source {source_count}, target {target_count})")
            if target_count < source_count:
                failed = True

        if failed:
            raise RuntimeError("One or more PostgreSQL tables contain fewer rows than the SQLite source.")
        print("\nMigration completed. The SQLite source file was not changed.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Copy QMS Pulse SQLite history into PostgreSQL.")
    parser.add_argument("--source", default="qms_pulse_v3.db", help="Path to the existing SQLite database")
    parser.add_argument("--database-url", default=os.getenv("DATABASE_URL"), help="PostgreSQL URL; normally use DATABASE_URL env var")
    args = parser.parse_args()

    if not args.database_url:
        print("DATABASE_URL is not set. Set it to the Railway PostgreSQL connection URL.", file=sys.stderr)
        return 2

    migrate(args.source, args.database_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
