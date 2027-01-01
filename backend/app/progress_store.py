"""SQLite progress store for resumable jobs."""

import json
import sqlite3
import time
from pathlib import Path


class ProgressStore:
    def __init__(self, db_path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS job_runs ("
            "job_id TEXT PRIMARY KEY, engagement_id TEXT, status TEXT, "
            "result_json TEXT, started_at REAL, finished_at REAL)")
        self.conn.commit()

    def is_done(self, job_id: str) -> bool:
        cur = self.conn.execute("SELECT status FROM job_runs WHERE job_id=?", (job_id,))
        row = cur.fetchone()
        return bool(row and row[0] == "done")

    def mark_started(self, job_id: str, engagement_id: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO job_runs (job_id, engagement_id, status, started_at) VALUES (?,?,?,?)",
            (job_id, engagement_id, "running", time.time()))
        self.conn.commit()

    def mark_done(self, job_id: str, result) -> None:
        self.conn.execute(
            "UPDATE job_runs SET status=?, result_json=?, finished_at=? WHERE job_id=?",
            ("done", json.dumps(result), time.time(), job_id))
        self.conn.commit()

    def load_result(self, job_id: str):
        cur = self.conn.execute("SELECT result_json FROM job_runs WHERE job_id=?", (job_id,))
        row = cur.fetchone()
        if row and row[0]:
            try:
                return json.loads(row[0])
            except Exception:
                return None
        return None

    def close(self):
        self.conn.close()
