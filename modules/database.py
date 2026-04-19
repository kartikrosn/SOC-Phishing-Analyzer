import sqlite3
import json
import os
from datetime import datetime

class Database:
    def __init__(self, db_path="soc_database.db"):
        self.db_path = db_path
        self._init_db()

    def _get_conn(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        with self._get_conn() as conn:
            c = conn.cursor()
            # Emails table
            c.execute('''
                CREATE TABLE IF NOT EXISTS emails (
                    message_id TEXT PRIMARY KEY,
                    sender TEXT,
                    recipient TEXT,
                    subject TEXT,
                    timestamp TEXT,
                    snippet TEXT,
                    analyzed_at TEXT,
                    risk_classification TEXT,
                    risk_score INTEGER,
                    full_analysis_json TEXT
                )
            ''')
            conn.commit()

    def is_processed(self, message_id):
        with self._get_conn() as conn:
            c = conn.cursor()
            c.execute('SELECT 1 FROM emails WHERE message_id = ?', (message_id,))
            return c.fetchone() is not None

    def store_analysis(self, msg_id, metadata, risk_assessment, full_analysis):
        with self._get_conn() as conn:
            c = conn.cursor()
            try:
                c.execute('''
                    INSERT OR REPLACE INTO emails 
                    (message_id, sender, recipient, subject, timestamp, snippet, analyzed_at, risk_classification, risk_score, full_analysis_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    msg_id,
                    metadata.get('from', ''),
                    metadata.get('to', ''),
                    metadata.get('subject', ''),
                    metadata.get('date', ''),
                    metadata.get('snippet', ''),
                    datetime.utcnow().isoformat() + "Z",
                    risk_assessment.get('classification', 'Unknown'),
                    risk_assessment.get('score', 0),
                    json.dumps(full_analysis)
                ))
                conn.commit()
            except Exception as e:
                import logging
                logging.getLogger(__name__).error(f"Failed to store to DB: {e}")

    def get_recent_analyses(self, limit=50):
        with self._get_conn() as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT * FROM emails ORDER BY analyzed_at DESC LIMIT ?', (limit,))
            # Convert to dictionary
            return [dict(row) for row in c.fetchall()]
