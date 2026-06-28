import sqlite3
import os
import datetime

# Define database path relative to this file
DB_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(DB_DIR, 'sdn_ddos.db')

def init_db():
    """Initializes the SQLite database with required tables."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip TEXT,
            dst_ip TEXT,
            prediction TEXT,
            details TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip TEXT PRIMARY KEY,
            block_time DATETIME DEFAULT CURRENT_TIMESTAMP,
            reason TEXT
        )
    ''')
    
    conn.commit()
    conn.close()
    print(f"Database initialized at {DB_PATH}")

def log_event(src_ip, dst_ip, prediction_val, details=""):
    """Logs a classification event and updates blocked IPs if malicious."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    prediction_str = "DDoS" if prediction_val == 1 else "BENIGN"
    
    cursor.execute(
        "INSERT INTO security_events (src_ip, dst_ip, prediction, details) VALUES (?, ?, ?, ?)",
        (src_ip, dst_ip, prediction_str, details)
    )
    
    if prediction_val == 1:
        cursor.execute(
            "INSERT OR IGNORE INTO blocked_ips (ip, reason) VALUES (?, ?)",
            (src_ip, f"DDoS Attack targeting {dst_ip}")
        )
        
    conn.commit()
    conn.close()

def get_dashboard_stats():
    """Retrieves statistics for the web dashboard."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM security_events")
    total_events = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM security_events WHERE prediction='DDoS'")
    total_attacks = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM blocked_ips")
    total_blocked = cursor.fetchone()[0]
    
    cursor.execute("SELECT ip, block_time, reason FROM blocked_ips ORDER BY block_time DESC LIMIT 10")
    recent_blocked = [dict(row) for row in cursor.fetchall()]
    
    cursor.execute("SELECT timestamp, src_ip, dst_ip, prediction FROM security_events ORDER BY id DESC LIMIT 15")
    recent_events = [dict(row) for row in cursor.fetchall()]
    
    conn.close()
    
    return {
        "total_events": total_events,
        "total_attacks": total_attacks,
        "total_blocked": total_blocked,
        "recent_blocked": recent_blocked,
        "recent_events": recent_events
    }

if __name__ == "__main__":
    init_db()
