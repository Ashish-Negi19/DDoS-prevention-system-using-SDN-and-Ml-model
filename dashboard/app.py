from flask import Flask, render_template, jsonify
import sys
import os

# Add parent directory to path to import db_manager
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import db_manager

app = Flask(__name__)

# Ensure DB is initialized
db_manager.init_db()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status')
def get_status():
    """Returns JSON payload with current database statistics."""
    try:
        stats = db_manager.get_dashboard_stats()
        return jsonify({
            "status": "success",
            "data": stats
        })
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500

if __name__ == '__main__':
    print("Starting Dashboard server on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=True)
