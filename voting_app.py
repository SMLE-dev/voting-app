# voting_app.py
from flask import Flask, render_template_string, request, redirect, url_for, session, flash, g
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

DB = "voting.db"
SECRET_KEY = "change-me-to-a-strong-secret"

app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY

# ---------- DB helpers ----------
def get_db():
    db = getattr(g, '_db', None)
    if db is None:
        db = g._db = sqlite3.connect(DB)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    db = get_db()
    cur = db.cursor()
    # users: admin and voters
    cur.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        full_name TEXT,
        role TEXT NOT NULL DEFAULT 'voter' -- voter or admin
    )''')
    # elections
    cur.execute('''
    CREATE TABLE IF NOT EXISTS elections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        start_at TEXT, -- ISO datetime or NULL
        end_at TEXT,   -- ISO datetime or NULL
        is_open INTEGER DEFAULT 0
    )''')
    # candidates for an election
    cur.execute('''
    CREATE TABLE IF NOT EXISTS candidates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        FOREIGN KEY (election_id) REFERENCES elections(id) ON DELETE CASCADE
    )''')
    # votes: one row per vote; we enforce one vote per user per election
    cur.execute('''
    CREATE TABLE IF NOT EXISTS votes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        election_id INTEGER NOT NULL,
        candidate_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (election_id) REFERENCES elections(id),
        FOREIGN KEY (candidate_id) REFERENCES candidates(id),
        FOREIGN KEY (user_id) REFERENCES users(id),
        UNIQUE (election_id, user_id)
    )''')
    db.commit()

def seed_admin():
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", ("admin",))
    if not cur.fetchone():
        cur.execute("INSERT INTO users (username, password_hash, full_name, role) VALUES (?, ?, ?, ?)",
                    ("admin", generate_password_hash("adminpass"), "Administrator", "admin"))
        db.commit()

@app.before_request
def before_request():
    get_db()
    init_db()
    seed_admin()

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_db', None)
    if db is not None:
        db.close()

# ---------- Auth helpers ----------
def current_user():
    uid = session.get('user_id')
    if not uid:
        return None
    cur = get_db().execute("SELECT id, username, full_name, role FROM users WHERE id = ?", (uid,))
    return cur.fetchone()

def login_user(user_row):
    session['user_id'] = user_row['id']

def logout_user():
    session.pop('user_id', None)

# ---------- Routes ----------
# Home / index
@app.route('/')
def index():
    user = current_user()
    db = get_db()
    elections = db.execute("SELECT * FROM elections ORDER BY id DESC").fetchall()
    return render_template_string(TEMPLATE_INDEX, user=user, elections=elections)

# Register (voters)
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        fullname = request.form.get('full_name','').strip()
        if not username or not password:
            flash("Provide username and password", "danger")
            return redirect(url_for('register'))
        db = get_db()
        try:
            db.execute("INSERT INTO users (username, password_hash, full_name, role) VALUES (?, ?, ?, ?)",
                       (username, generate_password_hash(password), fullname, 'voter'))
            db.commit()
            flash("Account created. Please login.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Username already exists", "danger")
            return redirect(url_for('register'))
    return render_template_string(TEMPLATE_REGISTER)

# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        cur = get_db().execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cur.fetchone()
        if user and check_password_hash(user['password_hash'], password):
            login_user(user)
            flash("Logged in", "success")
            return redirect(url_for('index'))
        flash("Invalid username or password", "danger")
    return render_template_string(TEMPLATE_LOGIN)

# Logout
@app.route('/logout')
def logout():
    logout_user()
    flash("Logged out", "info")
    return redirect(url_for('index'))

# Admin dashboard: create election & candidates
@app.route('/admin')
def admin_dashboard():
    user = current_user()
    if not user or user['role'] != 'admin':
        flash("Admin area. Please login as admin.", "danger")
        return redirect(url_for('login'))
    db = get_db()
    elections = db.execute("SELECT * FROM elections ORDER BY id DESC").fetchall()
    return render_template_string(TEMPLATE_ADMIN, user=user, elections=elections)

@app.route('/admin/election/create', methods=['GET', 'POST'])
def create_election():
    user = current_user()
    if not user or user['role'] != 'admin':
        flash("Admin only", "danger")
        return redirect(url_for('login'))
    if request.method == 'POST':
        title = request.form['title'].strip()
        desc = request.form.get('description','').strip()
        db = get_db()
        db.execute("INSERT INTO elections (title, description, is_open) VALUES (?, ?, 0)", (title, desc))
        db.commit()
        flash("Election created", "success")
        return redirect(url_for('admin_dashboard'))
    return render_template_string(TEMPLATE_CREATE_ELECTION)

@app.route('/admin/election/<int:eid>/candidates', methods=['GET','POST'])
def manage_candidates(eid):
    user = current_user()
    if not user or user['role'] != 'admin':
        flash("Admin only", "danger")
        return redirect(url_for('login'))
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (eid,)).fetchone()
    if request.method == 'POST':
        name = request.form['name'].strip()
        desc = request.form.get('description','').strip()
        db.execute("INSERT INTO candidates (election_id, name, description) VALUES (?, ?, ?)", (eid, name, desc))
        db.commit()
        flash("Candidate added", "success")
        return redirect(url_for('manage_candidates', eid=eid))
    candidates = db.execute("SELECT * FROM candidates WHERE election_id = ?", (eid,)).fetchall()
    return render_template_string(TEMPLATE_MANAGE_CANDIDATES, election=election, candidates=candidates)

@app.route('/admin/election/<int:eid>/toggle', methods=['POST'])
def toggle_election(eid):
    user = current_user()
    if not user or user['role'] != 'admin':
        flash("Admin only", "danger")
        return redirect(url_for('login'))
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (eid,)).fetchone()
    if not election:
        flash("Election not found", "danger")
        return redirect(url_for('admin_dashboard'))
    new_status = 0 if election['is_open'] else 1
    db.execute("UPDATE elections SET is_open = ? WHERE id = ?", (new_status, eid))
    db.commit()
    flash("Election status updated", "success")
    return redirect(url_for('admin_dashboard'))

# View election and vote
@app.route('/election/<int:eid>')
def view_election(eid):
    user = current_user()
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (eid,)).fetchone()
    if not election:
        flash("Election not found", "danger")
        return redirect(url_for('index'))
    candidates = db.execute("SELECT * FROM candidates WHERE election_id = ?", (eid,)).fetchall()
    has_voted = False
    if user:
        v = db.execute("SELECT * FROM votes WHERE election_id = ? AND user_id = ?", (eid, user['id'])).fetchone()
        has_voted = bool(v)
    # compute current results (only if election is open or closed and admin/view rules allow)
    results = db.execute('''
        SELECT c.id, c.name, COUNT(v.id) as votes
        FROM candidates c
        LEFT JOIN votes v ON v.candidate_id = c.id
        WHERE c.election_id = ?
        GROUP BY c.id
        ORDER BY votes DESC
    ''', (eid,)).fetchall()
    return render_template_string(TEMPLATE_ELECTION_PAGE, election=election, candidates=candidates, user=user, has_voted=has_voted, results=results)

@app.route('/election/<int:eid>/vote', methods=['POST'])
def cast_vote(eid):
    user = current_user()
    if not user:
        flash("Login to vote", "danger")
        return redirect(url_for('login'))
    candidate_id = int(request.form.get('candidate_id', 0))
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (eid,)).fetchone()
    if not election:
        flash("Election not found", "danger")
        return redirect(url_for('index'))
    if not election['is_open']:
        flash("Election is not open for voting", "warning")
        return redirect(url_for('view_election', eid=eid))
    # check user already voted
    prev = db.execute("SELECT * FROM votes WHERE election_id = ? AND user_id = ?", (eid, user['id'])).fetchone()
    if prev:
        flash("You have already voted in this election", "info")
        return redirect(url_for('view_election', eid=eid))
    # validate candidate
    cand = db.execute("SELECT * FROM candidates WHERE id = ? AND election_id = ?", (candidate_id, eid)).fetchone()
    if not cand:
        flash("Invalid candidate", "danger")
        return redirect(url_for('view_election', eid=eid))
    # insert vote
    db.execute("INSERT INTO votes (election_id, candidate_id, user_id, created_at) VALUES (?, ?, ?, ?)",
               (eid, candidate_id, user['id'], datetime.utcnow().isoformat()))
    db.commit()
    flash("Vote recorded — thank you!", "success")
    return redirect(url_for('view_election', eid=eid))

# Simple results page (visible to all if election is open or closed - modify policy as needed)
@app.route('/election/<int:eid>/results')
def election_results(eid):
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (eid,)).fetchone()
    if not election:
        flash("Election not found", "danger")
        return redirect(url_for('index'))
    results = db.execute('''
        SELECT c.id, c.name, COUNT(v.id) as votes
        FROM candidates c
        LEFT JOIN votes v ON v.candidate_id = c.id
        WHERE c.election_id = ?
        GROUP BY c.id
        ORDER BY votes DESC
    ''', (eid,)).fetchall()
    return render_template_string(TEMPLATE_RESULTS, election=election, results=results)

# ---------- Templates ----------
# For brevity templates are simple HTML strings; you can split into files later.
# TEMPLATE_INDEX, TEMPLATE_REGISTER, TEMPLATE_LOGIN, TEMPLATE_ADMIN, TEMPLATE_CREATE_ELECTION,
# TEMPLATE_MANAGE_CANDIDATES, TEMPLATE_ELECTION_PAGE, TEMPLATE_RESULTS

TEMPLATE_BASE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Institute Voting</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    body{font-family:Arial, sans-serif; background:#f6f8fb; color:#222; margin:0}
    header{background:#2c3e50;color:#fff;padding:12px 16px}
    header a{color:#fff;text-decoration:none;margin-right:12px}
    .wrap{max-width:900px;margin:20px auto;padding:16px}
    .card{background:#fff;padding:16px;border-radius:8px;box-shadow:0 4px 14px rgba(20,30,50,0.06)}
    form input, form select{padding:8px;width:100%;margin-bottom:8px;border:1px solid #ddd;border-radius:6px}
    button{background:#2c3e50;color:#fff;padding:8px 12px;border:none;border-radius:6px;cursor:pointer}
    .muted{color:#666;font-size:0.95rem}
    .flash{padding:10px;border-radius:6px;margin-bottom:12px}
    .flash.success{background:#e6f4ea;color:#0b5; border:1px solid #bde6c8}
    .flash.danger{background:#ffe6e6;color:#b00;border:1px solid #f2c2c2}
    .flex{display:flex;gap:12px;flex-wrap:wrap}
    .candidate{padding:12px;border-radius:6px;border:1px solid #eee;margin-bottom:8px}
  </style>
</head>
<body>
  <header>
    <a href="{{ url_for('index') }}"><strong>Institute Voting</strong></a>
    {% if user %}
      Hello, {{ user['username'] }} {% if user['role']=='admin' %}(admin){% endif %} |
      <a href="{{ url_for('logout') }}">Logout</a>
      {% if user['role']=='admin' %} | <a href="{{ url_for('admin_dashboard') }}">Admin</a>{% endif %}
    {% else %}
      <a href="{{ url_for('login') }}">Login</a> | <a href="{{ url_for('register') }}">Register</a>
    {% endif %}
  </header>
  <div class="wrap">
    {% with messages = get_flashed_messages(with_categories=true) %}
      {% if messages %}
        {% for cat, msg in messages %}
          <div class="flash {{ 'success' if cat=='success' else ('danger' if cat=='danger' else '') }}">{{ msg }}</div>
        {% endfor %}
      {% endif %}
    {% endwith %}
    {% block content %}{% endblock %}
  </div>
</body>
</html>
"""

TEMPLATE_INDEX = """
{% extends none %}
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Available Elections</h2>
    {% if elections %}
      <ul>
        {% for e in elections %}
          <li>
            <strong>{{ e['title'] }}</strong>
            <div class="muted">{{ e['description'] or '' }}</div>
            <div style="margin-top:6px">
              <a href="{{ url_for('view_election', eid=e['id']) }}">View</a>
              &nbsp;|&nbsp;
              <a href="{{ url_for('election_results', eid=e['id']) }}">Results</a>
              {% if e['is_open'] %}
                <span style="color:green;margin-left:12px">OPEN</span>
              {% else %}
                <span style="color:gray;margin-left:12px">CLOSED</span>
              {% endif %}
            </div>
          </li>
        {% endfor %}
      </ul>
    {% else %}
      <p>No elections yet. Admins can create elections in the Admin area.</p>
    {% endif %}
  </div>
{% endblock %}
"""

TEMPLATE_REGISTER = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Register (Voters)</h2>
    <form method="post">
      <label>Username</label><input name="username" required>
      <label>Full name (optional)</label><input name="full_name">
      <label>Password</label><input type="password" name="password" required>
      <button type="submit">Create account</button>
    </form>
  </div>
{% endblock %}
"""

TEMPLATE_LOGIN = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Login</h2>
    <form method="post">
      <label>Username</label><input name="username" required>
      <label>Password</label><input type="password" name="password" required>
      <button type="submit">Login</button>
    </form>
    <p class="muted">Default admin: <strong>admin</strong> / <strong>adminpass</strong></p>
  </div>
{% endblock %}
"""

TEMPLATE_ADMIN = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Admin Dashboard</h2>
    <p class="muted">Create elections, add candidates, and toggle open/close.</p>
    <p><a href="{{ url_for('create_election') }}">+ Create new election</a></p>
    <h3>Existing Elections</h3>
    <ul>
      {% for e in elections %}
        <li>
          <strong>{{ e['title'] }}</strong> - {% if e['is_open'] %}<span style="color:green">OPEN</span>{% else %}CLOSED{% endif %}
          <div class="muted">{{ e['description'] or '' }}</div>
          <div style="margin-top:6px">
            <a href="{{ url_for('manage_candidates', eid=e['id']) }}">Manage candidates</a>
            &nbsp;|&nbsp;
            <form style="display:inline" method="post" action="{{ url_for('toggle_election', eid=e['id']) }}">
              <button type="submit">{{ 'Close' if e['is_open'] else 'Open' }}</button>
            </form>
            &nbsp;|&nbsp;
            <a href="{{ url_for('election_results', eid=e['id']) }}">Results</a>
          </div>
        </li>
      {% endfor %}
    </ul>
  </div>
{% endblock %}
"""

TEMPLATE_CREATE_ELECTION = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Create Election</h2>
    <form method="post">
      <label>Title</label><input name="title" required>
      <label>Description</label><input name="description">
      <button type="submit">Create</button>
    </form>
  </div>
{% endblock %}
"""

TEMPLATE_MANAGE_CANDIDATES = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Candidates for: {{ election['title'] }}</h2>
    <p class="muted">{{ election['description'] }}</p>
    <form method="post">
      <label>Candidate name</label><input name="name" required>
      <label>Short description</label><input name="description">
      <button type="submit">Add candidate</button>
    </form>
    <h3 style="margin-top:12px">Current candidates</h3>
    <ul>
      {% for c in candidates %}
        <li>{{ c['name'] }} — <span class="muted">{{ c['description'] }}</span></li>
      {% endfor %}
    </ul>
    <p><a href="{{ url_for('admin_dashboard') }}">← Back to admin</a></p>
  </div>
{% endblock %}
"""

TEMPLATE_ELECTION_PAGE = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>{{ election['title'] }}</h2>
    <p class="muted">{{ election['description'] }}</p>
    {% if not election['is_open'] %}
      <p style="color:orange">Voting is currently closed for this election.</p>
    {% endif %}

    <h3>Candidates</h3>
    <form method="post" action="{{ url_for('cast_vote', eid=election['id']) }}">
      {% for c in candidates %}
        <div class="candidate">
          <input type="radio" name="candidate_id" value="{{ c['id'] }}" id="cand-{{ c['id'] }}" {% if not election['is_open'] %}disabled{% endif %}>
          <label for="cand-{{ c['id'] }}"><strong>{{ c['name'] }}</strong></label>
          <div class="muted">{{ c['description'] }}</div>
        </div>
      {% endfor %}
      {% if user %}
        {% if has_voted %}
          <p class="muted">You have already voted in this election.</p>
        {% else %}
          <button type="submit" {% if not election['is_open'] %}disabled{% endif %}>Cast Vote</button>
        {% endif %}
      {% else %}
        <p><a href="{{ url_for('login') }}">Login</a> to vote.</p>
      {% endif %}
    </form>

    <h3 style="margin-top:16px">Current Results</h3>
    <ul>
      {% for r in results %}
        <li>{{ r['name'] }} — {{ r['votes'] }} votes</li>
      {% endfor %}
    </ul>

    <p><a href="{{ url_for('index') }}">← Back to elections</a></p>
  </div>
{% endblock %}
"""

TEMPLATE_RESULTS = """
""" + TEMPLATE_BASE + """
{% block content %}
  <div class="card">
    <h2>Results: {{ election['title'] }}</h2>
    <ul>
      {% for r in results %}
        <li><strong>{{ r['name'] }}</strong> — {{ r['votes'] }} votes</li>
      {% endfor %}
    </ul>
    <p><a href="{{ url_for('view_election', eid=election['id']) }}">Back</a></p>
  </div>
{% endblock %}
"""

if __name__ == '__main__':
    app.run(debug=True)
