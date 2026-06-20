from flask import Flask, jsonify, request
from flask_cors import CORS
from datetime import datetime
import jwt
import sqlite3
import os
from functools import wraps

app = Flask(__name__)
CORS(app)
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'

# ============================================
# DATABASE
# ============================================
def get_db():
    conn = sqlite3.connect('cloudops.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            first_name TEXT,
            last_name TEXT,
            role TEXT DEFAULT 'user',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS environments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            region TEXT DEFAULT 'eu-central-1',
            status TEXT DEFAULT 'draft',
            user_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS deployments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            environment_id INTEGER,
            image TEXT,
            replicas INTEGER DEFAULT 1,
            status TEXT DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (environment_id) REFERENCES environments (id)
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# ============================================
# AUTH MIDDLEWARE
# ============================================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({"error": "Authorization header required"}), 401
        
        try:
            token = token.split(' ')[1]  # Bearer TOKEN
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            request.user_id = data['user_id']
        except:
            return jsonify({"error": "Invalid token"}), 401
        
        return f(*args, **kwargs)
    return decorated

# ============================================
# HEALTH CHECK
# ============================================
@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "healthy",
        "timestamp": int(datetime.now().timestamp())
    })

# ============================================
# REGISTER
# ============================================
@app.route('/api/v1/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    first_name = data.get('firstName', '')
    last_name = data.get('lastName', '')
    
    if not email or not password:
        return jsonify({"error": "Email and password required"}), 400
    
    conn = get_db()
    try:
        conn.execute(
            'INSERT INTO users (email, password, first_name, last_name) VALUES (?, ?, ?, ?)',
            (email, password, first_name, last_name)
        )
        conn.commit()
        user_id = conn.lastrowid
        conn.close()
        
        return jsonify({
            "message": "User registered successfully",
            "user": {
                "id": user_id,
                "email": email,
                "firstName": first_name,
                "lastName": last_name,
                "role": "user"
            }
        }), 201
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "User already exists"}), 400

# ============================================
# LOGIN
# ============================================
@app.route('/api/v1/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    
    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE email = ? AND password = ?',
        (email, password)
    ).fetchone()
    conn.close()
    
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401
    
    token = jwt.encode({
        'user_id': user['id'],
        'email': user['email'],
        'role': user['role'],
        'exp': datetime.utcnow().timestamp() + 86400  # 24h
    }, app.config['SECRET_KEY'], algorithm='HS256')
    
    return jsonify({
        "token": token,
        "user": {
            "id": user['id'],
            "email": user['email'],
            "firstName": user['first_name'],
            "lastName": user['last_name'],
            "role": user['role']
        }
    })

# ============================================
# ENVIRONMENTS
# ============================================
@app.route('/api/v1/environments', methods=['GET'])
@token_required
def get_environments():
    conn = get_db()
    envs = conn.execute(
        'SELECT * FROM environments WHERE user_id = ?',
        (request.user_id,)
    ).fetchall()
    conn.close()
    
    return jsonify({
        "environments": [dict(env) for env in envs]
    })

@app.route('/api/v1/environments', methods=['POST'])
@token_required
def create_environment():
    data = request.get_json()
    name = data.get('name')
    description = data.get('description', '')
    region = data.get('region', 'eu-central-1')
    
    conn = get_db()
    cursor = conn.execute(
        'INSERT INTO environments (name, description, region, user_id) VALUES (?, ?, ?, ?)',
        (name, description, region, request.user_id)
    )
    conn.commit()
    env_id = cursor.lastrowid
    conn.close()
    
    return jsonify({
        "message": "Environment created successfully",
        "environment": {
            "id": env_id,
            "name": name,
            "description": description,
            "region": region,
            "status": "draft"
        }
    }), 201

# ============================================
# PROFILE
# ============================================
@app.route('/api/v1/profile', methods=['GET'])
@token_required
def get_profile():
    conn = get_db()
    user = conn.execute(
        'SELECT id, email, first_name, last_name, role FROM users WHERE id = ?',
        (request.user_id,)
    ).fetchone()
    conn.close()
    
    return jsonify({
        "user": dict(user)
    })

# ============================================
# DEPLOYMENTS
# ============================================
@app.route('/api/v1/deployments', methods=['GET'])
@token_required
def get_deployments():
    env_id = request.args.get('environmentId')
    conn = get_db()
    if env_id:
        deps = conn.execute(
            'SELECT * FROM deployments WHERE environment_id = ?',
            (env_id,)
        ).fetchall()
    else:
        deps = conn.execute(
            'SELECT * FROM deployments'
        ).fetchall()
    conn.close()
    
    return jsonify({
        "deployments": [dict(dep) for dep in deps]
    })

@app.route('/api/v1/deployments', methods=['POST'])
@token_required
def create_deployment():
    data = request.get_json()
    conn = get_db()
    cursor = conn.execute(
        'INSERT INTO deployments (name, environment_id, image, replicas) VALUES (?, ?, ?, ?)',
        (data.get('name'), data.get('environmentId'), data.get('image'), data.get('replicas', 1))
    )
    conn.commit()
    dep_id = cursor.lastrowid
    conn.close()
    
    return jsonify({
        "message": "Deployment created successfully",
        "deployment": {
            "id": dep_id,
            "name": data.get('name'),
            "image": data.get('image'),
            "replicas": data.get('replicas', 1),
            "status": "pending"
        }
    }), 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=False)