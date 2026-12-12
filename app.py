from flask import Flask, render_template, send_from_directory, request, jsonify, session
from psycopg2.pool import SimpleConnectionPool
from psycopg2 import errors
from argon2 import PasswordHasher
from functools import wraps
from helper import isauthorized
from db import *
from datetime import datetime, timedelta, timezone
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from app_users import user_app


import psycopg2, os, secrets, datetime

app = Flask(__name__, static_folder="dist", static_url_path="")
app.secret_key = secrets.token_hex(24)
app.register_blueprint(user_app)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=1)
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_HTTPONLY"] = True 
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


limit = Limiter(
    get_remote_address,
    app=app,
    default_limits=["1000 per hour"],
    storage_uri="memory://"
)

@app.route("/")
def app_landing():
    return send_from_directory(app.static_folder, "index.html")

@app.route("/dashboard")
@isauthorized
def hub_dashboard():
    return send_from_directory(app.static_folder, "dashboard.html")

@app.route("/api/register", methods=["POST"])
@limit.limit("5 per hour")
def app_register():
    json_   = request.json
    response = register(json_)
    if response["response"] == "no":
        return response

    
    session["account_id"] = str(response["account_id"])

    return jsonify({"response": "ok", "message": "account has been created"}), 201

@app.route("/api/login", methods=["POST"])
@limit.limit("10 per hour")
def app_login():
    json_   = request.json
    response = login(json_)
    if response["response"] == "no":
        return jsonify(response)

    session["account_id"] = str(response["account_id"])

    session.permanent = True
    return jsonify({"response": "ok", "message": "logged in"}), 200
    


@app.route("/api/hub/app", methods=["POST"]) # ? This is where my users create their own apps 
@isauthorized
def hub_app_create():
    account_id  = session.get("account_id")
    json_       = request.json
    app_name    = json_.get("app_name")
    backup      = json_.get("backup") # TODO: i need to implement a back up code system for a users app if true we save their apps data and they request a code to retrieve it


    response = app_creation({"account_id": account_id, "app_name": app_name, "backup": backup})
    return jsonify(response)


@app.route("/api/hub/app/details", methods=["POST"]) # ? This is where my users get their specific app details
@isauthorized
def hub_app_details():
    account_id  = session.get("account_id")
    json_       = request.json
    app_id      = json_.get("app_id")

    response = get_app_details({"account_id": account_id, "app_id": app_id})
    return jsonify(response)


@app.route("/api/hub/apps", methods=["GET"]) # ? This is where my users get all app info 
@isauthorized
def hub_app_all():
    account_id = session.get("account_id")

    response = get_all_apps({"account_id": account_id})
    return jsonify(response)

@app.route("/api/hub/users", methods=["POST"]) # ? This is where my users, get their apps user count
@isauthorized
def hub_users():
    account_id  = session.get("account_id")
    json_       = request.json
    app_id      = json_.get("app_id")

    response = get_user_count({"account_id": account_id, "app_id": app_id})
    return jsonify(response)

@app.route("/api/hub/app/token", methods=["POST"])
@isauthorized
@limit.limit("100 per hour")
def token_creation():
    account_id = session.get("account_id")
    json_      = request.json
    app_id     = json_.get("app_id")
    plan_level = json_.get("plan_level")
    time_now = datetime.datetime.now(timezone.utc)
    expire_date = time_now + timedelta(days=30)

    response = create_token({
        "account_id":   account_id, 
        "app_id":       app_id, 
        "plan_level":   plan_level,
        "created_at":   time_now,
        "expire_date":  expire_date
        })
    return jsonify(response)


@app.route("/api/hub/app/tokens", methods=["POST"])
@isauthorized
def token_view():
    account_id = session.get("account_id")
    json_ = request.json
    app_id = json_.get("app_id")

    response = view_tokens({"account_id": account_id, "app_id": app_id})
    return jsonify(response)

@app.route("/api/hub/app/users", methods=["POST"])
@isauthorized
def users_view():
    account_id = session.get("account_id")
    json_ = request.json

    app_id = json_.get("app_id")

    response = view_users({"account_id": account_id, "app_id": app_id})
    return jsonify(response)

@app.route("/api/hub/app/audit_log", methods=["POST"])
@isauthorized
def audit_view():
    account_id = session.get("account_id")
    json_ = request.json

    app_id = json_.get("app_id")
    page = json_.get("page_number")
    response = view_audit({"app_id": app_id, "account_id": account_id, "page_number": page})
    return jsonify(response)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=True)