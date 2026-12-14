from functools import wraps
from flask import session, jsonify, request
from datetime import datetime, timedelta, timezone


import datetime, re
import json as j

sessions_ = {"sessions": {}}


EMAIL_RE = re.compile(r"[^@\s]+@[^@.\s]+(?:\.[^@.\s]+)+")

def is_valid_email(email: str) -> bool:
    return bool(EMAIL_RE.fullmatch(email.strip()))

def isauthorized(func):
    @wraps(func)
    def child_authorized():
        account_id = session.get("account_id")
        if account_id is None:
            return jsonify({"response": "not authorized"}), 401
        return func()
    return child_authorized

def isauthorized_user(func):
    @wraps(func)
    def child_authorized():
        user_id = session.get("user_id")
        if user_id is None:
            return jsonify({"response": "not authorized"}), 401
        return func()
    return child_authorized

def total_apps(cur, json):
    account_id = json.get("account_id")
    try:
        cur.execute(
            "SELECT * FROM apps " \
            "WHERE account_id = %s",
            (account_id,)
        )
        rows = cur.fetchall()

        app_total = 0
        for i in rows:
            app_total += 1

        return {"response": "ok", "total_apps": app_total}
    except:
        return {"response": "no", "message": "error"}

def audit_log(cur, json):
    actor_id = json.get("actor_id")
    app_id = json.get("app_id")
    actor_type = json.get("actor_type")
    action = json.get("action")
    target_type = json.get("target_type")
    target_id = json.get("target_id")
    details = j.dumps(json.get("details"))
    ip_address = json.get("address")
    created_at = datetime.datetime.now(timezone.utc)

    try:
        cur.execute(
            "INSERT INTO app_audit_log (app_id, actor_type, actor_id, action, target_type, target_id, details, ip_address, created_at) " \
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (app_id, actor_type, actor_id, action, target_type, target_id, details, ip_address, created_at)
        )
    except Exception as e:
        print(repr(e))
        return {"response": "no", "message": "error"}

def view_audit_log(cur, json):
    app_id = json.get("app_id")
    page = json.get("page_number")

    try:
        cur.execute(
            "SELECT * FROM app_audit_log " \
            "WHERE app_id = %s "
            "ORDER BY id DESC "
            "LIMIT 50 OFFSET %s",
            (app_id, int(page * 50))
        )
        rows = cur.fetchall()

        entries = {"entries": {}}

        for r in rows:
            audit_id = r[0]
            actor_type = r[2]
            actor_id = r[3]
            action = r[4]
            target_type = r[5]
            target_id = r[6]
            details = r[7]
            ip_address = r[8]
            created_at = r[9]

            entries["entries"].update({
                audit_id: {
                    "actor_type": actor_type,
                    "actor_id": actor_id,
                    "action": action,
                    "target_type": target_type,
                    "target_id": target_id,
                    "details": details,
                    "ip_address": ip_address,
                    "created_at": created_at
                }
            })

        return {"response": "ok", "entries": entries}
    except KeyError:
        return {"response": "no", "message": "there are no audit log entries"}