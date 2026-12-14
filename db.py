from functools import wraps
from flask import session, jsonify
from psycopg2.pool import SimpleConnectionPool, ThreadedConnectionPool
from psycopg2 import errors
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from datetime import datetime, timedelta, timezone
from helper import *


import os, secrets, datetime

pool = ThreadedConnectionPool(minconn=1, maxconn=10, dsn=os.environ["DATABASE_URL"])
hash_passwrd = PasswordHasher()

# ? Information and explaination
# This db.py file was made for a single clean DB connection
# it was in app.py until i needed to move new endpoints to app_users.py
# app_users.py is for my customers apps users api endpoint so we all use the same connection
# and no other one is made its very clean and easy to read


# ! Technical Features
# - Returns Dicts back and from there a json response is built by flask
# - @isauthorized is not in here as it is specifically meant to be for flask endpoints
# - All passwords are argon2 hashed and never stored as plain text
# - SQL Injections? I do not use fstrings for that exact reason instead we use %s with tuples
# - Email/Username/Password etc validation will be checked here and any error will be thrown back to the flask route to handle

def register(json):
    email   = json.get("email")
    user    = json.get("username")
    passwrd = json.get("password")

    if not (email and user and passwrd):
        return {"response": "no", "reason": "missing sign up details"}

    if len(user) > 12:
        return {"response": "no", "reason": f"username character limit is 12 you have {len(user)}"}

    if len(passwrd) > 128:
        return {"response": "no", "reason": "password character limit has been hit"}

    if not (is_valid_email(email)):
        return {"response": "no", "reason": "please enter in a valid email address"}

    conn = pool.getconn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO accounts (email, username, password_hash, app_limit) "
                "VALUES (%s, %s, %s, %s) RETURNING id",
                (email, user, hash_passwrd.hash(passwrd), 2),
            )
            account_id = cur.fetchone()[0]
    except errors.UniqueViolation:
        return {"response": "no", "reason": "email or username already taken"}
    finally:
        pool.putconn(conn)

    return {"response": "ok", "account_id": account_id}

def login(json):
    user = json.get("user")
    passwd = json.get("password")

    if not (user and passwd):
        return {"response": "no", "reason": "missing login details"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM accounts " \
                "WHERE username = %s",
                (user,)
            )
            row = cur.fetchone()
            saved_user = row[4]
            saved_hash = row[2]
            account_id = row[0]

            if hash_passwrd.verify(saved_hash, passwd) and saved_user == user:
                rehash_ = hash_passwrd.check_needs_rehash(saved_hash)
                if rehash_ is True:
                    rehashed_ = hash_passwrd.hash(passwd)
                    cur.execute(
                        "UPDATE accounts SET password_hash = %s WHERE id = %s",
                        (rehashed_, account_id)
                    )
    except TypeError:
        return {"response": "no", "reason": "username or password incorrect"}
    except VerifyMismatchError:
        return {"response": "no", "reason": "username or password incorrect"}
    finally:
        pool.putconn(conn)

    if hash_passwrd.verify(saved_hash, passwd) and saved_user == user:
        return {"response":  "ok", "account_id": account_id}
    return {"response": "no", "reason": "username or password incorrect"}

def app_creation(json):
    account_id = json.get("account_id")
    app_name = json.get("app_name")
    backup = json.get("backup")

    if not app_name:
        return {"response": "no", "message": "missing app details"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM accounts " \
                "WHERE id = %s",
                (account_id,)
            )
            row = cur.fetchone()
            app_limit = row[6]
            response = total_apps(cur, {"account_id": account_id})

            if response["total_apps"] >= app_limit:
                return {"response": "no", "message": "app limit has been reached please upgrade or delete an app"}

            cur.execute(
                "INSERT INTO apps (account_id, name) " \
                "VALUES (%s, %s) RETURNING id",
                (account_id, app_name)
            )
            app_id = cur.fetchone()[0]
    except:
        return {"response": "no", "message": "error"}
    finally:
        pool.putconn(conn)

    return {"response": "ok", "app_id": str(app_id)}

def get_app_details(json):
    account_id = json.get("account_id")
    app_id = json.get("app_id")

    if not app_id:
        return {"response": "no", "message": "missing app details"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM apps " \
                "WHERE app_id = %s",
                (app_id,)
            )

            rows = cur.fetchall()
            saved_app_id        = rows[0]
            saved_account_id    = rows[1]
            app_name            = rows[2]
            created_at          = rows[3]

            if saved_account_id != account_id:
                return {"response": "no", "message": "not authorized"}
    except:
        return {"response": "no", "message": "error"}

    finally:
        pool.putconn(conn)

    return {"response": "ok", "details": {"app_id": saved_app_id, "app_name": app_name, "created_at": created_at}}


def get_all_apps(json):
    account_id = json.get("account_id")

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM apps " \
                "WHERE account_id = %s",
                (account_id,)
            )

            rows = cur.fetchall()

            apps= {"details": {}}
            for r in rows:
                app_id      = r[0]
                app_name    = r[2]
                created_at  = r[3].isoformat()

                apps["details"].update({
                    app_id:{
                        "app_name": app_name,
                        "created_at": created_at
                    }
                })
    except:
        return {"response": "no", "message": "error"}
    finally:
        pool.putconn(conn)

    return {"response": "ok", "apps": apps}


def get_user_count(json):
    account_id = json.get("account_id")
    app_id = json.get("app_id")

    if app_id is None:
        return {"response": "no", "message": "missing app field"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM apps " \
                "WHERE account_id = %s",
                (account_id,)
            )

            rows = cur.fetchall()

            for r in rows:
                if str(r[0]) == app_id:
                    cur.execute(
                        "SELECT id FROM app_users " \
                        "WHERE app_id = %s",
                        (app_id,)
                    )
                    rows = cur.fetchall()
                    user_count = len(rows)

                    return {"response": "ok", "user_count": user_count}
                
            return {"response": "no", "message": "app not found"}
    except TypeError:
        return {"response": "no", "message": "no users were found"}
    finally:
        pool.putconn(conn)

def create_token(json):
    account_id = json.get("account_id")
    app_id = json.get("app_id")
    plan_level = json.get("plan_level")
    created_at = json.get("created_at")
    expire_date = json.get("expire_date")

    token = secrets.token_hex(24)
    token_prefix = token[:6]
    token_hash = hash_passwrd.hash(token)

    if (app_id and plan_level and created_at and expire_date) is None:
        return {"response": "no", "message": "missing token creating fields"}

    conn = pool.getconn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM apps " \
                "WHERE id = %s",
                (app_id,)
            )
            rows = cur.fetchone()
            saved_account_id = rows[1]

            if saved_account_id != account_id:
                return {"response": "no", "message": "you do not own this app or it does not exist"}


            cur.execute(
                "INSERT INTO app_tokens (app_id, token_hash, token_prefix, plan_level, expires_at, created_at) " \
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (app_id, token_hash, token_prefix, plan_level, expire_date, created_at)
            )

            audit_json = {
                "actor_id": account_id,
                "app_id": app_id,
                "actor_type": "account",
                "action": "token created",
                "target_type": None,
                "target_id": None,
                "address": None,
                "details": {
                    "token_used": f"{token_prefix}...",
                    "plan_level": plan_level,
                    "expire_date": expire_date.strftime("%d/%m/%Y %H:%M:%S"),
                    "created_at": created_at.strftime("%d/%m/%Y %H:%M:%S")
                }
            }
            audit_log(cur, audit_json)
    except:
        return {"response": "no", "message": "error"}
    finally:
        pool.putconn(conn)

    return {"response": "ok", "details": {"token": token, "expire_date": expire_date}, "message": "This is a one time view please either save it or use now."}

def view_tokens(json):
    account_id = json.get("account_id")
    app_id = json.get("app_id")

    if not app_id:
        return {"response": "no", "message": "missing app details"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM apps " \
                "WHERE id = %s",
                (app_id,)
            )
            rows = cur.fetchone()
            saved_account_id = rows[1]

            if saved_account_id != account_id:
                return {"response": "no", "message": "you do not own this app or it does not exist"}

            cur.execute(
                "SELECT * FROM app_tokens " \
                "WHERE app_id = %s",
                (app_id,)
            )
            rows = cur.fetchall()

            if rows == []:
                return {"response": "ok", "message": "no tokens have been created"}

            details = {"details": {}}
            for r in rows:
                token_prefix = r[3]
                plan_level = r[4]
                used = r[5]
                used_at = r[6]
                used_by = r[7]
                expires_at = r[8].isoformat()
                created_at = r[9].isoformat()

                details["details"].update({
                    token_prefix:{
                        "plan_level":   plan_level,
                        "used":         used,
                        "used_at":      used_at,
                        "used_by":      used_by,
                        "expires_at":   expires_at,
                        "created_at":   created_at
                    }
                })
    except:
        return {"response": "no", "message": "error"}
    finally:
        pool.putconn(conn)

    return {"response": "ok", "tokens": details}

def user_creation(json): # ? this is where the users WITHIN the apps create their accounts and tokens are "used" and can not be used again
    email = json.get("email")
    user = json.get("username")
    passwrd = json.get("password")
    token = json.get("key")
    app_id = json.get("app_id")
    ip_address = json.get("address")

    if not (email and user and passwrd and token):
        return {"response": "no", "message": "missing register details"}
    
    if len(user) > 12:
        return {"response": "no", "reason": f"username character limit is 12 you have {len(user)}"}

    if len(passwrd) > 128:
        return {"response": "no", "reason": "password character limit has been hit"}

    if not (is_valid_email(email)):
        return {"response": "no", "reason": "please enter in a valid email address"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM app_tokens " \
                "WHERE app_id = %s",
                (app_id,)
            )
            rows = cur.fetchall()


            if rows == []:
                return {"response": "no", "message": "app may not exist"}

            for r in rows:
                if r[3] == token[:6]:
                    if hash_passwrd.verify(r[2], token) and r[5] is not True:
                        cur.execute(
                            "INSERT INTO app_users (app_id, email, username, password_hash, last_login_at) " \
                            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                            (app_id, email, user, hash_passwrd.hash(passwrd), datetime.datetime.now(timezone.utc))
                        )
                        user_id = cur.fetchone()[0]

                        cur.execute(
                            "UPDATE app_tokens " \
                            "SET used = True, used_at = %s, used_by = %s WHERE id = %s",
                            (datetime.datetime.now(timezone.utc), user_id, r[0])
                        )

                        audit_json = {
                            "actor_id": user_id,
                            "app_id": app_id,
                            "actor_type": "app_user",
                            "action": "account created",
                            "target_type": None,
                            "target_id": None,
                            "address": ip_address,
                            "details": {
                                "token_used": token[:6],
                                "username": user
                            }
                        }
                        audit_log(cur, audit_json)


                        return {"response": "ok", "user_id": user_id}
                    return {"response": "no", "message": "token may be incorrect or it has exipred or it has been used"}
            return {"response": "no", "message": "token was not found"}
    except:
        return {"response": "no", "message": "error"}
    finally:
        pool.putconn(conn)


def view_users(json):
    account_id  = json.get("account_id")
    app_id      = json.get("app_id")

    if not app_id:
        return {"response": "no", "message": "missing app details"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT account_id FROM apps " \
                "WHERE id = %s",
                (app_id,)
            )
            saved_account_id = cur.fetchone()[0]

            if saved_account_id != account_id:
                return {"response": "no", "message": "you are not authorized"}

            cur.execute(
                "SELECT * FROM app_users " \
                "WHERE app_id = %s",
                (app_id,)
            )
            rows = cur.fetchall()
            print(rows)

            if not rows:
                return {"response": "ok", "message": "no users were found"}

            details = {"details": {}}
            for r in rows:
                user_id = r[0]
                email = r[3]
                created_at = r[5]
                plan = r[6]
                plan_status = r[7]
                payment_provider = r[8]
                payment_customer_id = r[9]
                subscription_id = r[10]
                plan_renews_at = r[11]
                username = r[12]
                last_login_at = r[14]
                email_verified = r[15]

                details.update({
                    user_id:{
                        "email": email,
                        "created_at": created_at,
                        "plan": plan,
                        "plan_status": plan_status,
                        "payment_provider": payment_provider,
                        "payment_customer_id": payment_customer_id,
                        "subscription_id": subscription_id,
                        "plan_renews_at": plan_renews_at,
                        "username": username,
                        "last_login_at": last_login_at,
                        "email_verified": email_verified
                    }
                })
            return {"response": "ok", "users": details}
    except:
        return {"response": "no", "message": "error"}
    finally:
        pool.putconn(conn)


def user_login(json):
    user = json.get("username")
    passwrd = json.get("password")
    app_id = json.get("app_id")
    ip_address = json.get("address")

    if not (user and passwrd and app_id):
        return {"response": "no", "message": "missing login details"}

    conn = pool.getconn()

    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM app_users " \
                "WHERE username = %s",
                (user,)
            )

            row = cur.fetchone()
            saved_user = row[12]
            saved_hash = row[13]
            saved_app_id = row[1]
            user_id = row[0]
            failed_logins = row[16]
            locked_until = row[17]
            last_login_at = row[14]

            if locked_until is not None:
                now = datetime.datetime.now(timezone.utc)
                expired = now > locked_until
                if expired is not True:
                    mins, secs = divmod(int((locked_until - now).total_seconds()), 60) # sorry to say but i copied this one line and i feel so bad about it
                    return {"response": "no", "message": f"account has been locked, please try again in: {mins}.{secs:02d}"} # bit here too, but thats it.
                else:
                    cur.execute(
                        "UPDATE app_users "
                        "SET locked_until = %s, failed_logins = %s WHERE id = %s",
                        (None, 0, user_id)
                    )
            cur.execute(
                "SELECT * FROM app_users " \
                "WHERE username = %s",
                (user,)
            )

            row_ = cur.fetchone()

            failed_logins_ = row_[16]

            if failed_logins_ >= 5:
                cur.execute(
                    "UPDATE app_users SET locked_until = %s WHERE id = %s",
                    (datetime.datetime.now(timezone.utc) + timedelta(minutes=10), user_id)
                )

                audit_json = {
                    "actor_id": user_id,
                    "app_id": app_id,
                    "actor_type": "app_user",
                    "action": "account locked",
                    "target_type": None,
                    "target_id": None,
                    "address": ip_address,
                    "details": {
                        "username": user
                    }
                }

                audit_log(cur, audit_json)
                return {"response": "no", "message": f"account has been locked, please try again later"} # bit here too, but thats it.


            try:
                if (hash_passwrd.verify(saved_hash, passwrd) and saved_user == user and saved_app_id == app_id):
                    audit_json = {
                        "actor_id": user_id,
                        "app_id": app_id,
                        "actor_type": "app_user",
                        "action": "logged in",
                        "target_type": None,
                        "target_id": None,
                        "address": ip_address,
                        "details": {
                            "username": user
                        }
                    }
                    audit_log(cur, audit_json)

                    if last_login_at is not None:
                        now = datetime.datetime.now(timezone.utc)
                        expired = now > last_login_at
                        if expired is not True:
                            mins, secs = divmod(int((last_login_at - now).total_seconds()), 60)
                            return {"response": "no", "message": f"you have signed in recently, please try again in: {mins}.{secs:02d}"}
                        
                        cur.execute(
                            "UPDATE app_users "
                            "SET last_login_at = %s WHERE id = %s",
                            (datetime.datetime.now(timezone.utc) + timedelta(minutes=5), user_id)
                        )
                    else:
                        cur.execute(
                            "UPDATE app_users "
                            "SET last_login_at = %s WHERE id = %s",
                            (datetime.datetime.now(timezone.utc) + timedelta(minutes=5), user_id)
                        )


                    
                    return {"response": "ok", "user_id": user_id}
            except VerifyMismatchError:
                cur.execute(
                    "UPDATE app_users SET failed_logins = %s WHERE id = %s",
                    (failed_logins_+1, user_id)
               )
                return {"response": "no", "message": "login details are incorrect"}
    except Exception as e:
        return {"response": "no", "message": repr(e)}
    finally:
        pool.putconn(conn)

def view_audit(json):
    app_id = json.get("app_id")
    page = json.get("page_number")
    account_id = json.get("account_id")

    conn = pool.getconn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM apps " \
                "WHERE id = %s",
                (app_id,)
            )
            rows = cur.fetchone()
            if str(rows[1]) != str(account_id):
                return {"response": "no", "message": "you do not own this application"}

            r = view_audit_log(cur, {"app_id": app_id, "page_number": page})
            return r
    except Exception as e :
        return {"response": "no", "message": repr(e)}
    finally:
        pool.putconn(conn)