from flask import Blueprint, jsonify, request, session
from helper import isauthorized
from db import *

user_app = Blueprint("users_app", __name__, url_prefix="/api/app")

@user_app.route("/register", methods=["POST"])
def app_users_register():
    json_   = request.json
    email   = json_.get("email")
    user    = json_.get("username")
    passwrd = json_.get("password")
    token     = json_.get("token")
    app_id = json_.get("app_id")


    response = user_creation({"email": email, "username": user, "password": passwrd, "key": token, "app_id": app_id, "address": request.remote_addr})
    if response["response"] == "ok":
        session["user_id"] = str(response["user_id"])

    return jsonify(response)

@user_app.route("/login", methods=["POST"])
def app_users_login():
    json_   = request.json
    user    = json_.get("username")
    passwrd = json_.get("password")
    app_id  = json_.get("app_id")

    response = user_login({"username": user, "password": passwrd, "app_id": app_id, "address": request.remote_addr})
    if response["response"] == "ok":
        session["user_id"] = str(response["user_id"])

    return jsonify(response)