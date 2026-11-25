from datetime import datetime, timezone
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from app import db
from app.models import User, log_audit_event
from app.utils.validators import validate_registration

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        identifier = (request.form.get("identifier") or "").strip()
        password = request.form.get("password") or ""
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        if not user or not user.is_active or not user.verify_password(password):
            log_audit_event(None, identifier[:64] or "unknown", "LOGIN_FAILED", "user", None, "Invalid credentials.", request.remote_addr)
            flash("Invalid username/email or password.", "danger")
            return render_template("login.html"), 401

        user.last_login_at = datetime.now(timezone.utc)
        db.session.commit()
        login_user(user)
        log_audit_event(user.id, user.username, "LOGIN_SUCCESS", "user", user.id, "User signed in.", request.remote_addr)
        return redirect(url_for("main.dashboard"))

    return render_template("login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("register.html"), 400

        err = validate_registration(username, email, password)
        if err:
            flash(err, "danger")
            return render_template("register.html"), 400

        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already registered.", "danger")
            return render_template("register.html"), 409

        is_first_user = User.query.count() == 0
        user = User(
            username=username,
            email=email,
            role="admin" if is_first_user else "analyst",
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        log_audit_event(user.id, user.username, "USER_REGISTERED", "user", user.id, f"Registered {user.role} account.", request.remote_addr)
        login_user(user)
        return redirect(url_for("main.dashboard"))

    return render_template("register.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_audit_event(current_user.id, current_user.username, "LOGOUT", "user", current_user.id, "User signed out.", request.remote_addr)
    logout_user()
    return redirect(url_for("main.landing"))
