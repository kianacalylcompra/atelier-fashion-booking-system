
"""
Atelier Studio - 15-minute idle session timeout.

Final submission configuration:
- Session expires after 15 minutes of inactivity.
- Warning appears during the final 60 seconds.
- User activity can extend the authenticated session.
- The "Stay Signed In" button renews the session.
- Background status checks do not renew the session.
- Expiration is enforced by the Flask server.
"""

import re
import time

from flask import (
    flash,
    jsonify,
    redirect,
    request,
    session,
    url_for,
)
from flask_login import current_user, logout_user
from flask_wtf.csrf import generate_csrf

from security_settings import (
    IDLE_TIMEOUT_MINUTES,
    IDLE_WARNING_SECONDS,
)


# ============================================================
# FINAL SESSION SETTINGS
# ============================================================

SESSION_SECONDS = int(IDLE_TIMEOUT_MINUTES * 60)
WARNING_SECONDS = int(IDLE_WARNING_SECONDS)

STATUS_ENDPOINT = "atelier_idle_status"
STAY_ENDPOINT = "atelier_idle_stay"

# Requests to these endpoints must not extend idle time.
NON_ACTIVITY_ENDPOINTS = {
    STATUS_ENDPOINT,
    STAY_ENDPOINT,
    "admin_security_data",
}

JSON_ENDPOINTS = {
    STATUS_ENDPOINT,
    STAY_ENDPOINT,
    "admin_security_data",
}


# ============================================================
# HELPERS
# ============================================================

def _current_time():
    return int(time.time())


def _get_last_active(now):
    """
    Return the last activity timestamp.

    Existing sessions created before this feature was installed
    are initialized with the current time.
    """
    last_active = session.get("atelier_last_active_at")

    if isinstance(last_active, bool) or not isinstance(
        last_active, (int, float)
    ):
        last_active = now
        session["atelier_last_active_at"] = now

    return int(last_active)


def _remaining_seconds(now):
    last_active = _get_last_active(now)

    return max(
        0,
        SESSION_SECONDS - (now - last_active),
    )


def _json_response(payload, status_code=200):
    response = jsonify(payload)
    response.headers["Cache-Control"] = "no-store"
    return response, status_code


# ============================================================
# INSTALL IDLE TIMEOUT
# ============================================================

def install_idle_timeout(app, audit_event=None, database=None):
    """
    Install server-side session expiration, session-status
    endpoints, and the browser warning interface.
    """

    # ========================================================
    # 1. SERVER-ENFORCED IDLE TIMEOUT
    # ========================================================

    @app.before_request
    def atelier_enforce_idle_timeout():

        if not current_user.is_authenticated:
            return None

        now = _current_time()

        remaining = _remaining_seconds(now)

        # ----------------------------------------------------
        # SESSION EXPIRED
        # ----------------------------------------------------

        if remaining <= 0:

            user = current_user._get_current_object()

            if audit_event is not None and database is not None:
                try:
                    audit_event(
                        "SESSION_EXPIRED",
                        success=False,
                        user=user,
                        details=(
                            f"Session expired after "
                            f"{IDLE_TIMEOUT_MINUTES} minutes "
                            f"of inactivity"
                        ),
                    )

                    database.session.commit()

                except Exception:
                    database.session.rollback()

                    app.logger.exception(
                        "Could not record session expiration"
                    )

            logout_user()
            session.clear()

            if request.endpoint in JSON_ENDPOINTS:
                return _json_response(
                    {
                        "authenticated": False,
                        "remaining": 0,
                        "expired": True,
                    },
                    401,
                )

            flash(
                "Your session expired after "
                f"{IDLE_TIMEOUT_MINUTES} minutes "
                "of inactivity. Please sign in again.",
                "danger",
            )

            return redirect(url_for("login"))

        # ----------------------------------------------------
        # REGISTER NORMAL SERVER-SIDE ACTIVITY
        # ----------------------------------------------------
        #
        # Normal page navigation counts as activity.
        # Background polling does not.
        #
        # Explicit browser activity is handled by the
        # CSRF-protected /session-idle/stay endpoint.
        # ----------------------------------------------------

        endpoint = request.endpoint

        if (
            endpoint
            and endpoint not in NON_ACTIVITY_ENDPOINTS
            and endpoint != "static"
        ):
            session["atelier_last_active_at"] = now

        return None

    # ========================================================
    # 2. SESSION STATUS ENDPOINT
    # ========================================================

    @app.route(
        "/session-idle/status",
        methods=["GET"],
        endpoint=STATUS_ENDPOINT,
    )
    def atelier_idle_status():

        if not current_user.is_authenticated:
            return _json_response(
                {
                    "authenticated": False,
                    "remaining": 0,
                    "expired": True,
                },
                401,
            )

        now = _current_time()

        remaining = _remaining_seconds(now)

        return _json_response(
            {
                "authenticated": True,
                "remaining": remaining,
                "warning_seconds": WARNING_SECONDS,
                "session_seconds": SESSION_SECONDS,
                "csrf_token": generate_csrf(),
                "extendable": True,
                "expired": False,
            }
        )

    # ========================================================
    # 3. STAY SIGNED IN ENDPOINT
    # ========================================================
    #
    # Flask-WTF's existing CSRF protection validates the POST.
    # Browser activity and the warning button use this route.
    # ========================================================

    @app.route(
        "/session-idle/stay",
        methods=["POST"],
        endpoint=STAY_ENDPOINT,
    )
    def atelier_idle_stay():

        if not current_user.is_authenticated:
            return _json_response(
                {
                    "authenticated": False,
                    "remaining": 0,
                    "expired": True,
                },
                401,
            )

        now = _current_time()

        # Successful authenticated activity renews the timer.
        session["atelier_last_active_at"] = now

        return _json_response(
            {
                "authenticated": True,
                "remaining": SESSION_SECONDS,
                "warning_seconds": WARNING_SECONDS,
                "extended": True,
                "extendable": True,
                "expired": False,
                "message": "Your session has been extended.",
            }
        )

    # ========================================================
    # 4. INJECT WARNING JAVASCRIPT INTO DASHBOARD PAGES
    # ========================================================

    @app.after_request
    def atelier_add_idle_warning(response):

        pages = {
            "admin_dashboard",
            "client_dashboard",
            "admin_security_logs",
        }

        if (
            request.method != "GET"
            or request.endpoint not in pages
            or response.status_code != 200
            or response.mimetype != "text/html"
            or not current_user.is_authenticated
        ):
            return response

        html = response.get_data(as_text=True)

        if "</body>" not in html.lower():
            return response

        script_url = url_for(
            "static",
            filename="idle_timeout.js",
        )

        if (
            script_url in html
            or 'src="/static/idle_timeout.js"' in html
        ):
            return response

        script = (
            '<script defer src="'
            + script_url
            + '"></script>'
        )

        html = re.sub(
            r"</body\s*>",
            lambda _: script + "</body>",
            html,
            count=1,
            flags=re.I,
        )

        response.set_data(html)
        response.headers["Cache-Control"] = "no-store"

        return response
