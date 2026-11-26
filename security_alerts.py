
"""
Atelier Fashion Booking System
Security Alert Emails

Sends security notifications for:
- Account lockout tiers 1, 2 and 3
- IP blocking events

Successful sends are recorded as ALERT_EMAIL_SENT.
Email failures never reverse a saved lockout.
"""

import re

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import (
    g,
    has_request_context,
    request,
    url_for
)

from security_settings import (
    LOGIN_LOCKOUT_TIERS,
    IP_BLOCK_THRESHOLD,
    IP_BLOCK_DURATION_MINUTES
)


PHT = timezone(
    timedelta(hours=8)
)


def install_security_alerts(
    app,
    db,
    user_model,
    original_audit_event,
    smtp_send,
    email_is_configured
):
    """
    Preserve existing audit behavior and add
    security email notifications.
    """

    def queue_alert(
        kind,
        user_id,
        attempts,
        seconds
    ):
        if not has_request_context():
            return

        pending = getattr(
            g,
            "atelier_security_alerts",
            None
        )

        if pending is None:
            pending = []
            g.atelier_security_alerts = pending

        pending.append({
            "kind": kind,
            "user_id": user_id,
            "attempts": attempts,
            "seconds": seconds,
            "ip": request.remote_addr or "Unknown",
            "browser": (
                request.headers.get("User-Agent")
                or "Unknown"
            )[:300],
            "time": datetime.now(PHT).strftime(
                "%Y-%m-%d %I:%M:%S %p PHT"
            )
        })

    # ======================================================
    # AUDIT EVENT WRAPPER
    # ======================================================

    def audit_with_alerts(
        event_type,
        *,
        success,
        user=None,
        email=None,
        details="",
        username_typed=None
    ):

        result = original_audit_event(
            event_type,
            success=success,
            user=user,
            email=email,
            details=details,
            username_typed=username_typed
        )

        if not has_request_context():
            return result

        if (
            event_type == "ACCOUNT_LOCKED"
            and user is not None
        ):

            match = re.fullmatch(
                r"(\d+) failures; (\d+)s",
                str(details).strip()
            )

            if match:

                attempts, seconds = map(
                    int,
                    match.groups()
                )

                expected = LOGIN_LOCKOUT_TIERS.get(
                    attempts
                )

                if expected == seconds:

                    queue_alert(
                        "account",
                        user.id,
                        attempts,
                        seconds
                    )

        elif event_type == "IP_BLOCKED":

            queue_alert(
                "ip",
                None,
                IP_BLOCK_THRESHOLD,
                IP_BLOCK_DURATION_MINUTES * 60
            )

        return result

    # ======================================================
    # DELIVER EMAILS AFTER THE REQUEST
    # ======================================================

    @app.after_request
    def deliver_security_alerts(response):

        pending = getattr(
            g,
            "atelier_security_alerts",
            []
        )

        if (
            not pending
            or response.status_code >= 400
        ):
            return response

        if not email_is_configured():

            app.logger.warning(
                "Security alert not sent: "
                "SMTP is not configured."
            )

            return response

        try:

            admin_accounts = None

            for alert in pending:

                kind = alert["kind"]

                if kind == "account":

                    user = db.session.get(
                        user_model,
                        alert["user_id"]
                    )

                    recipients = (
                        [user]
                        if user is not None
                        else []
                    )

                else:

                    if admin_accounts is None:

                        admin_accounts = db.session.scalars(
                            db.select(user_model).where(
                                user_model.role == "admin"
                            )
                        ).all()

                    recipients = admin_accounts

                for recipient in recipients:

                    if not recipient.email:
                        continue

                    message = EmailMessage()

                    message["From"] = app.config[
                        "MAIL_FROM"
                    ]

                    message["To"] = recipient.email

                    if kind == "account":

                        message["Subject"] = (
                            "Failed sign-in attempts "
                            "on your account"
                        )

                        reset_link = (
                            app.config["APP_BASE_URL"].rstrip("/")
                            + url_for("forgot_password")
                        )

                        body = (
                            f"Hello {recipient.full_name},\n\n"
                            "We detected repeated failed "
                            "sign-in attempts on your "
                            "Atelier account.\n\n"
                            f"Failed attempts: {alert['attempts']}\n"
                            f"Lockout duration: {alert['seconds']} seconds\n"
                            f"Date and time: {alert['time']}\n"
                            f"IP address: {alert['ip']}\n"
                            f"Browser/device: {alert['browser']}\n\n"
                            "If this was not you, reset "
                            "your password now:\n"
                            f"{reset_link}\n\n"
                            "Never share your password "
                            "or verification codes.\n\n"
                            "Atelier Studio"
                        )

                    else:

                        message["Subject"] = (
                            "Atelier Security Alert | "
                            "Network login block"
                        )

                        body = (
                            f"Hello {recipient.full_name},\n\n"
                            "Atelier blocked a network "
                            "source after repeated failed "
                            "sign-in attempts.\n\n"
                            f"Failed attempts: {alert['attempts']}\n"
                            f"Block duration: {alert['seconds']} seconds\n"
                            f"Date and time: {alert['time']}\n"
                            f"IP address: {alert['ip']}\n"
                            f"Browser/device: {alert['browser']}\n\n"
                            "Please review the Security "
                            "Monitoring Dashboard.\n\n"
                            "Atelier Studio"
                        )

                    message.set_content(body)

                    try:

                        smtp_send(message)

                        # Record only successfully
                        # accepted SMTP sends.
                        original_audit_event(
                            "ALERT_EMAIL_SENT",
                            success=True,
                            user=recipient,
                            details=(
                                f"{kind} security alert "
                                f"sent; threshold "
                                f"{alert['attempts']}"
                            )
                        )

                        db.session.commit()

                    except Exception:

                        db.session.rollback()

                        app.logger.exception(
                            "Security alert delivery "
                            "or audit logging failed."
                        )

        except Exception:

            db.session.rollback()

            app.logger.exception(
                "Unable to process security "
                "alert recipients."
            )

        return response

    return audit_with_alerts
