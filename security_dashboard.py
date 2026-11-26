
"""
ATELIER FASHION BOOKING SYSTEM
STEP 15D — COMPLETE SECURITY MONITORING DASHBOARD

Features:
- Admin-only security monitoring
- Today's security statistics
- Failed logins per hour
- Top five IP addresses
- Security monitoring flags
- Filterable audit events
- Protected JSON endpoint
- Compatible with Step 15E monitoring script
"""

import hashlib
import hmac

from datetime import (
    date,
    datetime,
    time,
    timedelta,
    timezone
)

from flask import (
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for
)

from flask_login import current_user

from sqlalchemy import func


# ==========================================================
# PHILIPPINE TIMEZONE
# ==========================================================

PHT = timezone(
    timedelta(hours=8),
    "PHT"
)


# ==========================================================
# DASHBOARD INSTALLATION
# ==========================================================

def install_security_dashboard(
    app,
    db,
    SecurityAudit,
    LoginGuard,
    IPLoginGuard,
    audit_commit
):
    """
    Install the security monitoring dashboard.

    Reuses the existing admin_security_logs endpoint
    to preserve the application's existing URL.
    """

    # ======================================================
    # SECURITY FLAGS DATABASE MODEL
    # ======================================================

    class SecurityFlag(db.Model):

        __tablename__ = "security_flags"

        __table_args__ = (
            db.UniqueConstraint(
                "pattern",
                "target",
                "detected_date",
                name="uq_security_flag_day"
            ),
        )

        id = db.Column(
            db.BigInteger,
            primary_key=True,
            autoincrement=True
        )

        pattern = db.Column(
            db.String(48),
            nullable=False
        )

        target = db.Column(
            db.String(255),
            nullable=False
        )

        severity = db.Column(
            db.String(10),
            nullable=False
        )

        description = db.Column(
            db.String(600),
            nullable=False
        )

        detected_date = db.Column(
            db.Date,
            nullable=False
        )

        created_at = db.Column(
            db.DateTime(timezone=True),
            nullable=False,
            server_default=db.func.current_timestamp()
        )

    # ======================================================
    # FILTER HELPERS
    # ======================================================

    def filters_from_request():

        return {
            "start": request.args.get(
                "start", ""
            ).strip()[:10],

            "end": request.args.get(
                "end", ""
            ).strip()[:10],

            "event": request.args.get(
                "event", ""
            ).strip()[:48],

            "username": request.args.get(
                "username", ""
            ).strip()[:100],

            "ip": request.args.get(
                "ip", ""
            ).strip()[:45]
        }

    def parse_day(value):

        try:
            return (
                date.fromisoformat(value)
                if value
                else None
            )

        except ValueError:
            return None

    def escape_like(value):

        return (
            value
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )

    # ======================================================
    # FILTERED RECENT SECURITY EVENTS
    # ======================================================

    def recent_events(filters):

        query = db.select(SecurityAudit)

        start = parse_day(
            filters["start"]
        )

        end = parse_day(
            filters["end"]
        )

        # Filter by start date in PHT.

        if start:

            begin_utc = datetime.combine(
                start,
                time.min,
                tzinfo=PHT
            ).astimezone(timezone.utc)

            query = query.where(
                SecurityAudit.created_at >= begin_utc
            )

        # Filter by end date in PHT.

        if end:

            end_utc = datetime.combine(
                end + timedelta(days=1),
                time.min,
                tzinfo=PHT
            ).astimezone(timezone.utc)

            query = query.where(
                SecurityAudit.created_at < end_utc
            )

        # Filter by event type.

        if filters["event"]:

            query = query.where(
                SecurityAudit.event_type
                == filters["event"]
            )

        # Filter by username or email.

        if filters["username"]:

            query = query.where(
                SecurityAudit.username_typed.ilike(
                    "%" + escape_like(
                        filters["username"]
                    ) + "%",
                    escape="\\"
                )
            )

        # Filter by IP address.

        if filters["ip"]:

            query = query.where(
                SecurityAudit.ip_address.ilike(
                    "%" + escape_like(
                        filters["ip"]
                    ) + "%",
                    escape="\\"
                )
            )

        # Retrieve the latest 50 matching events.

        rows = db.session.scalars(
            query.order_by(
                SecurityAudit.created_at.desc(),
                SecurityAudit.id.desc()
            ).limit(50)
        ).all()

        events = []

        for row in rows:

            events.append({
                "id": row.id,

                "time": row.created_at.astimezone(
                    PHT
                ).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),

                "event": row.event_type,

                "username": (
                    row.username_typed or "—"
                ),

                "ip": (
                    row.ip_address or "—"
                ),

                "browser": (
                    row.user_agent or "—"
                ),

                "details": (
                    row.details or "—"
                ),

                "success": bool(
                    row.success
                )
            })

        return events

    # ======================================================
    # BUILD COMPLETE DASHBOARD STATISTICS
    # ======================================================

    def build_snapshot(filters):

        now_utc = datetime.now(
            timezone.utc
        )

        now_pht = now_utc.astimezone(
            PHT
        )

        # Start of today in Philippine time.

        today_utc = datetime.combine(
            now_pht.date(),
            time.min,
            tzinfo=PHT
        ).astimezone(timezone.utc)

        last_24h = (
            now_utc - timedelta(hours=24)
        )

        # --------------------------------------------------
        # COUNT TODAY'S EVENTS
        # --------------------------------------------------

        def today_count(event_type):

            return (
                db.session.scalar(
                    db.select(
                        func.count(SecurityAudit.id)
                    ).where(
                        SecurityAudit.event_type
                        == event_type,

                        SecurityAudit.created_at
                        >= today_utc
                    )
                )
                or 0
            )

        # --------------------------------------------------
        # SUMMARY CARDS
        # --------------------------------------------------

        stats = {

            "logins_success": today_count(
                "LOGIN_SUCCESS"
            ),

            "logins_failed": today_count(
                "LOGIN_FAILED"
            ),

            "locked_now": (
                db.session.scalar(
                    db.select(
                        func.count(
                            LoginGuard.identity_hash
                        )
                    ).where(
                        LoginGuard.locked_until
                        > now_utc.replace(
                            tzinfo=None
                        )
                    )
                )
                or 0
            ),

            "ips_blocked_now": (
                db.session.scalar(
                    db.select(
                        func.count(
                            IPLoginGuard.ip_hash
                        )
                    ).where(
                        IPLoginGuard.blocked_until
                        > now_utc
                    )
                )
                or 0
            ),

            "otps_sent": today_count(
                "OTP_SENT"
            ),

            "otps_failed": today_count(
                "OTP_FAILED"
            ),

            "alerts_sent": today_count(
                "ALERT_EMAIL_SENT"
            )
        }

        # ==================================================
        # FAILED LOGINS BY HOUR
        # ==================================================

        start_pht = (
            now_pht.replace(
                minute=0,
                second=0,
                microsecond=0
            )
            - timedelta(hours=23)
        )

        bucket = func.date_trunc(
            "hour",
            func.timezone(
                "Asia/Manila",
                SecurityAudit.created_at
            )
        )

        grouped = db.session.execute(
            db.select(
                bucket.label("hour"),
                func.count(SecurityAudit.id)
            )
            .where(
                SecurityAudit.event_type
                == "LOGIN_FAILED",

                SecurityAudit.created_at
                >= start_pht.astimezone(
                    timezone.utc
                )
            )
            .group_by(bucket)
        ).all()

        by_hour = {
            hour.strftime("%Y-%m-%d %H"): count
            for hour, count in grouped
        }

        hours = [
            start_pht + timedelta(hours=offset)
            for offset in range(24)
        ]

        highest = max(
            [1] + [
                by_hour.get(
                    hour.strftime("%Y-%m-%d %H"),
                    0
                )
                for hour in hours
            ]
        )

        hourly = []

        for index, hour in enumerate(hours):

            key = hour.strftime(
                "%Y-%m-%d %H"
            )

            count = by_hour.get(
                key,
                0
            )

            hourly.append({
                "label": hour.strftime(
                    "%b %d, %H:00"
                ),

                "short": (
                    hour.strftime("%H:%M")
                    if index % 3 == 0
                    else ""
                ),

                "count": count,

                "height": max(
                    4,
                    round(
                        count * 100 / highest
                    )
                )
            })

        # ==================================================
        # TOP FIVE IP ADDRESSES
        # ==================================================

        ip_counts = db.session.execute(
            db.select(
                SecurityAudit.ip_address,

                func.count(
                    SecurityAudit.id
                ).label("attempts")
            )
            .where(
                SecurityAudit.event_type
                == "LOGIN_FAILED",

                SecurityAudit.created_at
                >= last_24h,

                SecurityAudit.ip_address.is_not(None)
            )
            .group_by(
                SecurityAudit.ip_address
            )
            .order_by(
                func.count(
                    SecurityAudit.id
                ).desc(),

                SecurityAudit.ip_address
            )
            .limit(5)
        ).all()

        # Compute the same protected IP identifiers
        # used by the existing IPLoginGuard.

        ip_keys = {}

        for address, attempts in ip_counts:

            ip_keys[address] = hmac.new(
                app.config["SECRET_KEY"].encode(
                    "utf-8"
                ),

                (
                    "ip-login:" + address
                ).encode("utf-8"),

                hashlib.sha256
            ).hexdigest()

        blocked = set()

        if ip_keys:

            blocked = set(
                db.session.scalars(
                    db.select(
                        IPLoginGuard.ip_hash
                    ).where(
                        IPLoginGuard.ip_hash.in_(
                            list(
                                ip_keys.values()
                            )
                        ),

                        IPLoginGuard.blocked_until
                        > now_utc
                    )
                ).all()
            )

        top_ips = []

        for address, attempts in ip_counts:

            top_ips.append({
                "ip": address,

                "attempts": attempts,

                "blocked": (
                    ip_keys[address]
                    in blocked
                )
            })

        # ==================================================
        # SECURITY MONITORING FLAGS
        # ==================================================

        flags = db.session.scalars(
            db.select(SecurityFlag)
            .order_by(
                SecurityFlag.created_at.desc(),
                SecurityFlag.id.desc()
            )
            .limit(20)
        ).all()

        flag_data = []

        for flag in flags:

            flag_data.append({
                "severity": flag.severity,

                "pattern": flag.pattern,

                "target": flag.target,

                "description": flag.description,

                "day": flag.detected_date.isoformat()
            })

        # ==================================================
        # AVAILABLE EVENT TYPES
        # ==================================================

        event_types = db.session.scalars(
            db.select(
                SecurityAudit.event_type
            )
            .distinct()
            .order_by(
                SecurityAudit.event_type
            )
        ).all()

        # ==================================================
        # RETURN COMPLETE DASHBOARD SNAPSHOT
        # ==================================================

        return {
            "generated_at": now_pht.strftime(
                "%Y-%m-%d %H:%M:%S PHT"
            ),

            "stats": stats,

            "hourly": hourly,

            "top_ips": top_ips,

            "flags": flag_data,

            "events": recent_events(filters),

            "event_types": event_types
        }

    # ======================================================
    # ADMIN AUTHORIZATION
    # ======================================================

    def require_admin(json_only=False):

        if not current_user.is_authenticated:

            if json_only:
                return Response(
                    status=401
                )

            return redirect(
                url_for("login")
            )

        if current_user.role != "admin":

            audit_commit(
                "ADMIN_ACCESS_DENIED",

                success=False,

                user=current_user._get_current_object(),

                details="security monitoring dashboard"
            )

            if json_only:

                return Response(
                    status=403
                )

            flash(
                "Access denied.",
                "danger"
            )

            return redirect(
                url_for("client_dashboard")
            )

        return None

    # ======================================================
    # MAIN DASHBOARD PAGE
    # ======================================================

    def dashboard_page():

        denial = require_admin()

        if denial is not None:
            return denial

        # Opening the dashboard is itself audited.

        audit_commit(
            "ADMIN_VIEWED_DASHBOARD",

            success=True,

            user=current_user._get_current_object(),

            details="Security monitoring dashboard opened"
        )

        filters = filters_from_request()

        snapshot = build_snapshot(
            filters
        )

        return render_template(
            "security_logs.html",

            snapshot=snapshot,

            filters=filters
        )

    # ======================================================
    # KEEP ORIGINAL ADMIN DASHBOARD ROUTE
    # ======================================================

    if "admin_security_logs" not in app.view_functions:

        raise RuntimeError(
            "The original admin_security_logs "
            "route was not registered."
        )

    # Preserve the existing dashboard URL,
    # replacing only its registered view function.

    app.view_functions[
        "admin_security_logs"
    ] = dashboard_page

    # ======================================================
    # ADMIN-ONLY JSON ENDPOINT
    # ======================================================

    @app.get(
        "/dashboard/admin/security/data",
        endpoint="admin_security_data"
    )
    def dashboard_data():

        denial = require_admin(
            json_only=True
        )

        if denial is not None:
            return denial

        filters = filters_from_request()

        response = jsonify(
            build_snapshot(filters)
        )

        response.headers[
            "Cache-Control"
        ] = "no-store, private"

        return response

    # ======================================================
    # RETURN SECURITY FLAGS MODEL
    # ======================================================

    return SecurityFlag
