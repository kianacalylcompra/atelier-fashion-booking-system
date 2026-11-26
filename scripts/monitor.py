
"""
ATELIER FASHION BOOKING SYSTEM
STEP 15E — AUTOMATED SECURITY MONITORING

Scans the last 24 hours of security audit events.

Detects:
1. IP over threshold
2. Account targeted from multiple IPs
3. OTP guessing within 10 minutes
4. Off-hours successful logins

Saves findings to security_flags.

Run from the project root:
    python scripts/monitor.py
"""

import sys

from collections import defaultdict, deque

from datetime import (
    datetime,
    timedelta,
    timezone
)

from pathlib import Path

from sqlalchemy.dialects.postgresql import (
    insert as pg_insert
)


# ==========================================================
# PROJECT DIRECTORY
# ==========================================================

PROJECT_ROOT = (
    Path(__file__).resolve().parent.parent
)

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(
        0,
        str(PROJECT_ROOT)
    )


# ==========================================================
# IMPORT EXISTING ATELIER COMPONENTS
# ==========================================================

from app import (
    app,
    db,
    SecurityAudit,
    SecurityFlag,
    IP_FAILED_LOGIN_LIMIT
)


# ==========================================================
# MONITORING CONFIGURATION
# ==========================================================

PHT = timezone(
    timedelta(hours=8),
    "PHT"
)

SCAN_HOURS = 24

OTP_WINDOW = timedelta(
    minutes=10
)

OTP_FAILURE_LIMIT = 5

ACCOUNT_IP_LIMIT = 3


# ==========================================================
# HELPER FUNCTIONS
# ==========================================================

def printable(value, limit=200):
    """
    Clean text before showing it in terminal reports.

    Do not allow control characters from
    attacker-supplied usernames to affect
    terminal output.
    """

    clean = "".join(
        character
        if character.isprintable()
        else " "
        for character in str(value or "")
    )

    return clean.strip()[:limit]


def attempted_username(event):
    """
    Return a normalized account identifier.
    """

    username = printable(
        event.username_typed
    )

    if not username:
        return None

    return username.casefold()


def otp_identity(event):
    """
    Identify the account involved in an OTP
    or login event.

    Prefer the database user ID when present.
    """

    username = attempted_username(
        event
    )

    if event.user_id is not None:

        identity = (
            f"id:{event.user_id}"
        )

        label = (
            username
            or f"user:{event.user_id}"
        )

        return identity, label

    if username:

        return (
            f"name:{username}",
            username
        )

    if event.identity_hash:

        return (
            f"hash:{event.identity_hash}",
            f"account:{event.identity_hash[:12]}"
        )

    return None, None


def as_utc(value):
    """
    Normalize PostgreSQL timestamps to UTC.
    """

    if value.tzinfo is None:

        return value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    )


# ==========================================================
# DETECT SECURITY ATTACK PATTERNS
# ==========================================================

def findings_from(events, now_utc):
    """
    Analyze the supplied security events.

    Returns:
        pattern
        target
        severity
        description
    """

    failed_by_ip = defaultdict(list)

    failed_by_username = defaultdict(set)

    otp_by_identity = defaultdict(list)

    otp_label = {}

    offhours_by_account = defaultdict(list)

    # ------------------------------------------------------
    # ORGANIZE AUDIT EVENTS
    # ------------------------------------------------------

    for event in events:

        event_type = event.event_type

        instant = as_utc(
            event.created_at
        )

        username = attempted_username(
            event
        )

        ip = printable(
            event.ip_address,
            45
        )

        # --------------------------------------------------
        # FAILED LOGIN EVENTS
        # --------------------------------------------------

        if event_type == "LOGIN_FAILED":

            if ip:

                failed_by_ip[ip].append(
                    username
                )

            if username and ip:

                failed_by_username[
                    username
                ].add(ip)

        # --------------------------------------------------
        # FAILED OTP EVENTS
        # --------------------------------------------------

        elif event_type == "OTP_FAILED":

            identity, label = otp_identity(
                event
            )

            if identity:

                otp_by_identity[
                    identity
                ].append(instant)

                otp_label.setdefault(
                    identity,
                    label
                )

        # --------------------------------------------------
        # SUCCESSFUL LOGIN EVENTS
        # --------------------------------------------------

        elif event_type == "LOGIN_SUCCESS":

            local_time = instant.astimezone(
                PHT
            )

            # Between midnight and 4:59 AM PHT.

            if 0 <= local_time.hour < 5:

                identity, label = otp_identity(
                    event
                )

                if identity:

                    offhours_by_account[
                        identity
                    ].append(local_time)

                    otp_label.setdefault(
                        identity,
                        label
                    )

    findings = []

    # ======================================================
    # PATTERN 1 — IP OVER THRESHOLD
    # ======================================================

    for ip, usernames in sorted(
        failed_by_ip.items()
    ):

        attempts = len(usernames)

        if attempts >= IP_FAILED_LOGIN_LIMIT:

            distinct_usernames = len({
                username
                for username in usernames
                if username
            })

            findings.append((
                "IP_OVER_THRESHOLD",

                ip,

                "HIGH",

                (
                    f"{attempts} failed logins from "
                    "this IP in 24 hours; "
                    f"{distinct_usernames} "
                    "distinct usernames."
                )
            ))

    # ======================================================
    # PATTERN 2 — ACCOUNT TARGETED
    # ======================================================

    for username, ip_addresses in sorted(
        failed_by_username.items()
    ):

        unique_ips = len(
            ip_addresses
        )

        if unique_ips >= ACCOUNT_IP_LIMIT:

            findings.append((
                "ACCOUNT_TARGETED",

                username,

                "MED",

                (
                    "Failed logins for this username "
                    f"from {unique_ips} distinct "
                    "IP addresses in 24 hours."
                )
            ))

    # ======================================================
    # PATTERN 3 — OTP GUESSING
    # ======================================================

    for identity, timestamps in sorted(
        otp_by_identity.items()
    ):

        # Rolling 10-minute window.

        recent = deque()

        highest = 0

        for instant in sorted(timestamps):

            recent.append(
                instant
            )

            while (
                recent
                and instant - recent[0] > OTP_WINDOW
            ):

                recent.popleft()

            highest = max(
                highest,
                len(recent)
            )

        if highest >= OTP_FAILURE_LIMIT:

            findings.append((
                "OTP_GUESSING",

                otp_label[identity],

                "MED",

                (
                    f"{highest} failed OTP checks "
                    "within a 10-minute window."
                )
            ))

    # ======================================================
    # PATTERN 4 — OFF-HOURS LOGIN
    # ======================================================

    for identity, login_times in sorted(
        offhours_by_account.items()
    ):

        first_login = min(
            login_times
        )

        findings.append((
            "OFF_HOURS_LOGIN",

            otp_label[identity],

            "LOW",

            (
                f"{len(login_times)} successful "
                "login(s) between 00:00 and "
                "04:59 PHT; first at "
                f"{first_login.strftime('%Y-%m-%d %H:%M PHT')}."
            )
        ))

    return findings


# ==========================================================
# MAIN MONITORING PROCESS
# ==========================================================

def run_monitor():

    now_utc = datetime.now(
        timezone.utc
    )

    cutoff = (
        now_utc
        - timedelta(hours=SCAN_HOURS)
    )

    today_pht = now_utc.astimezone(
        PHT
    ).date()

    # ------------------------------------------------------
    # CONNECT TO FLASK / POSTGRESQL
    # ------------------------------------------------------

    with app.app_context():

        # --------------------------------------------------
        # READ LAST 24 HOURS OF AUDIT EVENTS
        # --------------------------------------------------

        events = db.session.scalars(
            db.select(SecurityAudit)
            .where(
                SecurityAudit.created_at >= cutoff
            )
            .order_by(
                SecurityAudit.created_at.asc(),
                SecurityAudit.id.asc()
            )
        ).all()

        # --------------------------------------------------
        # ANALYZE EVENTS
        # --------------------------------------------------

        findings = findings_from(
            events,
            now_utc
        )

        newly_written = 0

        already_flagged = 0

        # --------------------------------------------------
        # SAVE FLAGS TO POSTGRESQL
        # --------------------------------------------------

        for (
            pattern,
            target,
            severity,
            description
        ) in findings:

            target = printable(
                target,
                255
            )

            description = printable(
                description,
                600
            )

            # Insert only if the pattern and target
            # have not already been flagged today.
            #
            # The unique constraint is defined
            # in security_dashboard.py.

            statement = (
                pg_insert(SecurityFlag)

                .values(
                    pattern=pattern,
                    target=target,
                    severity=severity,
                    description=description,
                    detected_date=today_pht
                )

                .on_conflict_do_nothing(
                    constraint="uq_security_flag_day"
                )
            )

            result = db.session.execute(
                statement
            )

            if result.rowcount == 1:

                newly_written += 1

            else:

                already_flagged += 1

        # --------------------------------------------------
        # COMMIT ALL NEW FLAGS
        # --------------------------------------------------

        db.session.commit()

    # ======================================================
    # PRINT THE MONITORING REPORT
    # ======================================================

    report_time = now_utc.astimezone(
        PHT
    )

    print(
        "IT 107 Monitoring Report - "
        f"{report_time:%Y-%m-%d %H:%M} PHT"
    )

    print(
        f"Scanned: {len(events):,} events "
        f"(last {SCAN_HOURS} hours)"
    )

    print()

    if findings:

        for (
            pattern,
            target,
            severity,
            description
        ) in findings:

            formatted_pattern = (
                pattern.replace(
                    "_",
                    " "
                ).title()
            )

            print(
                f"[{severity:<4}] "
                f"{formatted_pattern:<19} "
                f"{printable(target, 80)} "
                f"— {description}"
            )

    else:

        print(
            "No attack patterns detected "
            "in the last 24 hours."
        )

    print()

    print(
        f"New flags written: {newly_written}   "
        f"Already flagged today: {already_flagged}"
    )


# ==========================================================
# ENTRY POINT
# ==========================================================

if __name__ == "__main__":

    try:

        run_monitor()

    except Exception:

        print(
            "Monitoring failed. "
            "Check database connectivity "
            "and Step 15D setup.",
            file=sys.stderr
        )

        raise SystemExit(1)
