
"""
Atelier Fashion Booking System
Step 12B Part 2 — Security Question Recovery

Require a registered security answer before reset OTP.

This is a runtime module, not an installer script.
"""

import smtplib
import ssl

from datetime import timedelta

from flask import (
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for
)

from flask_login import (
    current_user,
    logout_user
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)


RECOVERY_SESSION_KEYS = (
    "security_recovery_email",
    "security_recovery_user_id",
    "security_recovery_started",
)


def enable_security_recovery(
    app,
    *,
    db,
    User,
    SecurityAnswer,
    questions,
    normalize_answer,
    clear_reset_flow,
    audit_event,
    audit_commit,
    now_utc,
    now_naive_utc,
    get_guard_for_update,
    lock_seconds_left,
    lockout_duration,
    get_ip_guard_for_update,
    ip_lock_seconds_left,
    register_ip_failed_password,
    ip_block_message,
    issue_otp,
    send_otp_email,
    email_is_configured,
    email_pattern,
    login_failure_window,
    challenge_max_age_seconds,
):
    """
    Connect security questions to Forgot Password,
    using existing OTP and lockout functions.
    """

    # Run a hash comparison even for unknown accounts.

    dummy_hash = generate_password_hash(
        "atelier recovery dummy answer"
    )

    def clear_question_challenge():
        for key in RECOVERY_SESSION_KEYS:
            session.pop(key, None)

    def challenge_user():
        email = session.get(
            "security_recovery_email"
        )

        user_id = session.get(
            "security_recovery_user_id"
        )

        started = session.get(
            "security_recovery_started"
        )

        valid = (
            isinstance(email, str)
            and isinstance(user_id, int)
            and isinstance(started, int)
            and 3 <= len(email) <= 120
            and email_pattern.fullmatch(email)
            and 0 <= (
                now_utc().timestamp() - started
            ) <= challenge_max_age_seconds
        )

        if not valid:
            clear_question_challenge()
            return None, None, False

        user = (
            db.session.get(User, user_id)
            if user_id > 0
            else None
        )

        return email, user, True

    # Replace the original Forgot Password handler,
    # preserving its endpoint and URL.

    def secure_forgot_password():

        if request.method == "POST":

            email = (
                request.form.get("email") or ""
            ).strip().lower()

            if (
                not 3 <= len(email) <= 120
                or not email_pattern.fullmatch(email)
            ):
                flash(
                    "Enter a valid email address.",
                    "danger"
                )

                return redirect(
                    url_for("forgot_password")
                )

            if not email_is_configured():
                flash(
                    "Password recovery is "
                    "temporarily unavailable.",
                    "danger"
                )

                return redirect(
                    url_for("forgot_password")
                )

            if current_user.is_authenticated:
                logout_user()
                session.clear()

            clear_reset_flow()
            clear_question_challenge()

            user = User.query.filter_by(
                email=email
            ).first()

            session[
                "security_recovery_email"
            ] = email

            session[
                "security_recovery_user_id"
            ] = user.id if user else 0

            session[
                "security_recovery_started"
            ] = int(
                now_utc().timestamp()
            )

            audit_commit(
                "RESET_REQUESTED",
                success=True,
                user=user,
                email=email,
                details=(
                    "security answer challenge started"
                )
            )

            return redirect(
                url_for("verify_security_answer")
            )

        return render_template(
            "forgot_password.html",
            security_stage="email"
        )

    app.view_functions[
        "forgot_password"
    ] = secure_forgot_password

    # ==========================================
    # SECURITY ANSWER VERIFICATION
    # ==========================================

    @app.route(
        "/verify-security-answer",
        methods=["GET", "POST"]
    )
    def verify_security_answer():

        email, user, valid = challenge_user()

        if not valid:
            flash(
                "Start a new password reset request.",
                "danger"
            )

            return redirect(
                url_for("forgot_password")
            )

        if request.method == "GET":

            # Retrieve the actual remaining lockout
            # on every page load, including refresh.
            ip_guard = get_ip_guard_for_update()
            identity_guard = get_guard_for_update(email)

            remaining_lock = max(
                ip_lock_seconds_left(ip_guard),
                lock_seconds_left(identity_guard)
            )

            db.session.commit()

            # Display selected question labels only.
            # Use decoy questions for unknown users.

            chosen_ids = (
                db.session.scalars(
                    db.select(
                        SecurityAnswer.question_number
                    )
                    .where(
                        SecurityAnswer.user_id == user.id
                    )
                    .order_by(
                        SecurityAnswer.question_number
                    )
                ).all()
                if user is not None
                else [1, 2, 3]
            )

            display_questions = {
                number: questions[number]
                for number in chosen_ids
                if number in questions
            }

            # Give the existing recovery countdown
            # script an updated value after refresh.
            if remaining_lock:
                flash(
                    "Security verification is "
                    "temporarily locked. "
                    f"Try again in {remaining_lock} seconds.",
                    "danger"
                )

            return render_template(
                "forgot_password.html",
                security_stage="question",
                questions=display_questions
            )

        answer = request.form.get(
            "security_answer",
            ""
        )

        confirmation = request.form.get(
            "confirm_security_answer",
            ""
        )

        if (
            not isinstance(answer, str)
            or not isinstance(confirmation, str)
            or answer != confirmation
        ):
            flash(
                "Your Answer and Re-enter Answer "
                "must match.",
                "danger"
            )

            return redirect(
                url_for("verify_security_answer")
            )

        # Check the same account and IP guards
        # that are used by the login system.

        ip_guard = get_ip_guard_for_update()

        identity_guard = get_guard_for_update(
            email
        )

        ip_remaining = ip_lock_seconds_left(
            ip_guard
        )

        account_remaining = lock_seconds_left(
            identity_guard
        )

        if ip_remaining or account_remaining:

            audit_event(
                "SECURITY_ANSWER_BLOCKED",
                success=False,
                user=user,
                email=email,
                details="existing login/account lock"
            )

            db.session.commit()

            # GET will display the current remaining
            # seconds, without a duplicate message.
            return redirect(
                url_for("verify_security_answer")
            )

        # Identify the chosen question.

        try:
            selected_question = int(
                request.form.get(
                    "question_number",
                    ""
                )
            )

        except (ValueError, TypeError):
            selected_question = -1

        normalized = normalize_answer(
            answer
        )

        stored = None

        if (
            user is not None
            and selected_question in questions
        ):

            stored = db.session.get(
                SecurityAnswer,
                (
                    user.id,
                    selected_question
                )
            )

        # Always perform a hash comparison.
        # Never log or store submitted answers.

        answer_ok = check_password_hash(
            (
                stored.answer_hash
                if stored is not None
                else dummy_hash
            ),
            (
                normalized
                if normalized is not None
                else "invalid answer"
            )
        )

        passed = bool(
            user is not None
            and stored is not None
            and normalized is not None
            and answer_ok
        )

        # ======================================
        # INCORRECT SECURITY ANSWER
        # ======================================

        if not passed:

            now = now_naive_utc()

            if (
                identity_guard.last_failed_at
                is not None
                and (
                    now
                    - identity_guard.last_failed_at
                ) >= login_failure_window
            ):
                identity_guard.failed_attempts = 0
                identity_guard.last_failed_at = None

            identity_guard.failed_attempts += 1
            identity_guard.last_failed_at = now

            duration = lockout_duration(
                identity_guard.failed_attempts
            )

            if duration:
                identity_guard.locked_until = (
                    now
                    + timedelta(seconds=duration)
                )

            ip_block_seconds = (
                register_ip_failed_password(
                    ip_guard
                )
            )

            audit_event(
                "SECURITY_ANSWER_REJECTED",
                success=False,
                user=user,
                email=email,
                details="incorrect security answer"
            )

            if duration:

                audit_event(
                    "ACCOUNT_LOCKED",
                    success=False,
                    user=user,
                    email=email,
                    details=(
                        f"{identity_guard.failed_attempts} "
                        f"failures; {duration}s"
                    )
                )

            if ip_block_seconds:

                audit_event(
                    "IP_BLOCKED",
                    success=False,
                    user=user,
                    email=email,
                    details="10 failures in 10 minutes"
                )

            db.session.commit()

            # If locked, let the GET page display
            # the live countdown with current seconds.
            if not (duration or ip_block_seconds):
                flash(
                    "Security verification failed. "
                    "Check the question and answer.",
                    "danger"
                )

            return redirect(
                url_for("verify_security_answer")
            )

        # ======================================
        # CORRECT SECURITY ANSWER
        # ======================================

        audit_event(
            "SECURITY_ANSWER_VERIFIED",
            success=True,
            user=user,
            details=f"Q{selected_question}"
        )

        db.session.commit()

        # Issue the reset OTP only after
        # successful security-question verification.

        status, code = issue_otp(
            user,
            "reset"
        )

        clear_question_challenge()

        if status == "limit":

            flash(
                "Reset code resend limit reached. "
                "Try again later.",
                "danger"
            )

            return redirect(
                url_for("forgot_password")
            )

        session[
            "pending_reset_user_id"
        ] = user.id

        session[
            "pending_reset_started"
        ] = int(
            now_utc().timestamp()
        )

        if status == "sent":

            try:

                send_otp_email(
                    user,
                    "reset",
                    code
                )

                audit_commit(
                    "OTP_EMAIL_SENT",
                    success=True,
                    user=user,
                    details="reset"
                )

            except (
                OSError,
                smtplib.SMTPException,
                ssl.SSLError,
                RuntimeError
            ):

                app.logger.exception(
                    "Password recovery OTP email failed"
                )

                audit_commit(
                    "OTP_EMAIL_FAILED",
                    success=False,
                    user=user,
                    details="reset"
                )

                flash(
                    "Code delivery failed. "
                    "Use Resend after the cooldown.",
                    "danger"
                )

        elif status == "existing":

            flash(
                "Use the reset code already sent, "
                "or resend after the cooldown.",
                "success"
            )

        elif status == "wait":

            flash(
                "Wait for the reset-code "
                "resend countdown.",
                "danger"
            )

        return redirect(
            url_for("verify_reset_otp")
        )
