
"""
Atelier Fashion Booking System
Security Questions — Enrollment and Registration
"""

import re

from flask import (
    flash,
    redirect,
    render_template,
    request,
    url_for
)

from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from security_settings import (
    QUESTION_BANK,
    REQUIRED_AUTHENTICATION_QUESTION_COUNT
)

QUESTIONS = QUESTION_BANK

ANSWER_PATTERN = re.compile(
    r"[A-Za-z]+(?: [A-Za-z]+)*"
)


def normalize_answer(value):
    """Validate and normalize answers before hashing."""

    if not isinstance(value, str):
        return None

    answer = value.strip().lower()

    if not 2 <= len(answer) <= 50:
        return None

    if ANSWER_PATTERN.fullmatch(answer) is None:
        return None

    return answer


def collect_security_answers(form):
    """
    Return three distinct chosen question IDs and
    their normalized answers.

    Never trust question IDs from the browser.
    """

    answers = {}

    for slot in range(
        1,
        REQUIRED_AUTHENTICATION_QUESTION_COUNT + 1
    ):
        try:
            number = int(
                form.get(
                    f"security_question_{slot}",
                    ""
                )
            )
        except (ValueError, TypeError):
            return None

        answer = normalize_answer(
            form.get(
                f"security_answer_{slot}",
                ""
            )
        )

        if (
            number not in QUESTIONS
            or number in answers
            or answer is None
        ):
            return None

        answers[number] = answer

    return (
        answers
        if len(answers)
        == REQUIRED_AUTHENTICATION_QUESTION_COUNT
        else None
    )


def register_security_questions(
    app,
    db,
    User,
    audit_event
):
    """Register the answer model and setup page."""

    class SecurityAnswer(db.Model):
        __tablename__ = "security_answers"

        user_id = db.Column(
            db.Integer,
            db.ForeignKey(
                "user.id",
                ondelete="CASCADE"
            ),
            primary_key=True
        )

        question_number = db.Column(
            db.SmallInteger,
            primary_key=True
        )

        answer_hash = db.Column(
            db.String(255),
            nullable=False
        )

        __table_args__ = (
            db.CheckConstraint(
                "question_number BETWEEN 1 AND 8",
                name="security_answer_allowed_question"
            ),
        )

    @app.route(
        "/security-questions/setup",
        methods=["GET", "POST"]
    )
    @login_required
    def security_questions_setup():

        user_id = current_user.id

        existing = db.session.scalars(
            db.select(SecurityAnswer).where(
                SecurityAnswer.user_id == user_id
            )
        ).all()

        if request.method == "POST":

            db.session.execute(
                db.select(User.id)
                .where(User.id == user_id)
                .with_for_update()
            ).scalar_one()

            existing = db.session.scalars(
                db.select(SecurityAnswer).where(
                    SecurityAnswer.user_id == user_id
                )
            ).all()

            if existing:
                db.session.rollback()

                flash(
                    "Your security questions are "
                    "already registered.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "security_questions_setup"
                    )
                )

            answers = collect_security_answers(
                request.form
            )

            if answers is None:
                db.session.rollback()

                flash(
                    "Choose three different questions "
                    "and answer each with 2-50 letters "
                    "and single spaces only.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "security_questions_setup"
                    )
                )

            for number, answer in answers.items():
                db.session.add(
                    SecurityAnswer(
                        user_id=user_id,
                        question_number=number,
                        answer_hash=generate_password_hash(
                            answer
                        )
                    )
                )

            audit_event(
                "SECURITY_QUESTIONS_ENROLLED",
                success=True,
                user=current_user._get_current_object(),
                details=(
                    "Three selected questions configured"
                )
            )

            try:
                db.session.commit()

            except IntegrityError:
                db.session.rollback()

                flash(
                    "Security questions are "
                    "already registered.",
                    "danger"
                )

                return redirect(
                    url_for(
                        "security_questions_setup"
                    )
                )

            flash(
                "Your security questions were "
                "saved successfully.",
                "success"
            )

            return redirect(
                url_for(
                    "security_questions_setup"
                )
            )

        return render_template(
            "security_questions_setup.html",
            questions=QUESTIONS,
            enrolled=bool(existing),
            dashboard_endpoint=(
                "admin_dashboard"
                if current_user.role == "admin"
                else "client_dashboard"
            )
        )

    return SecurityAnswer
