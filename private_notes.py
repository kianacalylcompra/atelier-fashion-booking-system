
# ==========================================================
# ATELIER STUDIO
# STEP 15B — AES-256-GCM ENCRYPTION AT REST
# ==========================================================

import base64
import binascii
import os

from datetime import timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from flask import (
    abort,
    flash,
    redirect,
    render_template,
    request,
    url_for
)

from flask_login import current_user, login_required


def install_private_notes(app, db, audit_commit):

    # ------------------------------------------------------
    # LOAD THE ENCRYPTION KEY
    # ------------------------------------------------------

    encoded_key = os.getenv(
        "ATELIER_AES256_KEY", ""
    ).strip()

    if not encoded_key:
        raise RuntimeError(
            "ATELIER_AES256_KEY is missing from .env."
        )

    try:
        encryption_key = base64.b64decode(
            encoded_key.encode("ascii"),
            altchars=b"-_",
            validate=True
        )
    except (
        ValueError,
        UnicodeEncodeError,
        binascii.Error
    ) as exc:
        raise RuntimeError(
            "ATELIER_AES256_KEY must be valid Base64."
        ) from exc

    if len(encryption_key) != 32:
        raise RuntimeError(
            "AES-256 requires a 32-byte encryption key."
        )

    aesgcm = AESGCM(encryption_key)

    # ------------------------------------------------------
    # DATABASE MODEL
    # ------------------------------------------------------

    class PrivateFittingNote(db.Model):

        __tablename__ = "private_fitting_notes"

        id = db.Column(
            db.Integer,
            primary_key=True
        )

        user_id = db.Column(
            db.Integer,
            db.ForeignKey(
                "user.id",
                ondelete="CASCADE"
            ),
            nullable=False,
            unique=True,
            index=True
        )

        encrypted_note = db.Column(
            db.Text,
            nullable=False
        )

        updated_at = db.Column(
            db.DateTime(timezone=True),
            nullable=False,
            server_default=db.func.current_timestamp(),
            onupdate=db.func.current_timestamp()
        )

    # ------------------------------------------------------
    # ENCRYPTION FUNCTIONS
    # ------------------------------------------------------

    def encryption_context(user_id):

        return (
            f"atelier-private-note:user:{user_id}"
        ).encode("utf-8")

    def encrypt_note(plaintext, user_id):

        if not isinstance(plaintext, str):
            raise ValueError(
                "The private note must be text."
            )

        # Fresh random 96-bit nonce for each encryption.
        nonce = os.urandom(12)

        ciphertext = aesgcm.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            encryption_context(user_id)
        )

        # Versioned storage format:
        # v1:Base64(nonce + ciphertext + auth tag)
        return "v1:" + base64.urlsafe_b64encode(
            nonce + ciphertext
        ).decode("ascii")

    def decrypt_note(encrypted_value, user_id):

        if not encrypted_value.startswith("v1:"):
            raise ValueError(
                "Unsupported encrypted note format."
            )

        decoded = base64.b64decode(
            encrypted_value[3:].encode("ascii"),
            altchars=b"-_",
            validate=True
        )

        if len(decoded) < 28:
            raise ValueError(
                "Encrypted note is incomplete."
            )

        nonce = decoded[:12]
        ciphertext = decoded[12:]

        plaintext = aesgcm.decrypt(
            nonce,
            ciphertext,
            encryption_context(user_id)
        )

        return plaintext.decode("utf-8")

    # ------------------------------------------------------
    # CLIENT-ONLY PRIVATE NOTE PAGE
    # ------------------------------------------------------

    @app.route(
        "/account/private-note",
        methods=["GET", "POST"]
    )
    @login_required
    def private_note():

        # Administrators and other users cannot
        # access a client's private fitting note.
        if current_user.role != "client":
            abort(403)

        user = current_user._get_current_object()

        record = db.session.scalar(
            db.select(PrivateFittingNote)
            .where(
                PrivateFittingNote.user_id == user.id
            )
        )

        # --------------------------------------------------
        # SAVE OR REMOVE A PRIVATE NOTE
        # --------------------------------------------------

        if request.method == "POST":

            note = (
                request.form.get("private_note") or ""
            ).strip()

            if len(note) > 1000:

                flash(
                    "Private fitting notes must not "
                    "exceed 1,000 characters.",
                    "danger"
                )

                return redirect(
                    url_for("private_note")
                )

            if not note:

                if record is not None:
                    db.session.delete(record)

                db.session.commit()

                audit_commit(
                    "PRIVATE_NOTE_CLEARED",
                    success=True,
                    user=user
                )

                flash(
                    "Your private fitting note was cleared.",
                    "success"
                )

                return redirect(
                    url_for("private_note")
                )

            encrypted_value = encrypt_note(
                note,
                user.id
            )

            if record is None:

                record = PrivateFittingNote(
                    user_id=user.id,
                    encrypted_note=encrypted_value
                )

                db.session.add(record)

            else:

                record.encrypted_note = encrypted_value

            db.session.commit()

            # Only log the event, never the note content.
            audit_commit(
                "PRIVATE_NOTE_SAVED",
                success=True,
                user=user
            )

            flash(
                "Your private fitting note was saved "
                "securely.",
                "success"
            )

            return redirect(
                url_for("private_note")
            )

        # --------------------------------------------------
        # DECRYPT ONLY FOR THE AUTHENTICATED OWNER
        # --------------------------------------------------

        plaintext = ""

        if record is not None:

            try:

                plaintext = decrypt_note(
                    record.encrypted_note,
                    user.id
                )

            except (
                InvalidTag,
                ValueError,
                UnicodeDecodeError,
                binascii.Error
            ):

                app.logger.exception(
                    "Failed to decrypt private note "
                    "for user ID %s",
                    user.id
                )

                audit_commit(
                    "PRIVATE_NOTE_DECRYPT_FAILED",
                    success=False,
                    user=user
                )

                flash(
                    "Your private fitting note could "
                    "not be opened. Please contact "
                    "support.",
                    "danger"
                )

        return render_template(
            "private_note.html",
            private_note=plaintext
        )

    # ------------------------------------------------------
    # PREVENT CACHING OF PRIVATE NOTES
    # ------------------------------------------------------

    @app.after_request
    def protect_private_note_response(response):

        if request.endpoint == "private_note":

            response.headers["Cache-Control"] = (
                "no-store, private"
            )

            response.headers["Pragma"] = "no-cache"

        return response

    return PrivateFittingNote
