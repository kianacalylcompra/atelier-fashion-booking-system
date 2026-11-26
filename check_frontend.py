
"""
ATELIER STUDIO
Frontend Integration Checker

Run:
    python check_frontend.py

This script:
- Does not start Flask
- Does not connect to PostgreSQL
- Does not modify any file
- Does not send emails
- Does not change security settings
"""

from pathlib import Path
import re
import shutil
import subprocess
import sys

from jinja2 import Environment, FileSystemLoader


ROOT = Path(__file__).resolve().parent

TEMPLATES = ROOT / "templates"
STATIC = ROOT / "static"


REQUIRED_STATIC = [
    "style.css",
    "atelier_motion.css",
    "atelier_login.css",
    "atelier_login.js",
    "verify_email.css",
    "verify_email.js",
    "atelier_recovery.css",
    "atelier_recovery.js",
    "atelier_dashboard.css",
    "atelier_dashboard.js",
    "atelier_monitoring.css",
    "atelier_monitoring.js",
    "atelier_idle.css",
    "idle_timeout.js",
]


REQUIRED_TEMPLATES = [
    "base.html",
    "login.html",
    "verify_email.html",
    "verify_login.html",
    "verify_reset_otp.html",
    "forgot_password.html",
    "reset_password.html",
    "security_questions_setup.html",
    "dashboard_client.html",
    "dashboard_admin.html",
    "security_logs.html",
    "_recaptcha_widget.html",
    "_recaptcha_scripts.html",
    "private_note.html",
]


EXPECTED_REFERENCES = {
    "base.html": [
        "style.css",
        "atelier_motion.css",
        "atelier_idle.css",
        "idle_timeout.js",
    ],
    "login.html": [
        "atelier_login.css",
        "atelier_login.js",
        "_recaptcha_widget.html",
        "_recaptcha_scripts.html",
    ],
    "verify_email.html": [
        "verify_email.css",
        "verify_email.js",
    ],
    "verify_login.html": [
        "verify_email.css",
        "verify_email.js",
    ],
    "verify_reset_otp.html": [
        "verify_email.css",
        "verify_email.js",
    ],
    "forgot_password.html": [
        "atelier_recovery.css",
        "atelier_recovery.js",
        "_recaptcha_widget.html",
        "_recaptcha_scripts.html",
    ],
    "reset_password.html": [
        "atelier_recovery.css",
        "atelier_recovery.js",
    ],
    "security_questions_setup.html": [
        "atelier_recovery.css",
        "atelier_recovery.js",
    ],
    "dashboard_client.html": [
        "atelier_dashboard.css",
        "atelier_dashboard.js",
    ],
    "dashboard_admin.html": [
        "atelier_dashboard.css",
        "atelier_dashboard.js",
    ],
    "security_logs.html": [
        "atelier_monitoring.css",
        "atelier_monitoring.js",
    ],
}


STATIC_PATTERN = re.compile(
    r"""url_for\(\s*['"]static['"]\s*,\s*"""
    r"""filename\s*=\s*['"]([^'"]+)['"]"""
)


TEMPLATE_PATTERN = re.compile(
    r"""{%\s*(?:include|extends)\s+"""
    r"""['"]([^'"]+)['"]"""
)


errors = []
warnings = []


def passed(message):
    print("[PASS]", message)


def failed(message):
    print("[FAIL]", message)
    errors.append(message)


def warned(message):
    print("[WARN]", message)
    warnings.append(message)


print()
print("=" * 55)
print("ATELIER STUDIO - FRONTEND INTEGRATION CHECK")
print("=" * 55)


# ==========================================
# 1. CHECK REQUIRED DIRECTORIES
# ==========================================

print("\n[1] Project directories")

for directory in [TEMPLATES, STATIC]:
    if directory.is_dir():
        passed(directory.name + "/ exists")
    else:
        failed(directory.name + "/ is missing")


# ==========================================
# 2. CHECK REQUIRED FILES
# ==========================================

print("\n[2] Required frontend files")

for filename in REQUIRED_STATIC:
    path = STATIC / filename

    if path.is_file():
        passed("static/" + filename)
    else:
        failed("Missing static/" + filename)


for filename in REQUIRED_TEMPLATES:
    path = TEMPLATES / filename

    if path.is_file():
        passed("templates/" + filename)
    else:
        failed("Missing templates/" + filename)


# ==========================================
# 3. PARSE JINJA TEMPLATES
# ==========================================

print("\n[3] Jinja template syntax")

if TEMPLATES.is_dir():

    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATES)),
        autoescape=True,
    )

    for path in sorted(TEMPLATES.rglob("*.html")):

        relative = path.relative_to(
            TEMPLATES
        ).as_posix()

        try:
            environment.get_template(relative)
            passed("Jinja syntax: " + relative)

        except Exception as error:
            failed(
                "Jinja error in "
                + relative
                + ": "
                + str(error)
            )


# ==========================================
# 4. CHECK STATIC AND TEMPLATE REFERENCES
# ==========================================

print("\n[4] Referenced files")

if TEMPLATES.is_dir():

    for path in sorted(TEMPLATES.rglob("*.html")):

        source = path.read_text(
            encoding="utf-8"
        )

        relative = path.relative_to(
            TEMPLATES
        ).as_posix()


        for filename in STATIC_PATTERN.findall(source):

            target = STATIC / filename

            if not target.is_file():
                failed(
                    relative
                    + " references missing static/"
                    + filename
                )


        for filename in TEMPLATE_PATTERN.findall(source):

            target = TEMPLATES / filename

            if not target.is_file():
                failed(
                    relative
                    + " references missing template "
                    + filename
                )


    for template, references in EXPECTED_REFERENCES.items():

        path = TEMPLATES / template

        if not path.is_file():
            continue

        source = path.read_text(
            encoding="utf-8"
        )

        for reference in references:

            if reference not in source:
                failed(
                    template
                    + " is missing reference: "
                    + reference
                )

            else:
                passed(
                    template
                    + " loads or includes "
                    + reference
                )


# ==========================================
# 5. JAVASCRIPT SYNTAX
# ==========================================

print("\n[5] JavaScript syntax")

node = shutil.which("node")

if node and STATIC.is_dir():

    for path in sorted(STATIC.rglob("*.js")):

        result = subprocess.run(
            [node, "--check", str(path)],
            capture_output=True,
            text=True,
        )

        relative = path.relative_to(
            ROOT
        ).as_posix()

        if result.returncode == 0:
            passed(relative)

        else:
            failed(
                relative
                + ": "
                + result.stderr.strip()
            )

else:
    warned(
        "Node.js not available. "
        "Skipping automatic JavaScript syntax check."
    )


# ==========================================
# 6. FINAL RESULT
# ==========================================

print()
print("=" * 55)
print("FINAL RESULTS")
print("=" * 55)

print("Errors:", len(errors))
print("Warnings:", len(warnings))

if errors:

    print("\nFrontend checks found problems.")

    for message in errors:
        print(" -", message)

    sys.exit(1)

print("\nFrontend static checks passed.")

print(
    "NOTE: Flask routes, form behavior, "
    "CAPTCHA and browser interactions "
    "still need runtime testing."
)

sys.exit(0)
