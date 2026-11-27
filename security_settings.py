
"""
ATELIER FASHION BOOKING SYSTEM
IT 107 — COMMON SECURITY SETTINGS

Updated following the instructor's announcement.

Student-number seeds D1 and D2 are no longer used.
"""

# ==========================================
# REGISTRATION
# ==========================================

MIN_USERNAME_LENGTH = 6
MAX_USERNAME_LENGTH = 20

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 64

MAX_NAME_LENGTH = 50
MIN_REGISTRATION_AGE = 18


# ==========================================
# LOGIN AND PROGRESSIVE LOCKOUT
# ==========================================

FORGOT_PASSWORD_THRESHOLD = 2

LOGIN_LOCKOUT_TIERS = {
    3: 15,
    6: 30,
    9: 60,
}


# ==========================================
# IP ADDRESS PROTECTION
# ==========================================

IP_BLOCK_THRESHOLD = 10

IP_FAILURE_WINDOW_MINUTES = 10
IP_BLOCK_DURATION_MINUTES = 10


# ==========================================
# EMAIL OTP
# ==========================================

OTP_LENGTH = 6
OTP_EXPIRY_MINUTES = 5

OTP_MAX_ATTEMPTS = 3

OTP_RESEND_COOLDOWN_SECONDS = 60
OTP_MAX_RESENDS = 3
OTP_RESEND_WINDOW_MINUTES = 15


# ==========================================
# IDLE SESSION TIMEOUT
# ==========================================

IDLE_TIMEOUT_MINUTES = 15
IDLE_WARNING_SECONDS = 60


# ==========================================
# AUTHENTICATION QUESTIONS
# ==========================================

QUESTION_BANK = {
    1: "What was the name of your first pet?",
    2: "Who was your best friend in elementary school?",
    3: "Who was your favorite teacher in high school?",
    4: "What is your mother's maiden first name?",
    5: "What street did you live on in Grade 1?",
    6: "What was the first song you learned by heart?",
    7: "What was the name of your elementary school?",
    8: "What dish did you cook for the first time?",
}

AUTHENTICATION_QUESTIONS = QUESTION_BANK
REQUIRED_AUTHENTICATION_QUESTION_COUNT = 3


# ==========================================
# DISPLAY CURRENT SECURITY SETTINGS
# ==========================================

def show_security_settings():

    print("\nATELIER SECURITY CONFIGURATION")
    print("=" * 40)

    print(
        f"Username length: "
        f"{MIN_USERNAME_LENGTH}-{MAX_USERNAME_LENGTH}"
    )

    print(
        f"Password length: "
        f"{MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH}"
    )

    print(
        f"Max length of each name field: "
        f"{MAX_NAME_LENGTH}"
    )

    print(
        f"Forgot Password link after "
        f"{FORGOT_PASSWORD_THRESHOLD} failures"
    )

    for attempts, seconds in LOGIN_LOCKOUT_TIERS.items():
        print(
            f"Lockout after {attempts} failures: "
            f"{seconds} seconds"
        )

    print(
        f"OTP expiry: "
        f"{OTP_EXPIRY_MINUTES} minutes"
    )

    print(
        f"Idle timeout: "
        f"{IDLE_TIMEOUT_MINUTES} minutes"
    )

    print(
        f"IP block threshold: "
        f"{IP_BLOCK_THRESHOLD} failures in "
        f"{IP_FAILURE_WINDOW_MINUTES} minutes"
    )

    print(
        f"Authentication questions: pick "
        f"{REQUIRED_AUTHENTICATION_QUESTION_COUNT} "
        f"distinct questions from "
        f"{len(QUESTION_BANK)}"
    )

    print("\nConfiguration loaded successfully!")


if __name__ == "__main__":
    show_security_settings()
