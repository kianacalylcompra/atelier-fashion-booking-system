
from email.message import EmailMessage
from app import app, smtp_send

print("ATELIER SMTP TEST")
print("===================")

recipient = input("Enter your email address: ").strip()

message = EmailMessage()

message["Subject"] = "Atelier SMTP Test"
message["From"] = app.config["MAIL_FROM"]
message["To"] = recipient

message.set_content(
    "This is a test email from the "
    "Atelier Fashion Booking System."
)

try:
    smtp_send(message)
    print("SUCCESS: SMTP server accepted the email!")
    print("Check your inbox and spam folder.")

except Exception as error:
    print("ERROR: Email could not be sent.")
    print("Error type:", type(error).__name__)
    print("Details:", error)
