"""Real SMTP email sender for verification and login OTP codes."""

from email.message import EmailMessage
import smtplib

from backend.config import Config


def is_smtp_configured():
    return bool(Config.SMTP_HOST and Config.SMTP_USERNAME and Config.SMTP_PASSWORD and Config.SMTP_FROM)


def send_security_code_email(to_email, recipient_name, code, purpose="verification"):
    """Send a one-time security code via configured SMTP server. Never logs plaintext codes."""
    if not is_smtp_configured():
        raise RuntimeError(
            "Email service is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USERNAME, "
            "SMTP_PASSWORD, and SMTP_FROM environment variables."
        )

    subject = (
        "SecureCode AI — Email Verification Code"
        if purpose == "verification"
        else "SecureCode AI — Login Authentication Code"
    )
    action_label = "verify your email address" if purpose == "verification" else "complete your sign-in"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = Config.SMTP_FROM
    msg["To"] = to_email
    msg.set_content(
        f"Hello {recipient_name or 'Developer'},\n\n"
        f"Use the following one-time code to {action_label}:\n\n"
        f"    {code}\n\n"
        f"This code expires in {Config.OTP_EXPIRY_MINUTES} minutes. "
        f"If you did not request this, you can safely ignore this email.\n\n"
        f"— SecureCode AI"
    )

    if Config.SMTP_USE_TLS:
        with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
            server.send_message(msg)
    else:
        with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
            server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
            server.send_message(msg)
