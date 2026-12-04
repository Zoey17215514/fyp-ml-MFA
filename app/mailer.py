"""Email sender. With no SMTP settings the message goes to the console and the demo mailbox (/dev/outbox).
To send real mail set env vars: SMTP_HOST, SMTP_PORT (587), SMTP_USER, SMTP_PASS, MAIL_FROM."""
import os
import smtplib
from email.message import EmailMessage

from .models import utcnow


def send_email(app, to, subject, body, link=None):
    box = app.extensions.setdefault("outbox", [])
    entry = {"to": to, "subject": subject, "body": body, "link": link, "time": utcnow(), "sent": False, "error": None}
    box.insert(0, entry)
    del box[30:]
    print(f"[mail] to={to} subject={subject!r} link={link}")
    host = os.environ.get("SMTP_HOST")
    if not host:
        entry["error"] = "SMTP not configured (demo mailbox only)"
        return False
    try:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = os.environ.get("MAIL_FROM", "noreply@securebank.local"), to, subject
        msg.set_content(body)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", 587)), timeout=10) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
            s.send_message(msg)
        entry["sent"] = True
        return True
    except Exception as exc:
        entry["error"] = f"{type(exc).__name__}: {exc}"
        print(f"[mail] SMTP failed: {exc}")
        return False
