"""
utils/email_service.py — Transactional Email Service for TMEEE Verification.
Supports:
  1. Resend HTTPS API (if RESEND_API_KEY is configured — ideal for cloud platforms).
  2. Standard SMTP with STARTTLS / SSL (e.g., Gmail App Password, Outlook, Brevo, SendGrid).
"""

import json
import html
import logging
import smtplib
import urllib.request
import urllib.error
from email.message import EmailMessage
from typing import Dict, Any

from config import config

logger = logging.getLogger("securechat.email")


def _build_verification_html(username: str, otp: str, verify_url: str) -> str:
    safe_user = html.escape(username or "User")
    safe_otp = html.escape(otp)
    safe_url = html.escape(verify_url)
    return f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#0a0e1a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#e8edf5;">
  <div style="max-width:480px;margin:0 auto;background:#141d2e;border:1px solid rgba(255,255,255,0.1);border-radius:16px;padding:32px;">
    <div style="text-align:center;margin-bottom:20px;">
      <div style="display:inline-block;padding:10px 18px;border-radius:12px;background:linear-gradient(135deg,#00d4ff,#0066ff);color:#fff;font-weight:700;font-size:18px;">
        TMEEE SecureChat
      </div>
    </div>
    <h2 style="margin:0 0 10px;font-size:20px;color:#ffffff;text-align:center;">Verify Your Email Address</h2>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.6;color:#94a3b8;text-align:center;">
      Hi <strong style="color:#ffffff;">{safe_user}</strong>, enter this 6-digit verification code to activate your encrypted TMEEE account:
    </p>
    <div style="background:#0f1626;border:1px solid rgba(0,212,255,0.35);border-radius:12px;padding:18px;text-align:center;margin:0 0 22px;">
      <span style="font-family:monospace;font-size:32px;font-weight:800;letter-spacing:8px;color:#00d4ff;">{safe_otp}</span>
    </div>
    <div style="text-align:center;margin-bottom:22px;">
      <a href="{safe_url}" style="display:inline-block;padding:12px 24px;border-radius:10px;background:#0095f6;color:#ffffff;font-weight:600;font-size:14px;text-decoration:none;">
        Verify Email Directly
      </a>
    </div>
    <p style="margin:0;font-size:12px;line-height:1.5;color:#64748b;text-align:center;">
      This code and link expire in 15 minutes. If you did not create a TMEEE account, you can safely ignore this email.
    </p>
  </div>
</body>
</html>"""


def send_verification_email(to_email: str, username: str, otp: str, verify_url: str) -> Dict[str, Any]:
    """
    Send an account verification email containing a 6-digit OTP and clickable verification link.
    Returns dict: {'sent': bool, 'provider': str, 'error': str | None}.
    """
    subject = f"{otp} is your TMEEE verification code"
    text_body = (
        f"Hi {username},\n\n"
        f"Your TMEEE SecureChat verification code is: {otp}\n\n"
        f"Or verify directly using this link:\n{verify_url}\n\n"
        f"This code expires in 15 minutes.\n"
    )
    html_body = _build_verification_html(username, otp, verify_url)

    # 1. Resend HTTPS API (recommended for Render / cloud deployments)
    if config.RESEND_API_KEY:
        try:
            from_header = f"{config.SMTP_FROM_NAME} <{config.SMTP_FROM_EMAIL or 'onboarding@resend.dev'}>"
            payload = json.dumps({
                "from": from_header,
                "to": [to_email],
                "subject": subject,
                "html": html_body,
                "text": text_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=payload,
                headers={
                    "Authorization": f"Bearer {config.RESEND_API_KEY}",
                    "Content-Type": "application/json",
                    "User-Agent": "TMEEE-SecureChat/1.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                if 200 <= resp.status < 300:
                    logger.info("Verification email sent via Resend to %s", to_email)
                    return {"sent": True, "provider": "resend", "error": None}
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            logger.error("Resend email delivery failed for %s: HTTP %s - %s", to_email, e.code, err_body)
            return {"sent": False, "provider": "resend", "error": err_body or str(e)}
        except Exception as e:
            logger.error("Resend email delivery failed for %s: %s", to_email, e)
            return {"sent": False, "provider": "resend", "error": str(e)}

    # 2. Standard SMTP (Gmail App Password, Outlook, Brevo, SendGrid, etc.)
    if config.SMTP_HOST and config.SMTP_USER and config.SMTP_PASSWORD:
        try:
            msg = EmailMessage()
            sender = config.SMTP_FROM_EMAIL or config.SMTP_USER
            msg["Subject"] = subject
            msg["From"] = f"{config.SMTP_FROM_NAME} <{sender}>"
            msg["To"] = to_email
            msg.set_content(text_body)
            msg.add_alternative(html_body, subtype="html")

            if config.SMTP_USE_SSL or int(config.SMTP_PORT) == 465:
                with smtplib.SMTP_SSL(config.SMTP_HOST, int(config.SMTP_PORT), timeout=12) as server:
                    server.login(config.SMTP_USER, config.SMTP_PASSWORD)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(config.SMTP_HOST, int(config.SMTP_PORT), timeout=12) as server:
                    server.ehlo()
                    server.starttls()
                    server.ehlo()
                    server.login(config.SMTP_USER, config.SMTP_PASSWORD)
                    server.send_message(msg)

            logger.info("Verification email sent via SMTP (%s) to %s", config.SMTP_HOST, to_email)
            return {"sent": True, "provider": "smtp", "error": None}
        except Exception as e:
            logger.error("SMTP email delivery failed for %s: %s", to_email, e)
            return {"sent": False, "provider": "smtp", "error": str(e)}

    logger.warning("Email verification generated for %s, but no SMTP/Resend credentials configured.", to_email)
    return {
        "sent": False,
        "provider": "none",
        "error": "Email server (SMTP or RESEND_API_KEY) is not configured yet.",
    }
