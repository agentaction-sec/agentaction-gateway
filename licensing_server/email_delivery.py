"""Optional transactional email delivery for provisioned commercial license keys.

Supports Resend (via `RESEND_API_KEY`) or standard SMTP (via `SMTP_HOST`).
Delivery is strictly best-effort and non-fatal so missing email credentials or
transient provider issues never cause Stripe webhook failures.
"""

from __future__ import annotations

from email.message import EmailMessage
import logging
import os
import smtplib
from typing import Any, Dict, Optional

import httpx

logger = logging.getLogger(__name__)


def _build_email_bodies(
    tier_label: str,
    license_key: str,
    install_command: str,
) -> tuple[str, str]:
    text_body = (
        f"Thank you for subscribing to AgentAction Gateway ({tier_label}).\n\n"
        f"Your Commercial License Key:\n"
        f"  {license_key}\n\n"
        f"One-Line Quick Install (single-use token, valid for 24 hours):\n"
        f"  {install_command}\n\n"
        f"Manual Activation (if already installed):\n"
        f"  agentaction license activate {license_key}\n"
    )
    return text_body, (
        "<h2>Your AgentAction Gateway License Is Ready</h2>"
        f"<p><strong>Tier:</strong> {tier_label}</p>"
        f"<p><strong>License Key:</strong><br><code>{license_key}</code></p>"
        f"<p><strong>One-Line Quick Install (single-use, 24h TTL):</strong><br>"
        f"<code>{install_command}</code></p>"
        f"<p><strong>Manual Activation:</strong><br>"
        f"<code>agentaction license activate {license_key}</code></p>"
    )


def send_license_email(
    to_email: str,
    tier_label: str,
    license_key: str,
    install_command: str,
) -> Dict[str, Any]:
    """Send provisioned license key and install command if Resend or SMTP env vars are set."""
    if not to_email or "@" not in to_email:
        return {"sent": False, "provider": "none", "reason": "No valid recipient email."}

    from_addr = os.getenv("EMAIL_FROM", "AgentAction Security <noreply@agentaction.io>").strip()
    subject = f"Your AgentAction Gateway License Key ({tier_label})"
    text_body, html_body = _build_email_bodies(tier_label, license_key, install_command)

    resend_api_key = os.getenv("RESEND_API_KEY", "").strip()
    if resend_api_key:
        try:
            resp = httpx.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {resend_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": from_addr,
                    "to": [to_email],
                    "subject": subject,
                    "text": text_body,
                    "html": html_body,
                },
                timeout=10.0,
            )
            if 200 <= resp.status_code < 300:
                return {"sent": True, "provider": "resend"}
            logger.warning("Resend email delivery failed (%s): %s", resp.status_code, resp.text)
            return {"sent": False, "provider": "resend", "reason": f"HTTP {resp.status_code}"}
        except Exception as exc:
            logger.warning("Resend email delivery error: %s", exc)
            return {"sent": False, "provider": "resend", "reason": str(exc)}

    smtp_host = os.getenv("SMTP_HOST", "").strip()
    if smtp_host:
        try:
            smtp_port = int(os.getenv("SMTP_PORT", "587"))
            smtp_user = os.getenv("SMTP_USER", "").strip()
            smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
            smtp_from = os.getenv("SMTP_FROM", from_addr).strip()

            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = smtp_from
            msg["To"] = to_email
            msg.set_content(text_body)
            msg.add_alternative(html_body, subtype="html")

            if smtp_port == 465:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                    server.starttls()
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
            return {"sent": True, "provider": "smtp"}
        except Exception as exc:
            logger.warning("SMTP email delivery error: %s", exc)
            return {"sent": False, "provider": "smtp", "reason": str(exc)}

    return {"sent": False, "provider": "none", "reason": "No email provider configured."}
