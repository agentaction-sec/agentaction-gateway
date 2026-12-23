"""FastAPI Licensing Server for One-Time Installation Tokens with Stripe Webhooks."""

from datetime import datetime, timezone
import html
import os
from pathlib import Path
from typing import Optional
import uuid

from fastapi import FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel
import stripe

from licensing_server.database import TokenDatabase, normalize_tier
from licensing_server.waitlist_db import WaitlistStore
from licensing_server.email_delivery import send_license_email
from licensing_server.installer_script import generate_installer_bash_script


class TestTokenRequest(BaseModel):
    email: Optional[str] = "dev-customer@agentaction.io"
    session_id: Optional[str] = None
    tier: Optional[str] = "business"


TIER_DISPLAY_LABELS = {
    "community": "Community (Free) ($0/month · Max 1 AI Agent · 5,000 Monthly Actions)",
    "pro": "Pro ($79/month · Max 3 AI Agents · 100,000 Monthly Actions)",
    "business": "Business ($499/month · Max 15 AI Agents · 1,000,000 Monthly Actions)",
    "enterprise": "Enterprise ($9,999/month · Unlimited AI Agents · Unlimited Monthly Actions)",
}


def _extract_stripe_price_ids(session: dict) -> list[str]:
    price_ids: list[str] = []
    metadata = session.get("metadata") or {}
    if metadata.get("price_id"):
        price_ids.append(str(metadata["price_id"]).strip())
    if session.get("price_id"):
        price_ids.append(str(session["price_id"]).strip())
    for items_key in ("line_items", "lines"):
        items = session.get(items_key)
        if isinstance(items, dict):
            for entry in items.get("data") or []:
                if isinstance(entry, dict):
                    price_obj = entry.get("price") or {}
                    if isinstance(price_obj, dict) and price_obj.get("id"):
                        price_ids.append(str(price_obj["id"]).strip())
    return price_ids


def _resolve_tier_from_stripe_session(session: dict, session_id: str) -> str:
    env_price_map = {
        os.getenv("STRIPE_PRICE_ID_PRO", "").strip(): "pro",
        os.getenv("STRIPE_PRICE_ID_BUSINESS", "").strip(): "business",
        os.getenv("STRIPE_PRICE_ID_ENTERPRISE", "").strip(): "enterprise",
    }
    env_price_map.pop("", None)
    for pid in _extract_stripe_price_ids(session):
        if pid in env_price_map:
            return env_price_map[pid]

    metadata = session.get("metadata") or {}
    tier_meta = str(metadata.get("tier", "")).strip().lower()
    if tier_meta:
        try:
            resolved = normalize_tier(tier_meta)
            if resolved in ("pro", "business", "enterprise"):
                return resolved
        except ValueError:
            pass

    amount = session.get("amount_total") or session.get("amount_paid") or 0
    try:
        amount_int = int(amount)
    except (TypeError, ValueError):
        amount_int = 0

    if amount_int >= 900000:
        return "enterprise"
    if amount_int >= 40000:
        return "business"
    if amount_int >= 7000:
        return "pro"

    sid_lower = session_id.lower()
    if "enterprise" in sid_lower:
        return "enterprise"
    if "business" in sid_lower:
        return "business"
    if "pro" in sid_lower:
        return "pro"
    return "business"


def _resolve_base_url(request: Request) -> str:
    return (os.getenv("BASE_URL") or f"{request.url.scheme}://{request.url.netloc}").rstrip("/")


def _render_checkout_html(title: str, body_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)}</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b0f17;
      color: #e5e7eb;
      margin: 0;
      padding: 40px 20px;
      line-height: 1.6;
    }}
    .card {{
      max-width: 760px;
      margin: 0 auto;
      background: #111827;
      border: 1px solid #1f2937;
      border-radius: 12px;
      padding: 32px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.4);
    }}
    h1 {{ margin-top: 0; font-size: 1.6rem; color: #f9fafb; }}
    .badge {{
      display: inline-block;
      background: #064e3b;
      color: #6ee7b7;
      border: 1px solid #047857;
      border-radius: 999px;
      padding: 4px 12px;
      font-size: 0.85rem;
      font-weight: 600;
      margin-bottom: 16px;
    }}
    .pending-badge {{
      background: #78350f;
      color: #fcd34d;
      border-color: #b45309;
    }}
    .label {{
      font-size: 0.85rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #9ca3af;
      margin: 20px 0 6px;
    }}
    .code-box {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      background: #030712;
      border: 1px solid #374151;
      border-radius: 8px;
      padding: 12px 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.9rem;
      color: #a7f3d0;
      overflow-x: auto;
      word-break: break-all;
    }}
    button.copy-btn {{
      background: #2563eb;
      color: #ffffff;
      border: none;
      border-radius: 6px;
      padding: 6px 12px;
      font-size: 0.8rem;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
    }}
    button.copy-btn:hover {{ background: #1d4ed8; }}
    .note {{
      margin-top: 20px;
      padding: 12px 14px;
      background: #1e293b;
      border-left: 3px solid #38bdf8;
      border-radius: 6px;
      font-size: 0.9rem;
      color: #cbd5e1;
    }}
  </style>
</head>
<body>
  <div class="card">
    {body_html}
  </div>
  <script>
    function copyText(id, btn) {{
      const text = document.getElementById(id).textContent;
      navigator.clipboard.writeText(text).then(() => {{
        const orig = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => {{ btn.textContent = orig; }}, 1500);
      }});
    }}
  </script>
</body>
</html>"""


def create_licensing_app(
    db: Optional[TokenDatabase] = None,
    webhook_secret: Optional[str] = None,
    env: Optional[str] = None,
    signing_private_key: Optional[str] = None,
    waitlist_store: Optional[WaitlistStore] = None,
) -> FastAPI:
    """Construct and configure the Licensing FastAPI application."""
    if db is None:
        db_path = os.getenv("LICENSING_DB_PATH", "tokens.db")
        db = TokenDatabase(db_path, signing_private_key=signing_private_key)
    elif signing_private_key and not db.signing_private_key:
        db.signing_private_key = signing_private_key

    app = FastAPI(
        title="AgentAction Licensing Server",
        description="One-time installation token generator and distributor backed by Stripe webhooks.",
        version="0.1.0",
    )
    app.state.db = db
    app.state.webhook_secret = webhook_secret
    app.state.env = env
    app.state.signing_private_key = signing_private_key
    from licensing_server.waitlist_routes import create_waitlist_router
    app.include_router(create_waitlist_router(store=waitlist_store))

    @app.get("/health", tags=["Operational"])
    async def health_check() -> dict:
        return {"status": "ok", "service": "licensing_server"}

    @app.post("/webhook/stripe", tags=["Stripe Integration"])
    async def stripe_webhook(
        request: Request,
        stripe_signature: Optional[str] = Header(None, alias="stripe-signature"),
    ) -> JSONResponse:
        """
        Receive and cryptographically verify Stripe checkout.session.completed events.
        Generates and logs an atomic single-use installation token for the purchasing customer.
        """
        secret = app.state.webhook_secret or os.getenv("STRIPE_WEBHOOK_SECRET")
        if not secret:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="STRIPE_WEBHOOK_SECRET environment variable is not configured.",
            )

        if not stripe_signature:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing 'stripe-signature' header in request.",
            )

        payload = await request.body()

        try:
            event = stripe.Webhook.construct_event(
                payload=payload,
                sig_header=stripe_signature,
                secret=secret,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid payload format: {exc}",
            )
        except stripe.SignatureVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cryptographic signature verification failed: {exc}",
            )

        # Normalize Stripe event to dictionary for uniform field access
        event_dict = event.to_dict() if hasattr(event, "to_dict") else dict(event)
        event_type = event_dict.get("type")

        # Handle successful checkout session or invoice paid
        if event_type in ("checkout.session.completed", "invoice.paid"):
            session = event_dict.get("data", {}).get("object", {})
            customer_details = session.get("customer_details") or {}
            customer_email = (
                customer_details.get("email")
                or session.get("customer_email")
                or session.get("customer_name")
                or "customer@agentaction.io"
            )
            session_id = session.get("id") or f"cs_{uuid.uuid4().hex}"

            # Detect tier from Stripe price ID env vars, metadata, or amount_total / amount_paid
            tier = _resolve_tier_from_stripe_session(session, session_id)
            tier_label = TIER_DISPLAY_LABELS.get(tier, TIER_DISPLAY_LABELS["business"])

            current_env = (app.state.env or os.getenv("ENV", "production")).lower()
            signing_key = (
                app.state.signing_private_key
                or os.getenv("LICENSE_SIGNING_PRIVATE_KEY")
                or app.state.db.signing_private_key
            )
            if current_env == "production" and not signing_key:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="LICENSE_SIGNING_PRIVATE_KEY environment variable is not configured.",
                )

            base_url = _resolve_base_url(request)

            # Idempotency check: if token already generated for this Stripe session, reuse it
            existing = app.state.db.get_token_by_session_id(session_id)
            if existing:
                token = existing["token"]
                license_key = existing.get("license_key")
                install_command = f"curl -fsSL {base_url}/install?token={token} | bash"
                email_delivery = {"sent": False, "provider": "none", "reason": "Idempotent replay"}
            else:
                token = app.state.db.create_token(
                    customer_email=customer_email,
                    stripe_session_id=session_id,
                    tier=tier,
                    signing_private_key=signing_key,
                )
                info = app.state.db.get_token_info(token)
                license_key = info.get("license_key") if info else ""
                install_command = f"curl -fsSL {base_url}/install?token={token} | bash"
                try:
                    email_delivery = send_license_email(
                        to_email=customer_email,
                        tier_label=tier_label,
                        license_key=license_key,
                        install_command=install_command,
                    )
                except Exception as exc:
                    email_delivery = {"sent": False, "provider": "none", "reason": str(exc)}

            print("\n" + "=" * 70)
            print(f"[STRIPE WEBHOOK] Event {event_type} completed successfully!")
            print(f"Customer Email:     {customer_email}")
            print(f"Stripe Session ID:  {session_id}")
            print(f"Tier:               {tier_label}")
            print(f"License Key:        {license_key}")
            print(f"Installation Token: {token}")
            print(f"Install Command:    {install_command}")
            print(f"Email Delivery:     {email_delivery}")
            print("=" * 70 + "\n")

            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "success",
                    "event": event_type,
                    "customer_email": customer_email,
                    "token": token,
                    "license_key": license_key,
                    "tier": tier_label,
                    "install_command": install_command,
                    "email_delivery": email_delivery,
                },
            )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ignored", "event_type": event.get("type")},
        )

    @app.get("/checkout/success", tags=["Distribution"], response_class=HTMLResponse)
    async def checkout_success(
        request: Request,
        session_id: Optional[str] = Query(None, description="Stripe Checkout Session ID"),
    ) -> HTMLResponse:
        """
        Post-checkout customer portal page.
        Configured as Stripe Payment Link redirect URL:
            https://<BASE_URL>/checkout/success?session_id={CHECKOUT_SESSION_ID}
        """
        clean_session = (session_id or "").strip()
        if not clean_session:
            body = (
                "<h1>Missing Checkout Session</h1>"
                "<p>No Stripe <code>session_id</code> was provided in the URL.</p>"
                "<div class='note'>Return from Stripe Checkout via "
                "<code>/checkout/success?session_id={CHECKOUT_SESSION_ID}</code> "
                "to view your license key and installation command.</div>"
            )
            return HTMLResponse(
                content=_render_checkout_html("Missing Session ID — AgentAction Gateway", body),
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        bundle = app.state.db.get_checkout_bundle_by_session(clean_session)
        if not bundle:
            escaped_session = html.escape(clean_session, quote=True)
            body = (
                "<span class='badge pending-badge'>Provisioning License</span>"
                "<h1>Finalizing Your Subscription...</h1>"
                "<p>Your Stripe payment succeeded and our webhook is finishing key provisioning for session "
                f"<code>{escaped_session}</code>.</p>"
                "<div class='note'>This page refreshes automatically every 3 seconds until your signed license key "
                "is ready.</div>"
                "<meta http-equiv='refresh' content='3' />"
            )
            return HTMLResponse(
                content=_render_checkout_html("Provisioning License — AgentAction Gateway", body),
                status_code=status.HTTP_202_ACCEPTED,
            )

        base_url = _resolve_base_url(request)
        tier_raw = normalize_tier(str(bundle.get("tier", "business")))
        tier_label = TIER_DISPLAY_LABELS.get(tier_raw, TIER_DISPLAY_LABELS["business"])

        escaped_tier = html.escape(tier_label, quote=True)
        escaped_email = html.escape(str(bundle.get("customer_email", "")), quote=True)
        escaped_key = html.escape(str(bundle.get("license_key", "")), quote=True)
        token = str(bundle.get("token", ""))
        install_cmd = f"curl -fsSL {base_url}/install?token={token} | bash"
        escaped_install = html.escape(install_cmd, quote=True)
        activate_cmd = f"agentaction license activate {bundle.get('license_key', '')}"
        escaped_activate = html.escape(activate_cmd, quote=True)

        if bundle.get("used"):
            install_section = (
                "<div class='label'>One-Line Quick Install</div>"
                "<div class='note'>The single-use installer token for this checkout session has already been consumed. "
                "Use the manual activation command below with your commercial license key.</div>"
            )
        else:
            install_section = (
                "<div class='label'>One-Line Quick Install (Single-Use · 24h TTL)</div>"
                "<div class='code-box'>"
                f"<span id='install-cmd'>{escaped_install}</span>"
                "<button class='copy-btn' onclick=\"copyText('install-cmd', this)\">Copy</button>"
                "</div>"
            )

        body = (
            f"<span class='badge'>{escaped_tier}</span>"
            "<h1>Your AgentAction Gateway License Is Ready</h1>"
            f"<p>Provisioned for <strong>{escaped_email}</strong>. Store your commercial license key securely.</p>"
            "<div class='label'>Commercial License Key</div>"
            "<div class='code-box'>"
            f"<span id='license-key'>{escaped_key}</span>"
            "<button class='copy-btn' onclick=\"copyText('license-key', this)\">Copy</button>"
            "</div>"
            f"{install_section}"
            "<div class='label'>Manual CLI Activation (Existing Installation)</div>"
            "<div class='code-box'>"
            f"<span id='activate-cmd'>{escaped_activate}</span>"
            "<button class='copy-btn' onclick=\"copyText('activate-cmd', this)\">Copy</button>"
            "</div>"
            "<div class='note'>After activation, verify status locally with <code>agentaction license status</code> "
            "and launch the gateway via <code>agentaction start</code>.</div>"
        )
        return HTMLResponse(
            content=_render_checkout_html("License Provisioned — AgentAction Gateway", body),
            status_code=status.HTTP_200_OK,
        )

    @app.get("/install", tags=["Distribution"], response_class=PlainTextResponse)
    async def install_gateway(
        request: Request,
        token: str = Query(..., description="One-time installation token", min_length=10),
    ) -> PlainTextResponse:
        """
        Verify and atomically consume the one-time installation token.
        Returns the executable bash installer on success, or HTTP 403 Forbidden on failure.
        """
        token_info = app.state.db.get_token_info(token)
        if not token_info:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: The provided installation token is invalid or does not exist.",
            )

        # Atomic burn: marks token used = 1 only if currently used == 0
        success, reason = app.state.db.consume_token(token)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: This installation token cannot be used. {reason}",
            )

        customer_email = token_info.get("customer_email", "customer@agentaction.io")
        license_key = token_info.get("license_key") or "aa_lic_business_499"

        # Construct protected package download URL
        base_url = os.getenv("BASE_URL") or f"{request.url.scheme}://{request.url.netloc}"
        download_url = f"{base_url}/download/package.tar.gz?license_key={license_key}"

        bash_script = generate_installer_bash_script(
            customer_email=customer_email,
            token_id=token,
            license_key=license_key,
            download_url=download_url,
        )

        return PlainTextResponse(
            content=bash_script,
            media_type="text/x-shellscript",
            headers={"Content-Disposition": 'inline; filename="install.sh"'},
        )

    @app.get("/download/package.tar.gz", tags=["Distribution"])
    async def download_package(
        request: Request,
        license_key: Optional[str] = Query(None, description="Commercial license key"),
        token: Optional[str] = Query(None, description="One-time installation token (fallback)"),
        authorization: Optional[str] = Header(None, alias="authorization"),
    ) -> Response:
        """
        Securely serve the AgentAction Gateway tarball package to remote machines during installation.
        Requires valid license key via Authorization: Bearer <aa_lic_key> header or ?license_key=<aa_lic_key>.
        """
        import io
        import tarfile

        key_to_check: Optional[str] = None
        if authorization:
            parts = authorization.strip().split()
            if len(parts) == 2 and parts[0].lower() == "bearer":
                key_to_check = parts[1]
            else:
                key_to_check = authorization.strip()
        elif license_key:
            key_to_check = license_key.strip()

        # If neither Authorization header nor license_key query param was supplied
        if not key_to_check:
            # Check fallback token
            if token and app.state.db.validate_token(token.strip())[0]:
                key_to_check = None  # Authorized via token
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Unauthorized: Missing license key. Provide 'Authorization: Bearer <aa_lic_key>' header or '?license_key=<aa_lic_key>' parameter.",
                )

        if key_to_check is not None:
            if not app.state.db.validate_license_key(key_to_check):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: Invalid or inactive license key. License key must start with 'aa_lic_'.",
                )

        # Build tarball in-memory containing src/ and pyproject.toml
        project_root = Path(__file__).resolve().parent.parent
        src_dir = project_root / "src"
        pyproject = project_root / "pyproject.toml"

        if not src_dir.exists() or not pyproject.exists():
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Distribution files not found on licensing server.",
            )

        def _tar_filter(tarinfo):
            name = tarinfo.name
            if any(exc in name for exc in (".venv", "__pycache__", ".git", ".pytest_cache", ".env")):
                return None
            if name.endswith(".db") or name.endswith(".sqlite") or name.endswith(".sqlite3") or name.endswith(".pyc"):
                return None
            return tarinfo

        tar_buffer = io.BytesIO()
        with tarfile.open(fileobj=tar_buffer, mode="w:gz") as tar:
            tar.add(src_dir, arcname="src", filter=_tar_filter)
            tar.add(pyproject, arcname="pyproject.toml")

        tar_buffer.seek(0)
        return Response(
            content=tar_buffer.getvalue(),
            media_type="application/gzip",
            headers={
                "Content-Type": "application/gzip",
                "Content-Disposition": 'attachment; filename="agentaction-gateway.tar.gz"',
            },
        )

    @app.post("/dev/generate-test-token", tags=["Development Simulation"])
    async def generate_test_token(
        request: Request,
        payload: Optional[TestTokenRequest] = None,
    ) -> JSONResponse:
        """
        Local development endpoint to generate a test token without executing a live Stripe checkout.
        Only enabled when ENV is set to 'development' or 'test'.
        """
        current_env = (app.state.env or os.getenv("ENV", "production")).lower()
        if current_env not in ("development", "dev", "test"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: /dev/generate-test-token is strictly disabled in production environments.",
            )

        email = (payload and payload.email) or "dev-customer@agentaction.io"
        session_id = (payload and payload.session_id) or f"cs_test_{uuid.uuid4().hex[:16]}"
        tier = (payload and payload.tier) or "business"
        tier_clean = normalize_tier(tier)

        signing_key = (
            app.state.signing_private_key
            or os.getenv("LICENSE_SIGNING_PRIVATE_KEY")
            or app.state.db.signing_private_key
        )
        token = app.state.db.create_token(
            customer_email=email,
            stripe_session_id=session_id,
            tier=tier_clean,
            signing_private_key=signing_key,
        )
        info = app.state.db.get_token_info(token)
        license_key = info.get("license_key") if info else ""

        base_url = _resolve_base_url(request)
        install_command = f"curl -fsSL {base_url}/install?token={token} | bash"
        tier_label = TIER_DISPLAY_LABELS.get(tier_clean, TIER_DISPLAY_LABELS["business"])

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "success",
                "environment": current_env,
                "token": token,
                "license_key": license_key,
                "tier": tier_label,
                "customer_email": email,
                "stripe_session_id": session_id,
                "install_command": install_command,
            },
        )

    return app


# Default ASGI app instance for running directly via `uvicorn licensing_server.app:app`
app = create_licensing_app()
