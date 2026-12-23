"""HTML routes for the Waitlist homepage, Privacy Policy, and Terms of Service."""

import html
import re
import os
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Form, Query, Request, status
from fastapi.responses import HTMLResponse

from licensing_server.waitlist_db import WaitlistStore

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _page_shell(title: str, body_html: str) -> str:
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
    h1 {{ margin-top: 0; font-size: 1.65rem; color: #f9fafb; }}
    h2 {{ font-size: 1.15rem; color: #f3f4f6; margin-top: 24px; }}
    a {{ color: #38bdf8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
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
    .note {{
      margin: 18px 0;
      padding: 14px 16px;
      background: #1e293b;
      border-left: 3px solid #38bdf8;
      border-radius: 6px;
      font-size: 0.95rem;
      color: #cbd5e1;
    }}
    .error-box {{
      margin: 18px 0;
      padding: 14px 16px;
      background: #450a0a;
      border-left: 3px solid #f87171;
      border-radius: 6px;
      color: #fecaca;
    }}
    label.field-label {{
      display: block;
      font-size: 0.9rem;
      font-weight: 600;
      color: #d1d5db;
      margin: 16px 0 6px;
    }}
    input[type="email"], input[type="text"], select, textarea {{
      width: 100%;
      box-sizing: border-box;
      background: #030712;
      color: #f9fafb;
      border: 1px solid #374151;
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 0.95rem;
    }}
    .checkbox-row {{
      display: flex;
      align-items: flex-start;
      gap: 10px;
      margin-top: 18px;
      font-size: 0.9rem;
      color: #d1d5db;
    }}
    .checkbox-row input[type="checkbox"] {{ margin-top: 4px; }}
    button.primary-btn {{
      margin-top: 20px;
      background: #2563eb;
      color: #ffffff;
      border: none;
      border-radius: 8px;
      padding: 11px 18px;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
    }}
    button.primary-btn:hover {{ background: #1d4ed8; }}
    pre {{
      background: #030712;
      border: 1px solid #374151;
      border-radius: 8px;
      padding: 12px 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.88rem;
      color: #a7f3d0;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
    .footer {{
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid #1f2937;
      font-size: 0.85rem;
      color: #9ca38f;
    }}
  </style>
</head>
<body>
  <div class="card">
    {body_html}
    <div class="footer">
      <a href="/">Home &amp; Waitlist</a> &middot;
      <a href="https://github.com/agentaction-sec/agentaction-gateway/agentaction-gateway" target="_blank" rel="noopener">GitHub</a> &middot;
      <a href="/privacy">Privacy Policy</a> &middot;
      <a href="/terms">Terms of Service</a> &middot;
      Contact: <a href="mailto:agentaction.gateway@gmail.com">agentaction.gateway@gmail.com</a>
    </div>
  </div>
</body>
</html>"""


def _inline_md(t: str) -> str:
    s = html.escape(t)
    s = re.sub(r"`([^`]+)`", r"<code style=\"background:#030712;padding:2px 6px;border-radius:4px;color:#a7f3d0;\">\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", s)
    return s


def _render_markdown_doc(filename: str, fallback_title: str) -> str:
    doc_path = _REPO_ROOT / filename
    raw = doc_path.read_text(encoding="utf-8") if doc_path.exists() else f"# {fallback_title}\n\nDocument unavailable."
    out, in_list = [], False
    for line in raw.splitlines():
        st = line.strip()
        if not st:
            if in_list:
                out.append("</ul>")
                in_list = False
            continue
        if st == "---":
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append("<hr style=\"border:0;border-top:1px solid #1f2937;margin:22px 0;\" />")
        elif st.startswith("### "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h3 style=\"font-size:1rem;color:#f3f4f6;margin:18px 0 6px;\">{_inline_md(st[4:])}</h3>")
        elif st.startswith("## "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h2>{_inline_md(st[3:])}</h2>")
        elif st.startswith("# "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h1>{_inline_md(st[2:])}</h1>")
        elif st.startswith("* "):
            if not in_list:
                out.append("<ul style=\"padding-left:20px;margin:10px 0;\">")
                in_list = True
            out.append(f"<li style=\"margin:6px 0;\">{_inline_md(st[2:])}</li>")
        else:
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<p style=\"margin:10px 0;\">{_inline_md(st)}</p>")
    if in_list:
        out.append("</ul>")
    return _page_shell(fallback_title, "\n".join(out))


def create_waitlist_router(store: Optional[WaitlistStore] = None) -> APIRouter:
    router = APIRouter(tags=["Waitlist & Legal"])
    waitlist_store = store or WaitlistStore(
        sqlite_path=os.getenv("WAITLIST_DB_PATH", "waitlist.db")
    )

    @router.get("/", response_class=HTMLResponse)
    async def waitlist_home(tier: str = Query(default="pro")) -> HTMLResponse:
        selected = tier.strip().lower() if tier else "pro"
        if selected not in {"pro", "business", "enterprise", "not_sure"}:
            selected = "pro"

        def _opt(val: str, label: str) -> str:
            sel = " selected" if selected == val else ""
            return f"<option value=\"{val}\"{sel}>{html.escape(label)}</option>"

        body = f"""
        <span class="badge">Free Beta &middot; v1.1.0</span>
        <h1>AgentAction Gateway</h1>
        <p>Deterministic policy enforcement, Decimal budget caps, and Ed25519 audit trails for autonomous AI agents and MCP tools.</p>
        <div class="note">
          <strong>Community edition is free, self-hosted, and available now.</strong> View the code and quickstart on <a href="https://github.com/agentaction-sec/agentaction-gateway/agentaction-gateway" target="_blank" rel="noopener">GitHub</a>.<br/>
          <strong>Pro ($79/mo), Business ($499/mo), and Enterprise ($9,999/mo) are not on sale yet.</strong>
          Paid checkouts are temporarily paused while we finalize our commercial and tax setup. Join the waitlist below and we will send you a single email when paid tiers open.
        </div>
        <h2>Join the Paid Tiers Waitlist</h2>
        <form method="post" action="/waitlist">
          <div style="position:absolute;left:-9999px;" aria-hidden="true">
            <label for="website">Website</label>
            <input type="text" id="website" name="website" tabindex="-1" autocomplete="off" />
          </div>
          <label class="field-label" for="email">Work or personal email *</label>
          <input type="email" id="email" name="email" required placeholder="you@company.com" />

          <label class="field-label" for="interested_tier">Plan of interest *</label>
          <select id="interested_tier" name="interested_tier">
            {_opt("pro", "Pro ($79/month — up to 3 agents, 100,000 monthly actions)")}
            {_opt("business", "Business ($499/month — up to 15 agents, 1,000,000 monthly actions)")}
            {_opt("enterprise", "Enterprise ($9,999/month — unlimited agents & actions)")}
            {_opt("not_sure", "Not sure yet")}
          </select>

          <label class="field-label" for="role">Role (optional)</label>
          <select id="role" name="role">
            <option value="">Select a role...</option>
            <option value="engineer">Engineer / Developer</option>
            <option value="security">Security / Governance</option>
            <option value="cto_founder">CTO / Founder</option>
            <option value="other">Other</option>
          </select>

          <label class="field-label" for="use_case">What action would you gate first? (optional)</label>
          <input type="text" id="use_case" name="use_case" maxlength="500" placeholder="e.g., Stripe refunds, SQL writes, production deploys..." />

          <div class="checkbox-row">
            <input type="checkbox" id="consent" name="consent" value="yes" required />
            <label for="consent">
              I agree to receive one email when paid tiers open, and I have read the
              <a href="/privacy" target="_blank" rel="noopener">Privacy Policy</a> and
              <a href="/terms" target="_blank" rel="noopener">Terms of Service</a>.
            </label>
          </div>

          <button type="submit" class="primary-btn">Join the waitlist</button>
          <p style="font-size:0.85rem;color:#9ca3af;margin-top:10px;">
            One email at launch. Zero tracking cookies. Delete your data any time.
          </p>
        </form>
        """
        return HTMLResponse(content=_page_shell("AgentAction Gateway — Free Beta & Waitlist", body))

    @router.post("/waitlist", response_class=HTMLResponse)
    async def waitlist_submit(
        request: Request,
        email: str = Form(default=""),
        interested_tier: str = Form(default="pro"),
        role: str = Form(default=""),
        use_case: str = Form(default=""),
        consent: Optional[str] = Form(default=None),
        website: str = Form(default=""),
    ) -> HTMLResponse:
        if website.strip():
            body = "<h1>Thank you</h1><p>Your submission has been received.</p>"
            return HTMLResponse(content=_page_shell("Waitlist", body))

        try:
            record = waitlist_store.add_signup(
                email=email,
                interested_tier=interested_tier,
                role=role,
                use_case=use_case,
                consent_given=(consent == "yes"),
            )
        except ValueError as exc:
            err_body = f"""
            <h1>Could not complete signup</h1>
            <div class="error-box">{html.escape(str(exc))}</div>
            <p><a href="/">&larr; Back to the waitlist form</a></p>
            """
            return HTMLResponse(
                content=_page_shell("Waitlist Error", err_body),
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        base_url = (os.getenv("BASE_URL") or f"{request.url.scheme}://{request.url.netloc}").rstrip("/")
        delete_url = f"{base_url}/waitlist/unsubscribe?token={html.escape(record['delete_token'])}"
        body = f"""
        <span class="badge">Waitlist Confirmed</span>
        <h1>You are on the list</h1>
        <p>We recorded <strong>{html.escape(record['email'])}</strong> for the <strong>{html.escape(record['interested_tier'].upper())}</strong> tier at <code>{html.escape(record['consent_timestamp_utc'])}</code>.</p>
        <h2>Try the free Community edition right now</h2>
        <pre>pip install -e .
agentaction simulate --isolated</pre>
        <p style="font-size:0.9rem;color:#9ca3af;margin-top:20px;">
          Need to erase your waitlist data? <a href="{delete_url}">Delete my data immediately</a>.
        </p>
        """
        return HTMLResponse(content=_page_shell("Waitlist Confirmed — AgentAction Gateway", body))

    @router.get("/waitlist/unsubscribe", response_class=HTMLResponse)
    async def waitlist_unsubscribe(token: str = Query(default="")) -> HTMLResponse:
        removed = waitlist_store.delete_by_token(token)
        if removed:
            body = """
            <span class="badge">Data Deleted</span>
            <h1>Your waitlist record has been erased</h1>
            <p>Your email and consent metadata have been permanently removed from our database.</p>
            """
        else:
            body = """
            <h1>Record not found</h1>
            <p>This deletion link was already used or is invalid.</p>
            """
        return HTMLResponse(content=_page_shell("Unsubscribe — AgentAction Gateway", body))

    @router.get("/privacy", response_class=HTMLResponse)
    async def privacy_page() -> HTMLResponse:
        return HTMLResponse(content=_render_markdown_doc("PRIVACY.md", "Privacy Policy — AgentAction Gateway"))

    @router.get("/terms", response_class=HTMLResponse)
    async def terms_page() -> HTMLResponse:
        return HTMLResponse(content=_render_markdown_doc("TERMS.md", "Terms of Service — AgentAction Gateway"))

    return router
