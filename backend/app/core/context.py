import html
import logging
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage

from fastapi import BackgroundTasks, Request

from app.core.config import settings

logger = logging.getLogger("app.mail")
REFRESH_COOKIE = "refresh_token"


def deliver(message: EmailMessage) -> None:
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            if settings.smtp_starttls:
                # Without a context, Python accepts any certificate, even an attacker's.
                smtp.starttls(context=ssl.create_default_context())
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        logger.exception("email not sent: %s", message["Subject"])  # never log the link


@dataclass
class Context:
    """What a service needs to know about the request, without depending on HTTP."""

    ip: str
    user_agent: str
    tasks: BackgroundTasks
    refresh_token: str = ""  # of the session this browser already has

    def send_mail(
        self, to: str, subject: str, text: str, link: tuple[str, str] | None = None
    ) -> None:
        """Send after the response. A slow mail server would otherwise reveal which emails exist."""
        message = EmailMessage()
        message["From"], message["To"] = settings.mail_from, to
        message["Subject"] = f"{subject} - {settings.app_name}"
        plain, rich = text, f"<p>{html.escape(text)}</p>"
        if link:
            label, url = link[0], html.escape(link[1])
            plain += f"\n\n{label}: {link[1]}"
            rich += f'<p><a href="{url}">{html.escape(label)}</a></p>'
        message.set_content(plain)
        message.add_alternative(rich, subtype="html")
        self.tasks.add_task(deliver, message)


def get_context(request: Request, tasks: BackgroundTasks) -> Context:
    # FastAPI forgets background tasks when a route raises. The error handler in main.py picks
    # them up from here, so that the "your token was stolen" email is sent with the 401.
    request.state.tasks = tasks
    return Context(
        ip=request.client.host if request.client else "unknown",
        user_agent=request.headers.get("user-agent", "")[:300],
        tasks=tasks,
        refresh_token=request.cookies.get(REFRESH_COOKIE, ""),
    )
