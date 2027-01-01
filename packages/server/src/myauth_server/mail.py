import os
from dataclasses import dataclass, field
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import aiosmtplib
from myauth_db import SetupError

from myauth_server.environment import require_env

_LOCAL = ("localhost", "127.0.0.1")


@dataclass(frozen=True)
class Mailer:
    host: str
    port: int
    sender: str  # the address; each project adds its own name
    username: str | None = None
    password: str | None = field(default=None, repr=False)

    async def send(self, to: str, sender_name: str, subject: str, text: str) -> None:
        message = EmailMessage()
        # Address refuses anything that is not exactly one plain address.
        message["From"] = Address(sender_name, addr_spec=self.sender)
        message["To"] = Address(addr_spec=to)
        message["Subject"] = subject
        message["Date"] = formatdate()
        message["Message-ID"] = make_msgid(domain=self.sender.partition("@")[2])
        message.set_content(text)
        # Port 465 is encrypted from the start. Others must switch to encryption
        # before anything is sent, except a test inbox on this machine.
        implicit_tls = self.port == 465
        await aiosmtplib.send(
            message,
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            use_tls=implicit_tls,
            start_tls=not implicit_tls and self.host not in _LOCAL,
            timeout=10,
        )


def mailer_from_env() -> Mailer | None:
    """None if SMTP_HOST is not set, which is fine when no project sends email."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        return None
    port = os.environ.get("SMTP_PORT", "587")
    if not port.isdigit():
        raise SetupError(["SMTP_PORT must be a number"])
    sender = require_env("EMAIL_FROM")
    try:
        Address(addr_spec=sender)
    except ValueError:
        raise SetupError(["EMAIL_FROM must be a plain address such as auth@example.com"]) from None
    return Mailer(
        host,
        int(port),
        sender,
        os.environ.get("SMTP_USERNAME") or None,
        os.environ.get("SMTP_PASSWORD") or None,
    )
