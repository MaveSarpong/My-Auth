"""Sign-up, email verification and password reset, for projects that send email.

No answer here reveals whether an email has an account. Looking up the user and
sending happen after the response, so its timing does not reveal it either.
"""

import logging
from datetime import timedelta
from typing import Literal

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from myauth_config import Email
from myauth_db import DuplicateEmail
from pydantic import BaseModel

from myauth_server.limits import PER_EMAIL, PER_INBOX
from myauth_server.mail import Mailer
from myauth_server.passwords import Passwords
from myauth_server.project import Project
from myauth_server.requests import NewPassword, Registration, Text, limit_address, record

logger = logging.getLogger(__name__)

VERIFY_TTL = timedelta(hours=24)
RESET_TTL = timedelta(hours=1)

VERIFY = """\
Welcome to {name}!

Confirm your email address to finish signing up:
{link}

This link works once, for 24 hours. If you did not sign up, ignore this email.
"""

RESET = """\
Someone asked to reset your {name} password. To choose a new one:
{link}

This link works once, for 1 hour. If it was not you, ignore this email. Your
password has not changed.
"""

ALREADY_REGISTERED = """\
Someone tried to sign up to {name} with this email address, but it already has an
account.

If it was you, log in as usual. If you do not know the password, choose a new one:
{link}

This link works once, for 1 hour. If it was not you, ignore this email.
"""


class EmailOnly(BaseModel):
    email: Text


class TokenOnly(BaseModel):
    token: Text


class PasswordReset(BaseModel):
    token: Text
    password: NewPassword


class Accepted(BaseModel):
    detail: str


def add_email_routes(
    app: FastAPI, project: Project, passwords: Passwords, email: Email, mailer: Mailer
) -> None:
    name = project.config.project

    async def send_link(
        to: str, purpose: Literal["verify", "reset"], subject: str, text: str
    ) -> None:
        try:
            store = await project.store()
            user = await store.find_user_by_email(to)
            if user is None or not user.is_active:
                return
            if purpose == "verify" and user.email_verified:
                return
            ttl, url = (
                (VERIFY_TTL, email.verify_url)
                if purpose == "verify"
                else (RESET_TTL, email.reset_url)
            )
            token = await store.create_email_token(user, purpose, ttl)
            # After a "#", browsers keep the token out of server logs and Referer headers.
            body = text.format(name=email.sender_name, link=f"{url}#token={token}")
            # The stored address, not the typed one: they may differ in spelling.
            await mailer.send(user.email, email.sender_name, subject, body)
        except Exception as exc:
            # The response has gone out already. The user can ask for another email.
            logger.error("%s: could not send a %s email: %s", name, purpose, type(exc).__name__)

    @app.post("/register", status_code=202)
    async def register(body: Registration, request: Request, tasks: BackgroundTasks) -> Accepted:
        await limit_address(project, request)
        await project.limiter.count(PER_INBOX, body.email)
        store = await project.store()
        password_hash = await passwords.hash(name, body.password)
        try:
            user_id = await store.create_user(body.email, password_hash)
        except DuplicateEmail:
            # Not a verification link: that could activate a password chosen by
            # someone else who signed up with this address first.
            subject = f"Your {email.sender_name} account"
            tasks.add_task(send_link, body.email, "reset", subject, ALREADY_REGISTERED)
        else:
            # After the response too, so that its timing does not give away new accounts.
            tasks.add_task(record, project, request, "registered", user_id)
            subject = f"Confirm your email for {email.sender_name}"
            tasks.add_task(send_link, body.email, "verify", subject, VERIFY)
        return Accepted(detail="Check your email to finish signing up")

    @app.post("/resend-verification", status_code=202)
    async def resend(body: EmailOnly, request: Request, tasks: BackgroundTasks) -> Accepted:
        await limit_address(project, request)
        await project.limiter.count(PER_INBOX, body.email)
        subject = f"Confirm your email for {email.sender_name}"
        tasks.add_task(send_link, body.email, "verify", subject, VERIFY)
        return Accepted(detail="If that email needs confirming, we have sent a new link")

    @app.post("/verify-email", status_code=204)
    async def verify_email(body: TokenOnly, request: Request) -> None:
        await limit_address(project, request)
        store = await project.store()
        user_id = await store.verify_email(body.token)
        if user_id is None:
            raise HTTPException(400, "This link has expired or was already used")
        await record(project, request, "email_verified", user_id)

    @app.post("/forgot-password", status_code=202)
    async def forgot_password(
        body: EmailOnly, request: Request, tasks: BackgroundTasks
    ) -> Accepted:
        await limit_address(project, request)
        await project.limiter.count(PER_INBOX, body.email)
        subject = f"Reset your {email.sender_name} password"
        tasks.add_task(send_link, body.email, "reset", subject, RESET)
        return Accepted(detail="If that email has an account, we have sent a link")

    @app.post("/reset-password", status_code=204)
    async def reset_password(body: PasswordReset, request: Request) -> None:
        await limit_address(project, request)
        store = await project.store()
        password_hash = await passwords.hash(name, body.password)
        used = await store.reset_password(body.token, password_hash)
        if used is None:
            raise HTTPException(400, "This link has expired or was already used")
        user_id, owner = used
        await record(project, request, "password_reset", user_id)
        # Lets the owner back in, even if someone else's guesses locked them out.
        await project.limiter.clear(PER_EMAIL, owner)
