"""Request parts shared by the endpoints."""

import logging
from typing import Annotated

from fastapi import Request
from pydantic import BaseModel, EmailStr, Field

from myauth_server.limits import PER_ADDRESS, PER_EMAIL, TooManyAttempts, address_group
from myauth_server.project import Project

logger = logging.getLogger(__name__)

# Postgres text cannot hold NUL characters.
Text = Annotated[str, Field(min_length=1, max_length=320, pattern=r"^[^\x00]+$")]
NewPassword = Annotated[str, Field(min_length=8, max_length=256)]


class Registration(BaseModel):
    email: EmailStr
    password: NewPassword


def client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def limit_address(project: Project, request: Request) -> None:
    await project.limiter.count(PER_ADDRESS, address_group(client_address(request)))


async def count_guess(project: Project, request: Request, email: str) -> None:
    """Counts a password attempt towards the lockout for this email."""
    try:
        await project.limiter.count(PER_EMAIL, email)
    except TooManyAttempts as exc:
        if exc.first:  # once per lockout, or the log would fill up with them
            user = await (await project.store()).find_user_by_email(email)
            await record(project, request, "locked_out", user.id if user else None)
        raise


async def record(project: Project, request: Request, event: str, user_id: str | None) -> None:
    """Adds to the audit log. What is being recorded has already happened, so a
    failure here must not tell the user that it did not."""
    try:
        store = await project.store()
        await store.record(event, user_id, client_address(request))
    except Exception as exc:
        name = project.config.project
        logger.error("%s: could not record %s: %s", name, event, type(exc).__name__)
