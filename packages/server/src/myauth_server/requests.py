"""Request parts shared by the endpoints."""

from typing import Annotated

from fastapi import Request
from pydantic import BaseModel, EmailStr, Field

from myauth_server.limits import PER_ADDRESS, address_group
from myauth_server.project import Project

# Postgres text cannot hold NUL characters.
Text = Annotated[str, Field(min_length=1, max_length=320, pattern=r"^[^\x00]+$")]
NewPassword = Annotated[str, Field(min_length=8, max_length=256)]


class Registration(BaseModel):
    email: EmailStr
    password: NewPassword


async def limit_address(project: Project, request: Request) -> None:
    host = request.client.host if request.client else "unknown"
    await project.limiter.count(PER_ADDRESS, address_group(host))
