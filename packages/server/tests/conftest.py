import pytest
from argon2 import PasswordHasher
from myauth_server import passwords


@pytest.fixture(autouse=True)
def cheap_hashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Real settings need 64 MiB per hash, which makes tests slow and flaky."""
    cheap = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
    monkeypatch.setattr(passwords, "_argon2", cheap)
    monkeypatch.setattr(passwords, "_DUMMY_HASH", cheap.hash("no such user"))
