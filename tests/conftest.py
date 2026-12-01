from __future__ import annotations

import pytest

from tests.fake_notion import FakeNotion
from veille.notion.client import NotionClient


@pytest.fixture
def fake() -> FakeNotion:
    return FakeNotion()


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def client(fake: FakeNotion, sleeps: list[float]) -> NotionClient:
    c = NotionClient("secret_test", transport=fake.transport(), min_interval=0, sleep=sleeps.append)
    yield c
    c.close()
