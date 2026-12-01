from __future__ import annotations

import httpx
import pytest

from veille.notion.client import NOTION_VERSION, NotionClient, NotionError, normalize_id


def test_version_is_pinned():
    assert NOTION_VERSION == "2025-09-03"


@pytest.mark.parametrize(
    "raw",
    [
        "1f2a3b4c5d6e7f8091a2b3c4d5e6f708",
        "1f2a3b4c-5d6e-7f80-91a2-b3c4d5e6f708",
        "https://www.notion.so/team/Veille-1f2a3b4c5d6e7f8091a2b3c4d5e6f708",
        "https://www.notion.so/Veille-1f2a3b4c5d6e7f8091a2b3c4d5e6f708?v=aaaabbbbccccddddeeeeffff00001111",
    ],
)
def test_normalize_id(raw):
    assert normalize_id(raw) == "1f2a3b4c-5d6e-7f80-91a2-b3c4d5e6f708"


def test_normalize_id_rejects_garbage():
    with pytest.raises(ValueError):
        normalize_id("not-an-id")


def test_retries_on_429_then_succeeds(fake, client, sleeps):
    fake.fail_next = [429, 503]
    result = list(client.list_children(fake.parent_page_id))
    assert result == []
    assert len(sleeps) == 2
    assert sleeps[0] == 0  # Retry-After honoured


def test_gives_up_after_max_retries(fake, sleeps):
    fake.fail_next = [502] * 10
    c = NotionClient(
        "t", transport=fake.transport(), min_interval=0, max_retries=2, sleep=sleeps.append
    )
    with pytest.raises(NotionError) as exc:
        c.retrieve_page("x")
    assert exc.value.status == 502
    assert exc.value.retryable
    assert len(sleeps) == 2


def test_client_errors_are_not_retried(fake, client, sleeps):
    with pytest.raises(NotionError) as exc:
        client.retrieve_data_source("does-not-exist")
    assert exc.value.status == 404
    assert sleeps == []


def test_transport_errors_are_retried_then_raised(sleeps):
    def boom(request):
        raise httpx.ConnectError("down", request=request)

    c = NotionClient(
        "t", transport=httpx.MockTransport(boom), min_interval=0, max_retries=1, sleep=sleeps.append
    )
    with pytest.raises(NotionError) as exc:
        c.retrieve_page("x")
    assert exc.value.code == "transport_error"
    assert len(sleeps) == 1


def test_query_follows_pagination(fake, client):
    from veille.notion.setup import ensure_bases

    refs = ensure_bases(client, fake.parent_page_id)
    ds = refs["lots"].data_source_id
    for i in range(5):
        client.create_page(ds, {"Nom": {"title": [{"text": {"content": f"L{i}"}}]}})
    rows = list(client.query_data_source(ds, page_size=2))
    assert len(rows) == 5


def test_token_required():
    with pytest.raises(ValueError):
        NotionClient("")
