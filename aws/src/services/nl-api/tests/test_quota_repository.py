"""Unit tests for DynamoQuotaRepository."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

from nl_api.adapters.quota_repository import DynamoQuotaRepository
from nl_api.domain.errors import ThrottledError


@pytest.fixture
def mock_ddb_client() -> MagicMock:
    """Mock DynamoDB client."""
    return MagicMock()


@pytest.fixture
def repo(mock_ddb_client: MagicMock) -> DynamoQuotaRepository:
    """DynamoQuotaRepository test instance."""
    return DynamoQuotaRepository(
        table_name="tb-test-quota",
        dynamodb_client=mock_ddb_client,
        burst_limit=3,
        daily_quota=100,
    )


def test_hash_sub() -> None:
    """Test pseudonymous SHA-256 hash generation."""
    sub = "user-12345-cognito"
    expected = hashlib.sha256(sub.encode("utf-8")).hexdigest()
    assert DynamoQuotaRepository.hash_sub(sub) == expected


def test_hash_sub_empty_raises() -> None:
    """Test empty user sub raises ThrottledError."""
    with pytest.raises(ThrottledError):
        DynamoQuotaRepository.hash_sub("   ")


def test_first_request_creates_item(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Test first request creates item with sec_count=1 and day_count=1."""
    mock_ddb_client.get_item.return_value = {}
    mock_ddb_client.put_item.return_value = {}

    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time)

    mock_ddb_client.get_item.assert_called_once()
    mock_ddb_client.put_item.assert_called_once()
    put_args = mock_ddb_client.put_item.call_args[1]
    assert put_args["Item"]["sec_count"] == {"N": "1"}
    assert put_args["Item"]["day_count"] == {"N": "1"}
    assert put_args["Item"]["day_str"] == {"S": "2026-10-28"}


def test_burst_within_limit(repo: DynamoQuotaRepository, mock_ddb_client: MagicMock) -> None:
    """Test requests within same second increment sec_count up to burst limit."""
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    sec_epoch = str(int(fixed_time.timestamp()))

    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": sec_epoch},
            "sec_count": {"N": "2"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "10"},
        }
    }
    mock_ddb_client.update_item.return_value = {}

    repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time)

    update_args = mock_ddb_client.update_item.call_args[1]
    assert update_args["ExpressionAttributeValues"][":sc"] == {"N": "3"}
    assert update_args["ExpressionAttributeValues"][":dc"] == {"N": "11"}


def test_burst_limit_exceeded(repo: DynamoQuotaRepository, mock_ddb_client: MagicMock) -> None:
    """Test exceeding burst limit of 3 req/sec raises ThrottledError."""
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    sec_epoch = str(int(fixed_time.timestamp()))

    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": sec_epoch},
            "sec_count": {"N": "3"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "10"},
        }
    }

    with pytest.raises(ThrottledError):
        repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time)


def test_new_second_resets_burst(repo: DynamoQuotaRepository, mock_ddb_client: MagicMock) -> None:
    """Test request in a new second resets sec_count to 1."""
    past_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    current_time = datetime(2026, 10, 28, 14, 0, 1, tzinfo=UTC)

    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": str(int(past_time.timestamp()))},
            "sec_count": {"N": "3"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "15"},
        }
    }
    mock_ddb_client.update_item.return_value = {}

    repo.check_and_consume_quota(user_sub="sub-abc", now=current_time)

    update_args = mock_ddb_client.update_item.call_args[1]
    assert update_args["ExpressionAttributeValues"][":sc"] == {"N": "1"}
    assert update_args["ExpressionAttributeValues"][":dc"] == {"N": "16"}


def test_daily_quota_exceeded(repo: DynamoQuotaRepository, mock_ddb_client: MagicMock) -> None:
    """Test reaching daily quota raises ThrottledError."""
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)

    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": str(int(fixed_time.timestamp()))},
            "sec_count": {"N": "1"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "100"},
        }
    }

    with pytest.raises(ThrottledError):
        repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time)


def test_new_day_resets_daily_quota(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Test next calendar day resets day_count to 1."""
    past_time = datetime(2026, 10, 27, 23, 59, 59, tzinfo=UTC)
    current_time = datetime(2026, 10, 28, 0, 0, 1, tzinfo=UTC)

    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": str(int(past_time.timestamp()))},
            "sec_count": {"N": "1"},
            "day_str": {"S": "2026-10-27"},
            "day_count": {"N": "100"},
        }
    }
    mock_ddb_client.update_item.return_value = {}

    repo.check_and_consume_quota(user_sub="sub-abc", now=current_time)

    update_args = mock_ddb_client.update_item.call_args[1]
    assert update_args["ExpressionAttributeValues"][":dc"] == {"N": "1"}
    assert update_args["ExpressionAttributeValues"][":day"] == {"S": "2026-10-28"}


def test_dynamodb_unreachable_fails_closed(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """Test client exception causes fail-closed behavior with ThrottledError."""
    mock_ddb_client.get_item.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "Table not found"}},
        "GetItem",
    )

    with pytest.raises(ThrottledError):
        repo.check_and_consume_quota(user_sub="sub-abc")
    assert "ResourceNotFoundException" in caplog.text and "Table not found" not in caplog.text


def test_concurrency_retry_succeeds(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Test retry on conditional check failed exception eventually succeeds."""
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    cond_exc = ClientError(
        {
            "Error": {
                "Code": "ConditionalCheckFailedException",
                "Message": "Conditional check failed",
            }
        },
        "UpdateItem",
    )

    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": str(int(fixed_time.timestamp()))},
            "sec_count": {"N": "1"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "5"},
        }
    }
    # Fail once then succeed
    mock_ddb_client.update_item.side_effect = [cond_exc, {}]

    repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time, max_attempts=2)
    assert mock_ddb_client.update_item.call_count == 2


def test_first_request_race_condition_retries(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Test race condition on initial put_item retries and updates existing item."""
    cond_exc = ClientError(
        {
            "Error": {
                "Code": "ConditionalCheckFailedException",
                "Message": "Conditional check failed",
            }
        },
        "PutItem",
    )
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    # 1st get: empty, 2nd get: populated
    mock_ddb_client.get_item.side_effect = [
        {},
        {
            "Item": {
                "user_hash": {"S": "hash123"},
                "sec_epoch": {"N": str(int(fixed_time.timestamp()))},
                "sec_count": {"N": "1"},
                "day_str": {"S": "2026-10-28"},
                "day_count": {"N": "1"},
            }
        },
    ]
    mock_ddb_client.put_item.side_effect = cond_exc
    mock_ddb_client.update_item.return_value = {}

    repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time, max_attempts=2)
    assert mock_ddb_client.put_item.call_count == 1
    assert mock_ddb_client.update_item.call_count == 1


def test_first_request_put_error_fails_closed(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Test unexpected ClientError on put_item fails closed."""
    err = ClientError(
        {"Error": {"Code": "InternalServerError", "Message": "DynamoDB error"}},
        "PutItem",
    )
    mock_ddb_client.get_item.return_value = {}
    mock_ddb_client.put_item.side_effect = err

    with pytest.raises(ThrottledError):
        repo.check_and_consume_quota(user_sub="sub-abc")


def test_retries_exhausted_raises_throttled(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Test high contention exhausting attempts raises ThrottledError."""
    cond_exc = ClientError(
        {
            "Error": {
                "Code": "ConditionalCheckFailedException",
                "Message": "Conditional check failed",
            }
        },
        "UpdateItem",
    )
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": str(int(fixed_time.timestamp()))},
            "sec_count": {"N": "1"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "1"},
        }
    }
    mock_ddb_client.update_item.side_effect = cond_exc

    with pytest.raises(ThrottledError):
        repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time, max_attempts=2)


RESERVED_WORDS_USED_BY_TABLE = {"ttl", "day", "name", "status", "count", "timestamp"}


def test_update_expression_avoids_reserved_words(
    repo: DynamoQuotaRepository, mock_ddb_client: MagicMock
) -> None:
    """Regression: DynamoDB rejects bare reserved words such as ttl in expressions."""
    fixed_time = datetime(2026, 10, 28, 14, 0, 0, tzinfo=UTC)
    mock_ddb_client.get_item.return_value = {
        "Item": {
            "user_hash": {"S": "hash123"},
            "sec_epoch": {"N": str(int(fixed_time.timestamp()))},
            "sec_count": {"N": "1"},
            "day_str": {"S": "2026-10-28"},
            "day_count": {"N": "5"},
        }
    }
    mock_ddb_client.update_item.return_value = {}

    repo.check_and_consume_quota(user_sub="sub-abc", now=fixed_time)

    update_args = mock_ddb_client.update_item.call_args[1]
    names = update_args.get("ExpressionAttributeNames", {})
    assert names == {"#ttl": "ttl"}
    for key in ("UpdateExpression", "ConditionExpression"):
        bare_tokens = set(re.findall(r"(?<![#:\w])[A-Za-z_]\w*", update_args[key].lower()))
        assert not bare_tokens & RESERVED_WORDS_USED_BY_TABLE
