"""DynamoDB quota and rate limit adapter.

Enforces:
1. At most ``burst_limit`` requests in any one second per user.
2. At most ``daily_quota`` requests per UTC day per user.
3. User hash partition key = SHA-256(sub).
4. Fails closed (raises ThrottledError) if DynamoDB is unreachable.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import ClientError  # type: ignore[import-untyped]

from nl_api.domain.errors import ThrottledError

logger = logging.getLogger(__name__)

# Counter items expire two days after their last update.
TTL_SECONDS: int = 172800


class DynamoQuotaRepository:
    """Atomic rate limiter and quota repository backed by DynamoDB."""

    def __init__(
        self,
        table_name: str,
        dynamodb_client: Any,
        burst_limit: int,
        daily_quota: int,
    ) -> None:
        self._table_name = table_name
        self._ddb = dynamodb_client
        self._burst_limit = burst_limit
        self._daily_quota = daily_quota

    @staticmethod
    def hash_sub(user_sub: str) -> str:
        """Compute pseudonymous SHA-256 hash of Cognito user sub."""
        if not user_sub or not user_sub.strip():
            raise ThrottledError()
        return hashlib.sha256(user_sub.strip().encode("utf-8")).hexdigest()

    def check_and_consume_quota(
        self,
        user_sub: str,
        now: datetime | None = None,
        max_attempts: int = 3,
    ) -> None:
        """Verify rate limits and consume one request quota atomically.

        Args:
            user_sub: Cognito user 'sub' identifier.
            now: Optional explicit timestamp (for testing).
            max_attempts: Max optimistic locking retry attempts on concurrent updates.

        Raises:
            ThrottledError: If rate limit, daily quota is exceeded, or table is unreachable.
        """
        user_hash = self.hash_sub(user_sub)
        current_time = now or datetime.now(UTC)
        current_sec = int(current_time.timestamp())
        current_day = current_time.strftime("%Y-%m-%d")
        ttl_epoch = current_sec + TTL_SECONDS

        for _attempt in range(max_attempts):
            try:
                response = self._ddb.get_item(
                    TableName=self._table_name,
                    Key={"user_hash": {"S": user_hash}},
                    ConsistentRead=True,
                )
                item = response.get("Item")

                if not item:
                    # First request for this user
                    try:
                        self._ddb.put_item(
                            TableName=self._table_name,
                            Item={
                                "user_hash": {"S": user_hash},
                                "sec_epoch": {"N": str(current_sec)},
                                "sec_count": {"N": "1"},
                                "day_str": {"S": current_day},
                                "day_count": {"N": "1"},
                                "ttl": {"N": str(ttl_epoch)},
                            },
                            ConditionExpression="attribute_not_exists(user_hash)",
                        )
                        return
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                            # Race condition with another concurrent first request
                            continue
                        logger.error(
                            "Failed to initialize quota for user_hash %s: %s",
                            user_hash,
                            exc.response["Error"]["Code"],
                        )
                        raise ThrottledError() from exc

                # Parse existing counters
                last_sec = int(item["sec_epoch"]["N"])
                last_sec_count = int(item["sec_count"]["N"])
                last_day = item["day_str"]["S"]
                last_day_count = int(item["day_count"]["N"])

                # Check daily quota
                if last_day == current_day:
                    if last_day_count >= self._daily_quota:
                        logger.info(
                            "Daily quota exceeded for user_hash %s (%d/%d)",
                            user_hash,
                            last_day_count,
                            self._daily_quota,
                        )
                        raise ThrottledError()
                    new_day_count = last_day_count + 1
                else:
                    new_day_count = 1

                # Check per-second burst limit
                if last_sec == current_sec:
                    if last_sec_count >= self._burst_limit:
                        logger.info(
                            "Rate limit exceeded for user_hash %s (%d/%d)",
                            user_hash,
                            last_sec_count,
                            self._burst_limit,
                        )
                        raise ThrottledError()
                    new_sec_count = last_sec_count + 1
                else:
                    new_sec_count = 1

                # Execute conditional update
                update_expr = (
                    "SET sec_epoch = :sec, sec_count = :sc, "
                    "day_str = :day, day_count = :dc, #ttl = :ttl"
                )
                cond_expr = (
                    "sec_epoch = :old_sec AND sec_count = :old_sc AND "
                    "day_str = :old_day AND day_count = :old_dc"
                )
                try:
                    self._ddb.update_item(
                        TableName=self._table_name,
                        Key={"user_hash": {"S": user_hash}},
                        UpdateExpression=update_expr,
                        ConditionExpression=cond_expr,
                        ExpressionAttributeNames={"#ttl": "ttl"},
                        ExpressionAttributeValues={
                            ":sec": {"N": str(current_sec)},
                            ":sc": {"N": str(new_sec_count)},
                            ":day": {"S": current_day},
                            ":dc": {"N": str(new_day_count)},
                            ":ttl": {"N": str(ttl_epoch)},
                            ":old_sec": {"N": str(last_sec)},
                            ":old_sc": {"N": str(last_sec_count)},
                            ":old_day": {"S": last_day},
                            ":old_dc": {"N": str(last_day_count)},
                        },
                    )
                    return
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                        # Concurrent request modified the counters, retry
                        continue
                    logger.error(
                        "Failed to update quota for user_hash %s: %s",
                        user_hash,
                        exc.response["Error"]["Code"],
                    )
                    raise ThrottledError() from exc

            except ThrottledError:
                raise  # taxonomy error: keep it from being re-wrapped by the broad handler below
            except Exception as exc:
                code = (
                    exc.response["Error"]["Code"]
                    if isinstance(exc, ClientError)
                    else type(exc).__name__
                )
                logger.error("Unexpected error accessing quota table: %s", code)
                raise ThrottledError() from exc

        # If retries exhausted due to high contention
        raise ThrottledError()
