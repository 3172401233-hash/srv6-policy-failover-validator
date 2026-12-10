"""Bounded in-memory collections with explicit entry and byte limits.

The byte accounting is a recursive process-memory estimate.  The collections
do not keep unbounded logs or caches: maps reject overflow, the path cache is
LRU-evicted, and the control-message queue supports backpressure or bounded
oldest-eviction.
"""

from __future__ import annotations

import dataclasses
import sys
from collections import OrderedDict, deque
from threading import RLock
from typing import Any, Deque, Dict, Iterator, Optional, Tuple

from .errors import ResourceLimitError
from .hashing import canonical_json


def record_bytes(value: Any) -> int:
    """Deterministic canonical wire/state size used by admission budgets."""

    try:
        return len(canonical_json(value).encode("utf-8"))
    except (TypeError, ValueError):
        return estimate_bytes(value)


def estimate_bytes(value: Any, seen: Optional[set[int]] = None) -> int:
    """Estimate the in-process size of a JSON/dataclass/graph value."""

    if seen is None:
        seen = set()
    marker = id(value)
    if marker in seen:
        return 0

    if isinstance(value, (str, bytes, bytearray)):
        return sys.getsizeof(value)
    if isinstance(value, bool):
        return sys.getsizeof(value)
    if isinstance(value, int):
        return sys.getsizeof(value)
    if isinstance(value, float):
        return sys.getsizeof(value)
    if value is None:
        return sys.getsizeof(value)

    seen.add(marker)
    total = sys.getsizeof(value)

    if dataclasses.is_dataclass(value):
        try:
            total += sys.getsizeof(getattr(value, "__dict__", {}))
        except TypeError:
            pass
        for field in dataclasses.fields(value):
            total += estimate_bytes(getattr(value, field.name), seen)
        return total

    if isinstance(value, dict):
        total += sys.getsizeof(value) - sys.getsizeof({})
        for key, item in value.items():
            total += estimate_bytes(key, seen) + estimate_bytes(item, seen)
        return total

    if isinstance(value, (list, tuple, set, frozenset)):
        total += sys.getsizeof(value) - sys.getsizeof(list())
        for item in value:
            total += estimate_bytes(item, seen)
        return total

    return max(total, sys.getsizeof(value))


@dataclasses.dataclass
class Usage:
    name: str
    max_items: int
    max_bytes: int
    items: int = 0
    bytes_used: int = 0
    peak_items: int = 0
    peak_bytes: int = 0
    rejected: int = 0
    evicted: int = 0

    def record(self, items: int, bytes_used: int) -> None:
        self.items = items
        self.bytes_used = bytes_used
        self.peak_items = max(self.peak_items, items)
        self.peak_bytes = max(self.peak_bytes, bytes_used)

    def as_dict(self) -> Dict[str, int]:
        return {
            "items": self.items,
            "peak_items": self.peak_items,
            "max_items": self.max_items,
            "bytes": self.bytes_used,
            "peak_bytes": self.peak_bytes,
            "max_bytes": self.max_bytes,
            "rejected": self.rejected,
            "evicted": self.evicted,
        }


class BoundedMap:
    """Hard-capacity key/value table used for bindings and policy state."""

    def __init__(self, name: str, max_items: int, max_bytes: int):
        if max_items <= 0 or max_bytes <= 0:
            raise ValueError("bounds must be positive")
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._data: Dict[Any, Any] = {}
        self._bytes = 0
        self._lock = RLock()
        self.usage = Usage(name, max_items, max_bytes)

    def _size(self, value: Any) -> int:
        return record_bytes(value)

    def put(self, key: Any, value: Any) -> None:
        with self._lock:
            old = self._data.get(key)
            old_size = self._size(old) if old is not None else 0
            new_size = self._size(value)
            projected_bytes = self._bytes - old_size + new_size
            projected_items = len(self._data) + (0 if key in self._data else 1)

            if key not in self._data and projected_items > self.max_items:
                self.usage.rejected += 1
                raise ResourceLimitError(
                    f"{self.name}: item cap {self.max_items} exceeded"
                )
            if projected_bytes > self.max_bytes:
                self.usage.rejected += 1
                raise ResourceLimitError(
                    f"{self.name}: byte cap {self.max_bytes} exceeded "
                    f"(requested {projected_bytes})"
                )

            self._data[key] = value
            self._bytes = projected_bytes
            self.usage.record(len(self._data), self._bytes)

    def get(self, key: Any, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def pop(self, key: Any, default: Any = None) -> Any:
        with self._lock:
            value = self._data.pop(key, None)
            if value is None:
                return default
            self._bytes -= self._size(value)
            self.usage.record(len(self._data), self._bytes)
            return value

    def keys(self) -> Iterator[Any]:
        with self._lock:
            return list(self._data.keys())

    def values(self) -> Iterator[Any]:
        with self._lock:
            return list(self._data.values())

    def items(self) -> Iterator[Tuple[Any, Any]]:
        with self._lock:
            return list(self._data.items())

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._bytes = 0
            self.usage.record(0, 0)

    def __contains__(self, key: Any) -> bool:
        with self._lock:
            return key in self._data

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def snapshot(self) -> Dict[str, Dict[str, int]]:
        return {self.name: self.usage.as_dict()}


class BoundedCache(BoundedMap):
    """LRU cache with both entry and byte hard limits."""

    def __init__(self, name: str, max_items: int, max_bytes: int):
        super().__init__(name, max_items, max_bytes)
        self._data = OrderedDict()  # type: ignore[assignment]

    def put(self, key: Any, value: Any) -> None:  # type: ignore[override]
        with self._lock:
            if key in self._data:
                old = self._data.pop(key)
                self._bytes -= self._size(old)

            new_size = self._size(value)
            while self._data and (
                len(self._data) >= self.max_items
                or self._bytes + new_size > self.max_bytes
            ):
                _, old_value = self._data.popitem(last=False)
                self._bytes -= self._size(old_value)
                self.usage.evicted += 1

            if len(self._data) >= self.max_items or self._bytes + new_size > self.max_bytes:
                self.usage.rejected += 1
                raise ResourceLimitError(
                    f"{self.name}: entry cannot fit within hard memory bounds"
                )

            self._data[key] = value
            self._bytes += new_size
            self.usage.record(len(self._data), self._bytes)

    def get(self, key: Any, default: Any = None) -> Any:  # type: ignore[override]
        with self._lock:
            if key not in self._data:
                return default
            self._data.move_to_end(key)
            return self._data[key]


class BoundedQueue:
    """Bounded FIFO for control messages or audit events."""

    def __init__(
        self,
        name: str,
        max_items: int,
        max_bytes: int,
        overflow: str = "reject",
    ):
        if overflow not in ("reject", "drop_oldest"):
            raise ValueError("overflow must be 'reject' or 'drop_oldest'")
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self.overflow = overflow
        self._queue: Deque[Any] = deque()
        self._bytes = 0
        self._lock = RLock()
        self.usage = Usage(name, max_items, max_bytes)

    def push(self, item: Any) -> bool:
        with self._lock:
            size = record_bytes(item)
            if self.overflow == "reject":
                if len(self._queue) >= self.max_items or self._bytes + size > self.max_bytes:
                    self.usage.rejected += 1
                    self.usage.record(len(self._queue), self._bytes)
                    raise ResourceLimitError(
                        f"{self.name}: control-message queue cap exceeded"
                    )
            else:
                while self._queue and (
                    len(self._queue) >= self.max_items
                    or self._bytes + size > self.max_bytes
                ):
                    old = self._queue.popleft()
                    self._bytes -= estimate_bytes(old)
                    self.usage.evicted += 1

                if size > self.max_bytes:
                    self.usage.rejected += 1
                    raise ResourceLimitError(
                        f"{self.name}: single message exceeds byte cap"
                    )

            self._queue.append(item)
            self._bytes += size
            self.usage.record(len(self._queue), self._bytes)
            return True

    def pop(self) -> Any:
        with self._lock:
            if not self._queue:
                raise IndexError(f"{self.name} is empty")
            item = self._queue.popleft()
            self._bytes -= record_bytes(item)
            self.usage.record(len(self._queue), self._bytes)
            return item

    def peek(self) -> Optional[Any]:
        with self._lock:
            return self._queue[0] if self._queue else None

    def __len__(self) -> int:
        with self._lock:
            return len(self._queue)

    def snapshot(self) -> Dict[str, Dict[str, int]]:
        return {self.name: self.usage.as_dict()}


class ResourceManager:
    """The four independently capped state classes required by the task."""

    def __init__(self, limits: "ResourceLimits"):
        self.limits = limits
        self.control_messages = BoundedQueue(
            "control_messages",
            limits.control_message_items,
            limits.control_message_bytes,
            overflow="reject",
        )
        self.path_cache = BoundedCache(
            "path_cache", limits.path_cache_items, limits.path_cache_bytes
        )
        self.pending_bindings = BoundedMap(
            "pending_bindings",
            limits.pending_binding_items,
            limits.pending_binding_bytes,
        )
        self.policy_state = BoundedMap(
            "policy_state", limits.policy_state_items, limits.policy_state_bytes
        )

    def snapshot(self) -> Dict[str, Dict[str, int]]:
        result = {}
        result.update(self.control_messages.snapshot())
        result.update(self.path_cache.snapshot())
        result.update(self.pending_bindings.snapshot())
        result.update(self.policy_state.snapshot())
        return result

    def max_peaks(self) -> Dict[str, int]:
        return {
            "control_messages_peak_bytes": self.control_messages.usage.peak_bytes,
            "path_cache_peak_bytes": self.path_cache.usage.peak_bytes,
            "pending_bindings_peak_bytes": self.pending_bindings.usage.peak_bytes,
            "policy_state_peak_bytes": self.policy_state.usage.peak_bytes,
        }
