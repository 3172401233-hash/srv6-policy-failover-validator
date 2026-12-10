import unittest

from srv6_generation_validator.bounded import BoundedCache, BoundedMap, BoundedQueue, ResourceManager
from srv6_generation_validator.errors import ResourceLimitError
from srv6_generation_validator.model import ResourceLimits


class BoundedMapTests(unittest.TestCase):
    def test_entry_cap_is_enforced(self):
        table = BoundedMap("policy", max_items=2, max_bytes=10_000)
        table.put("a", {"value": 1})
        table.put("b", {"value": 2})
        with self.assertRaises(ResourceLimitError):
            table.put("c", {"value": 3})
        self.assertEqual(len(table), 2)
        self.assertEqual(table.usage.rejected, 1)
        self.assertLessEqual(table.usage.peak_items, 2)

    def test_byte_cap_is_enforced_with_canonical_bytes(self):
        table = BoundedMap("pending", max_items=10, max_bytes=16)
        with self.assertRaises(ResourceLimitError):
            table.put("large", "0123456789abcdef")
        self.assertEqual(len(table), 0)
        self.assertEqual(table.usage.rejected, 1)

    def test_overwrite_accounts_current_size(self):
        table = BoundedMap("state", max_items=1, max_bytes=10_000)
        table.put("key", "short")
        table.put("key", "a much longer replacement value")
        self.assertEqual(table.get("key"), "a much longer replacement value")
        self.assertEqual(len(table), 1)
        self.assertLessEqual(table.usage.peak_bytes, table.max_bytes)


class BoundedCacheTests(unittest.TestCase):
    def test_lru_eviction_keeps_hard_entry_cap(self):
        cache = BoundedCache("path-cache", max_items=2, max_bytes=10_000)
        cache.put("a", "one")
        cache.put("b", "two")
        self.assertEqual(cache.get("a"), "one")
        cache.put("c", "three")
        self.assertNotIn("b", cache)
        self.assertIn("a", cache)
        self.assertIn("c", cache)
        self.assertGreaterEqual(cache.usage.evicted, 1)
        self.assertLessEqual(len(cache), 2)


class BoundedQueueTests(unittest.TestCase):
    def test_reject_overflow_and_count(self):
        queue = BoundedQueue("messages", max_items=2, max_bytes=10_000)
        queue.push("m1")
        queue.push("m2")
        with self.assertRaises(ResourceLimitError):
            queue.push("m3")
        self.assertEqual(len(queue), 2)
        self.assertEqual(queue.usage.rejected, 1)
        self.assertEqual(queue.pop(), "m1")
        self.assertEqual(len(queue), 1)

    def test_drop_oldest_keeps_bounded(self):
        queue = BoundedQueue(
            "audit", max_items=2, max_bytes=10_000, overflow="drop_oldest"
        )
        queue.push("m1")
        queue.push("m2")
        queue.push("m3")
        self.assertEqual(list(queue._queue), ["m2", "m3"])  # noqa: SLF001
        self.assertGreaterEqual(queue.usage.evicted, 1)


class ResourceManagerTests(unittest.TestCase):
    def test_four_required_state_classes_have_independent_caps(self):
        limits = ResourceLimits(
            control_message_items=1,
            control_message_bytes=10_000,
            path_cache_items=1,
            path_cache_bytes=10_000,
            pending_binding_items=1,
            pending_binding_bytes=10_000,
            policy_state_items=1,
            policy_state_bytes=10_000,
        )
        manager = ResourceManager(limits)
        manager.control_messages.push("message")
        manager.path_cache.put("path", "signature")
        manager.pending_bindings.put("binding", {"id": "b1"})
        manager.policy_state.put("policy", {"id": "p1"})

        with self.assertRaises(ResourceLimitError):
            manager.control_messages.push("second")
        manager.path_cache.put("other", "signature2")
        self.assertEqual(len(manager.path_cache), 1)
        self.assertGreaterEqual(manager.path_cache.usage.evicted, 1)
        with self.assertRaises(ResourceLimitError):
            manager.pending_bindings.put("binding2", {"id": "b2"})
        with self.assertRaises(ResourceLimitError):
            manager.policy_state.put("policy2", {"id": "p2"})

        snapshot = manager.snapshot()
        self.assertEqual(set(snapshot), {
            "control_messages",
            "path_cache",
            "pending_bindings",
            "policy_state",
        })
        for usage in snapshot.values():
            self.assertLessEqual(usage["peak_items"], usage["max_items"])
            self.assertLessEqual(usage["peak_bytes"], usage["max_bytes"])


if __name__ == "__main__":
    unittest.main()
