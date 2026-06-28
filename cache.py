import time, threading

class TTLCache:
    """Simple thread-safe in-memory cache with time-to-live."""
    def __init__(self, ttl_seconds=3600):
        self.ttl = ttl_seconds
        self._store = {}
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            value, expires = entry
            if time.time() > expires:
                del self._store[key]   # expired
                return None
            return value

    def set(self, key, value):
        with self._lock:
            self._store[key] = (value, time.time() + self.ttl)

    def stats(self):
        with self._lock:
            return {"entries": len(self._store), "ttl_seconds": self.ttl}
