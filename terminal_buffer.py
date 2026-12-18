"""Bounded human-only byte stream, independent of model-visible job output.

The SSH reader appends one packet at a time, so appending must not copy the whole window: a single
1 MiB buffer copied per packet turned 20 MB of output into 2.7 s of work on the reader thread.
Chunks are kept in a deque and trimmed from the front, which costs one O(1) popleft instead.
"""
import threading
from collections import deque


class TerminalBuffer:
    def __init__(self, limit=1048576):
        self.lock = threading.Lock()
        self.limit = limit
        self.chunks = deque()
        self.size = 0
        self.end = 0

    def append(self, data):
        with self.lock:
            chunk = bytes(data)
            if not chunk:
                return
            self.chunks.append(chunk)
            self.size += len(chunk)
            self.end += len(chunk)
            # Trim to exactly the window: drop whole chunks, then the head of the boundary chunk.
            while self.size > self.limit:
                excess = self.size - self.limit
                head = self.chunks[0]
                if excess >= len(head):
                    self.size -= len(self.chunks.popleft())
                else:
                    self.chunks[0] = head[excess:]
                    self.size -= excess

    def since(self, cursor):
        with self.lock:
            start = self.end - self.size
            reset = cursor < start or cursor > self.end
            if reset:
                return self.end, b''.join(self.chunks), True
            remaining = cursor - start
            parts = []
            for chunk in self.chunks:
                if remaining >= len(chunk):
                    remaining -= len(chunk)
                    continue
                parts.append(chunk[remaining:])
                remaining = 0
            return self.end, b''.join(parts), False
