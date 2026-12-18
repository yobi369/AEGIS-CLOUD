"""Bound inbound HTTP request bodies before application parsing."""

from starlette.responses import JSONResponse

MAX_REQUEST_BODY_BYTES = 1_048_576


class RequestBodyLimitMiddleware:
    """Buffer at most a fixed request-body budget before passing it downstream.

    Content-Length is checked as an early rejection optimization. The streaming
    receive loop remains authoritative for chunked requests and clients that omit
    or misstate Content-Length.
    """

    def __init__(self, app, max_bytes: int = MAX_REQUEST_BODY_BYTES):
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        lengths = [
            value for name, value in scope.get("headers", []) if name.lower() == b"content-length"
        ]
        if lengths:
            if len(set(lengths)) != 1:
                await self._reject(scope, receive, send, 400, "Invalid Content-Length")
                return
            try:
                declared_length = int(lengths[0])
            except (TypeError, ValueError):
                await self._reject(scope, receive, send, 400, "Invalid Content-Length")
                return
            if declared_length < 0:
                await self._reject(scope, receive, send, 400, "Invalid Content-Length")
                return
            if declared_length > self.max_bytes:
                await self._reject(scope, receive, send, 413, "Request body too large")
                return

        chunks: list[bytes] = []
        received = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            received += len(chunk)
            if received > self.max_bytes:
                await self._reject(scope, receive, send, 413, "Request body too large")
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(scope, receive, send, status_code: int, detail: str):
        response = JSONResponse(status_code=status_code, content={"detail": detail})
        await response(scope, receive, send)
