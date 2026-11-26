"""Streaming ASGI request-body limits for the public API boundary."""

_INVALID_LENGTH_BODY = b'{"detail":"Invalid Content-Length header"}'
_TOO_LARGE_BODY = b'{"detail":"Request body exceeds the configured limit"}'


async def _send_json(send, *, status_code: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576


class RequestBodyLimitMiddleware:
    """Reject oversized HTTP request bodies before application parsing.

    Both declared Content-Length and streamed body chunks are checked. The
    middleware does not buffer request bodies and applies only to HTTP scopes.
    """

    def __init__(self, app, *, max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES):
        if type(max_body_bytes) is not int or not 1 <= max_body_bytes <= 10_485_760:
            raise ValueError("max_body_bytes must be between 1 and 10485760")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_lengths = [
            value for name, value in scope.get("headers", []) if name.lower() == b"content-length"
        ]
        if len(content_lengths) > 1:
            response = starlette.responses.starlette.responses.starlette_responses.JSONResponse(
                {"detail": "Invalid Content-Length header"}, status_code=400
            )
            await response(scope, receive, send)
            return
        if content_lengths:
            try:
                declared_length = int(content_lengths[0])
            except (TypeError, ValueError):
                await _send_json(send, status_code=400, body=_INVALID_LENGTH_BODY)
                return
            if declared_length < 0:
                response = starlette.responses.JSONResponse(
                    {"detail": "Invalid Content-Length header"}, status_code=400
                )
                await response(scope, receive, send)
                return
            if declared_length > self.max_body_bytes:
                await _send_json(send, status_code=413, body=_TOO_LARGE_BODY)
                return

        received_bytes = 0
        response_started = False

        async def tracked_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def limited_receive():
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_body_bytes:
                    raise _RequestBodyTooLarge
            return message

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _RequestBodyTooLarge:
            if response_started:
                raise RuntimeError(
                    "request body exceeded limit after response headers were sent"
                ) from None
            await _send_json(
                tracked_send, status_code=413, body=_TOO_LARGE_BODY
            )


class _RequestBodyTooLarge(Exception):
    """Internal control-flow signal raised when streamed body exceeds the limit."""
