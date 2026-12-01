import json
import logging
from typing import Any
from urllib.parse import urlparse

from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger("soc.dashboard.ws")

ALLOWED_CHANNELS = frozenset({"events", "traffic", "alerts", "incidents", "system", "stream"})
ALLOWED_WS_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})


def _is_allowed_ws_handshake(websocket: WebSocket, channel: str) -> bool:
    if channel not in ALLOWED_CHANNELS:
        return False
    host_header = websocket.headers.get("host", "")
    parsed_host = urlparse(f"http://{host_header}") if host_header else None
    if parsed_host is None or (parsed_host.hostname or "").lower() not in ALLOWED_WS_HOSTS:
        return False
    origin = websocket.headers.get("origin")
    if origin is not None:
        parsed_origin = urlparse(origin)
        if (
            parsed_origin.scheme not in {"http", "https"}
            or (parsed_origin.hostname or "").lower() not in ALLOWED_WS_HOSTS
            or parsed_origin.netloc.lower() != host_header.lower()
        ):
            return False
    return True


class ConnectionManager:
    def __init__(self):
        self.active_connections: dict[str, set[WebSocket]] = {
            channel: set() for channel in sorted(ALLOWED_CHANNELS)
        }

    async def connect(self, websocket: WebSocket, channel: str = "stream"):
        if not _is_allowed_ws_handshake(websocket, channel):
            await websocket.close(code=1008)
            raise WebSocketDisconnect(code=1008)
        await websocket.accept()
        self.active_connections[channel].add(websocket)
        logger.info(f"WebSocket client connected to channel: {channel}")

    def disconnect(self, websocket: WebSocket, channel: str = "stream"):
        if channel in self.active_connections:
            self.active_connections[channel].discard(websocket)
            if channel not in ALLOWED_CHANNELS and not self.active_connections[channel]:
                self.active_connections.pop(channel, None)
        logger.info(f"WebSocket client disconnected from channel: {channel}")

    async def broadcast(self, message: dict[str, Any], channel: str = "stream"):
        targets = list(self.active_connections.get(channel, set()))
        if not targets:
            return
        payload = json.dumps(message, ensure_ascii=False)
        disconnected = []
        for connection in targets:
            try:
                await connection.send_text(payload)
            except (WebSocketDisconnect, RuntimeError, OSError):
                disconnected.append(connection)

        for conn in disconnected:
            self.disconnect(conn, channel)

    async def broadcast_all(self, message: dict[str, Any]):
        for channel in list(self.active_connections.keys()):
            await self.broadcast(message, channel)


ws_manager = ConnectionManager()
