"""An application with a mounted sub-application and a WebSocket route."""

from fastapi import FastAPI, WebSocket
from starlette.responses import PlainTextResponse
from starlette.routing import Route

sub = FastAPI(title="Sub API")


@sub.get("/ping")
def ping() -> dict[str, str]:
    return {"ping": "pong"}


async def metrics(request):  # type: ignore[no-untyped-def]
    return PlainTextResponse("ok")


app = FastAPI(title="Parent API", routes=[Route("/metrics", metrics)])
app.mount("/v2", sub)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()


@app.get("/health", operation_id="health", description="Liveness probe.")
def health() -> dict[str, str]:
    return {"status": "ok"}
