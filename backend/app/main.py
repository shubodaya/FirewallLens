from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import init_db
from app.routers import audits, health


app = FastAPI(
    title="FirewallLens API",
    description="Firewall rule risk analysis, duplicate detection, shadowing checks, and audit reporting.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(audits.router, prefix="/api/audits", tags=["audits"])


@app.on_event("startup")
def on_startup() -> None:
    init_db()
