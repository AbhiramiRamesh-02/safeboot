"""Safebot FastAPI application server."""

from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from safebot.config import settings
from safebot.db.session import init_db
from safebot.api.routes_cases import router as cases_router
from safebot.api.routes_forensics import router as forensics_router
from safebot.api.routes_resilience import router as resilience_router
from safebot.api.routes_closed_loop import router as closed_loop_router
from safebot.api.routes_admin import router as admin_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB schema
    init_db()
    yield

app = FastAPI(
    title="Safebot Platform API",
    description="Autonomous agents that investigate digital crimes and break systems before attackers or users do.",
    version=settings.VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware for local frontend development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(cases_router, prefix="/api")
app.include_router(forensics_router, prefix="/api")
app.include_router(resilience_router, prefix="/api")
app.include_router(closed_loop_router, prefix="/api")
app.include_router(admin_router, prefix="/api")

# Static frontend assets
web_dir = Path(__file__).resolve().parent.parent.parent / "web"
web_dir.mkdir(parents=True, exist_ok=True)

app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

@app.get("/", include_in_schema=False)
def serve_index():
    index_file = web_dir / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {
        "status": "online",
        "system": "Safebot Platform",
        "version": settings.VERSION,
        "docs_url": "/docs"
    }

@app.get("/api/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "environment": settings.ENVIRONMENT,
        "llm_provider": settings.LLM_PROVIDER
    }

