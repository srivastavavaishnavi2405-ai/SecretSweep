from app.api import github
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.scan import router as scan_router
from app.api.history import router as history_router

from app.db.database import engine, Base
from app.db import models

Base.metadata.create_all(bind=engine)
print("DATABASE INITIALIZED")

app = FastAPI(
    title="SecretSweep",
    description="Repository Secret Detection and Risk Analysis Platform",
    version="1.0.0"
)
print("STARTING FASTAPI")

app.include_router(
    scan_router,
    prefix="/api",
    tags=["Repository Scanner"]
)

app.include_router(
    history_router,
    prefix="/api",
    tags=["Scan History"]
)
app.include_router(github.router)
@app.get("/health")
def health_check():
    print("HEALTH ENDPOINT HIT")
    return {"status": "healthy"}



app.mount(
    "/",
    StaticFiles(directory="static", html=True),
    name="static"
)
