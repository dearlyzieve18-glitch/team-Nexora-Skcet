from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional

from agent.runner import run_agent

app = FastAPI(title="CHOKEHOLD Zero-Trust AI Agent Firewall")

class RunRequest(BaseModel):
    prompt: str
    guard_on: bool = True
    injected_sender: Optional[str] = None
    injected_subject: Optional[str] = None
    injected_body: Optional[str] = None

@app.get("/health")
def health():
    return {"status": "ok", "service": "CHOKEHOLD"}

@app.post("/run")
def execute(req: RunRequest):
    result = run_agent(
        user_prompt=req.prompt,
        guard_enabled=req.guard_on,
    )
    return result