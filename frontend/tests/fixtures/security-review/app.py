"""Static test input. Never execute."""
from fastapi import FastAPI
from service import run_command
app = FastAPI()

@app.get('/run')
def run(command: str):
    return run_command(command)
