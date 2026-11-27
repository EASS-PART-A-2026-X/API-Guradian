"""Static-analysis fixture only; never launch this application."""

import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.get("/run")
def run(command: str):
    return subprocess.run(command, shell=True)
