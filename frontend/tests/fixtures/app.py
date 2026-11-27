from fastapi import Depends, FastAPI
from fastapi.security import HTTPBearer
from flask import Flask
from flask_login import login_required
from .auth import get_current_user

app = FastAPI()
bearer = HTTPBearer()


@app.get("/public")
def public():
    return {"message": "Hello"}


@app.post("/private")
def private(token=Depends(bearer)):
    return {"message": "Private"}


@app.get("/cross-file")
def cross_file(user=Depends(get_current_user)):
    return user


flask_app = Flask(__name__)


@flask_app.get("/account")
@login_required
def account():
    return "Account"
