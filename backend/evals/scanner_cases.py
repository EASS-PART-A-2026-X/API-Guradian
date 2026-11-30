"""Small, explicit scanner ground truth; samples are parsed, never executed."""

import json


def cases():
    flask = "from flask import Flask, request\napp=Flask(__name__)\n"
    fastapi = "from fastapi import FastAPI\napp=FastAPI()\n"
    samples = [
        (
            "flask-jwt-disabled",
            "Flask",
            "auth.jwt-verify_signature-disabled",
            True,
            "import jwt\n@app.get('/me')\ndef me():\n return jwt.decode(request.headers['Authorization'], options={'verify_signature':False})\n",
        ),
        (
            "flask-jwt-verified",
            "Flask",
            "auth.jwt-verify_signature-disabled",
            False,
            "import jwt, os\n@app.get('/me')\ndef me():\n return jwt.decode(request.headers['Authorization'], os.environ['JWT_KEY'], algorithms=['HS256'])\n",
        ),
        (
            "flask-raw-sql",
            "Flask",
            "code.sql-input",
            True,
            "import sqlite3\n@app.get('/users/<user_id>')\ndef read(user_id):\n db=sqlite3.connect(':memory:')\n return db.execute('SELECT * FROM users WHERE id='+user_id)\n",
        ),
        (
            "flask-bound-sql",
            "Flask",
            "code.sql-input",
            False,
            "import sqlite3\n@app.get('/users/<user_id>')\ndef read(user_id):\n db=sqlite3.connect(':memory:')\n return db.execute('SELECT * FROM users WHERE id=?',(user_id,))\n",
        ),
        (
            "flask-shell",
            "Flask",
            "code.shell-input",
            True,
            "import os\n@app.get('/run')\ndef run():\n return os.system(request.args['command'])\n",
        ),
        (
            "flask-fixed-argv",
            "Flask",
            "code.shell-input",
            False,
            "import subprocess\n@app.get('/run')\ndef run():\n return subprocess.run(['/usr/bin/printf','%s',request.args['text']],shell=False)\n",
        ),
        (
            "fastapi-pickle",
            "FastAPI",
            "code.deserialize-input",
            True,
            "import pickle\n@app.post('/decode')\ndef decode(body: bytes):\n return pickle.loads(body)\n",
        ),
        (
            "fastapi-json",
            "FastAPI",
            "code.deserialize-input",
            False,
            "import json\n@app.post('/decode')\ndef decode(body: str):\n return json.loads(body)\n",
        ),
        (
            "fastapi-unsafe-yaml",
            "FastAPI",
            "code.yaml-input",
            True,
            "import yaml\n@app.post('/decode')\ndef decode(body: str):\n return yaml.load(body,Loader=yaml.UnsafeLoader)\n",
        ),
        (
            "fastapi-safe-yaml",
            "FastAPI",
            "code.yaml-input",
            False,
            "import yaml\n@app.post('/decode')\ndef decode(body: str):\n return yaml.safe_load(body)\n",
        ),
    ]
    for name, framework, rule, expected, code in samples:
        yield {
            "name": name,
            "files": {
                "sample/app.py": (flask if framework == "Flask" else fastapi) + code
            },
            "rule": rule,
            "expected_issue": expected,
            "expected_routes": 1,
        }
    for unsafe in (True, False):
        query = (
            "'SELECT * FROM items WHERE id='+item_id"
            if unsafe
            else "'SELECT * FROM items WHERE id=?', (item_id,)"
        )
        yield {
            "name": f"django-{'raw' if unsafe else 'bound'}-sql",
            "files": {
                "sample/urls.py": "from django.urls import path\nfrom .views import read\nurlpatterns=[path('items/<int:item_id>/',read)]\n",
                "sample/views.py": f"import sqlite3\ndef read(request,item_id):\n db=sqlite3.connect(':memory:')\n return db.execute({query})\n",
            },
            "rule": "code.sql-input",
            "expected_issue": unsafe,
            "expected_routes": 1,
        }
        document = {
            "openapi": "3.0.0",
            "info": {"title": "Fixture", "version": "1"},
            "paths": {
                "/items/{item_id}": {
                    "get": {
                        "operationId": "handlers.read",
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
        sql = (
            "text('SELECT * FROM items WHERE id='+item_id)"
            if unsafe
            else "text('SELECT * FROM items WHERE id=:id'), {'id':item_id}"
        )
        yield {
            "name": f"connexion-static-helper-{'raw' if unsafe else 'bound'}-sql",
            "files": {
                "sample/config.py": "import connexion\nfrom flask_sqlalchemy import SQLAlchemy\napp=connexion.App(__name__,specification_dir='specs')\ndb=SQLAlchemy(app.app)\napp.add_api('api.json')\n",
                "sample/handlers.py": "from models import Item\ndef read(item_id):\n return Item.read(item_id)\n",
                "sample/models.py": f"from config import db\nfrom sqlalchemy import text\nclass Item:\n @staticmethod\n def read(item_id):\n  return db.session.execute({sql})\n",
                "sample/specs/api.json": json.dumps(document),
            },
            "rule": "code.sql-input",
            "expected_issue": unsafe,
            "expected_routes": 1,
        }
