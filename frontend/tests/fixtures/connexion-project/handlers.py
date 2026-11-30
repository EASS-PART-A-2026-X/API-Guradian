from flask import request
import os


def read(item_id):
    return os.system(request.args["command"])
