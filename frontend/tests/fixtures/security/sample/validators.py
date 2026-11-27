import jwt

def weak_decode(token):
    return jwt.decode(token, runtime_key, algorithms=["HS256"], options={"verify_signature": False, "verify_exp": False})
