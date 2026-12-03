import hashlib
import ssl

def hash_payload(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()

def get_tls_context():
    return ssl.create_default_context()
