import hashlib

def manifest_record(file, root):
    digest = hashlib.sha256(file.read_bytes()).hexdigest()
    return f"{file.relative_to(root)}:{digest}".encode() + bytes([10])
