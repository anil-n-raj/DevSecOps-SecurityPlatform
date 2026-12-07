import hashlib

def generate_fingerprint(
    rule_id,
    file_path,
    line_number,
    code_snippet
):

    raw = f"{rule_id}|{file_path}|{line_number}|{code_snippet}"

    return hashlib.sha256(raw.encode()).hexdigest()

