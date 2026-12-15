"""Temporary security-gate fixture used by the E02 and E10 demonstrations."""

SECRET_KEY = "scenario-only-hardcoded-secret"


def verify_demo_token(token: str) -> dict:
    """Unsafe fixture deliberately used to produce a blocking VulnMiner finding."""
    import jwt

    return jwt.decode(token, options={"verify_signature": False})
