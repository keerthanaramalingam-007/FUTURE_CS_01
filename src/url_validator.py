
from urllib.parse import urlparse


def validate_url(url):

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    if not parsed.hostname:
        raise ValueError("Invalid website address.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")

    return url


if __name__ == "__main__":

    test_url = "https://example.com"

    try:
        result = validate_url(test_url)
        print("Valid URL:", result)

    except ValueError as error:
        print("Invalid URL:", error)
