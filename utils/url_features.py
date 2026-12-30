
from urllib.parse import urlparse


def extract_features(url):

    parsed_url = urlparse(url)

    features = [
        len(url),
        url.count("."),
        1 if parsed_url.scheme.lower() == "https" else 0
    ]

    return features
