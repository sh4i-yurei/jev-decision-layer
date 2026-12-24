"""The one pinned TypeSafe model and its wire constants."""

from decimal import Decimal

MODEL = "jev-1.14.0"
ENDPOINT = "https://api.typesafe.ai/v1/systemone"
INPUT_USD_PER_TOKEN = Decimal("0.000000042")
REQUEST_ID_HEADER = "x-typesafe-request-id"
BETTERLEAKS_URL = "https://github.com/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_linux_x64.tar.gz"
BETTERLEAKS_TARBALL_SHA256 = (
    "08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac"
)
BETTERLEAKS_SHA256 = "180e4c18aa5f556b4b8e25c900840370bced8b6775105de9b84b20ef7f96b171"
