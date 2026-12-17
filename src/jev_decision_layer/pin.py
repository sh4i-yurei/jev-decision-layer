"""The one pinned TypeSafe model and its wire constants."""

from decimal import Decimal

MODEL = "jev-1.14.0"
ENDPOINT = "https://api.typesafe.ai/v1/systemone"
INPUT_USD_PER_TOKEN = Decimal("0.000000042")
REQUEST_ID_HEADER = "x-typesafe-request-id"
