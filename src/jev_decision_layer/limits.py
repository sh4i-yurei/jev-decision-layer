"""What all requests share on the way to TypeSafe: the places in flight and the day's spend.

No I/O of its own: it is given the function that reads what has been spent.
"""

import asyncio
import sys
from contextlib import asynccontextmanager
from datetime import timezone
from decimal import Decimal

from . import pin


# A spend read that takes longer than this is treated as failed.
READ_LIMIT = 5


class OverCap(Exception):
    """This attempt could take the day's spend past the cap."""


class SpendUnread(Exception):
    """What has been spent today couldn't be read, so nothing may be sent."""


class OutOfTime(Exception):
    """The request's deadline came before it was let through."""


class Limits:
    """The server's one set of places and its one view of the day's spend.

    Beside what the log holds, two sums count against the cap: the estimates set aside
    for requests under way, and the estimates of attempts whose cost nobody named. The
    second is kept by the UTC day and is lost at a restart.
    """

    def __init__(self, in_flight: int | None, cap: Decimal, read_spend, clock):
        self.places = None if in_flight is None else asyncio.Semaphore(in_flight)
        self.cap = cap
        self.read_spend = read_spend
        self.clock = clock
        self.reserved: dict[Claim, Decimal] = {}
        self._unsettled = Decimal(0)
        self._unsettled_day = None
        self._reached_day = None

    def claim(self, body: str) -> "Claim":
        return Claim(self, body)

    def _today(self):
        return self.clock().astimezone(timezone.utc).date()

    def unsettled(self) -> Decimal:
        return self._unsettled if self._unsettled_day == self._today() else Decimal(0)

    def count(self, cost: Decimal) -> None:
        """Count a cost against today that the log doesn't hold."""
        self._unsettled = self.unsettled() + cost
        self._unsettled_day = self._today()

    def report(self) -> str:
        return "cap reached" if self._reached_day == self._today() else "ok"

    async def admit(self, claim: "Claim") -> None:
        """Set the claim's estimate aside, then check that the day can still take it."""
        # Reserved before the sum, with no wait between, so that of two requests at
        # once the later one sees the earlier and no lock is needed.
        self.reserved[claim] = claim.estimate
        pending = sum(self.reserved.values()) + self.unsettled()
        try:
            async with asyncio.timeout(READ_LIMIT):
                spent = await self.read_spend()
        except Exception as exc:
            print(f"jev: spend read failed: {type(exc).__name__}", file=sys.stderr)
            raise SpendUnread from None
        if spent + pending > self.cap:
            self._reached_day = self._today()
            raise OverCap
        self._reached_day = None


class Claim:
    """One request's share: at most one reservation, however often it is sent."""

    def __init__(self, limits: Limits, body: str):
        self.limits = limits
        # A token is at least one byte of text, so the bytes are an upper bound.
        self.estimate = len(body.encode("utf-8")) * pin.INPUT_USD_PER_TOKEN

    @asynccontextmanager
    async def turn(self, until: float | None):
        """A place held for one attempt that the cap allows.

        `until` is the request's deadline on the event loop's clock.
        """
        places = self.limits.places
        held = False
        try:
            try:
                async with asyncio.timeout_at(until):
                    if places is not None:
                        await places.acquire()
                        held = True
                    await self.limits.admit(self)
            except TimeoutError:
                raise OutOfTime from None
            yield
        finally:
            if held:
                places.release()

    def unknown(self) -> None:
        """An attempt may have been billed and nothing says how much."""
        self.limits.count(self.estimate)

    def written(self, lost: Decimal | None) -> None:
        """The record's write is over. `lost` is a cost it failed to put in the log."""
        if lost is not None:
            self.limits.count(lost)
        self.limits.reserved.pop(self, None)

    def dropped(self) -> None:
        """No record will be written, so the reservation may be what was spent."""
        self.limits.count(self.limits.reserved.pop(self, Decimal(0)))
