"""Calendar schedules: "daily at 02:00" or "Mon, Wed, Fri at 18:00", in the
schedule's own IANA time zone.

An interval schedule runs every interval_seconds after its last run. A
calendar schedule (time_of_day set) runs at a wall-clock time in its time
zone, on the given days of the week (none = every day). Its next run is
worked out from the calendar each time, so it never drifts and stays at the
same local time through daylight-saving changes.
"""

from __future__ import annotations

import re
from datetime import datetime, time, timedelta, timezone
from typing import TYPE_CHECKING, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

if TYPE_CHECKING:
    from .tenancy import Schedule

DAYS: tuple[str, ...] = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
TIME_OF_DAY = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
# interval_seconds stored for a calendar schedule: only a hint for older
# clients that read the interval; the calendar decides when it runs.
DAY_SECONDS = 86_400
WEEK_SECONDS = 7 * DAY_SECONDS


def check_time_of_day(value: str) -> str:
    if not TIME_OF_DAY.match(value):
        raise ValueError("timeOfDay must be HH:MM in 24-hour time, e.g. 02:00")
    return value


def check_time_zone(value: str) -> str:
    """An IANA time zone name such as Australia/Sydney or UTC."""
    if not value or len(value) > 64 or value.startswith("/") or ".." in value:
        raise ValueError(f"unknown time zone: {value!r}")
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"unknown time zone: {value!r}") from exc
    return value


def normalise_days(days: Iterable[str]) -> tuple[str, ...]:
    """Lower-case, no repeats, Monday first. Empty means every day."""
    wanted = {d.strip().lower() for d in days}
    unknown = wanted - set(DAYS)
    if unknown:
        raise ValueError(f"daysOfWeek may only contain {', '.join(DAYS)}; got {sorted(unknown)}")
    return tuple(d for d in DAYS if d in wanted)


def calendar_interval_hint(days: tuple[str, ...]) -> int:
    return DAY_SECONDS if len(days) in (0, 7) else WEEK_SECONDS


def next_calendar_run(after: datetime, time_of_day: str, days: tuple[str, ...], time_zone: str) -> datetime:
    """The first run strictly after `after`, in UTC.

    A local time that does not exist on a daylight-saving start day (e.g.
    02:30 when clocks jump from 02:00 to 03:00) runs at the shifted moment
    zoneinfo gives; a time that happens twice runs at the first one.
    """
    if after.tzinfo is None:
        raise ValueError("after must include a timezone")
    zone = ZoneInfo(time_zone)
    hour, minute = (int(p) for p in time_of_day.split(":"))
    wanted = set(days) or set(DAYS)
    local_day = after.astimezone(zone).date()
    for offset in range(0, 9):
        day = local_day + timedelta(days=offset)
        if DAYS[day.weekday()] not in wanted:
            continue
        candidate = datetime.combine(day, time(hour, minute), tzinfo=zone).astimezone(timezone.utc)
        if candidate > after:
            return candidate
    raise AssertionError("a calendar schedule always runs within 8 days")  # pragma: no cover


def is_calendar(schedule: "Schedule") -> bool:
    return schedule.time_of_day is not None


def next_run_after(schedule: "Schedule", now: datetime) -> datetime:
    """When a schedule that ran at `now` runs next."""
    if is_calendar(schedule):
        return next_calendar_run(now, schedule.time_of_day, schedule.days_of_week, schedule.time_zone or "UTC")
    return now + timedelta(seconds=schedule.interval_seconds)
