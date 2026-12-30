"""Optional local-only IP geolocation service (no paid or external API calls)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.services.ip_service import classify_ip_scope, parse_ip


@dataclass(frozen=True)
class GeoLocationResult:
    """Approximate geolocation result; never fabricates coordinates."""

    country: str | None
    city: str | None
    latitude: float | None
    longitude: float | None
    approximate: bool = True


@lru_cache(maxsize=2048)
def _lookup_local_mmdb(ip_address: str, db_path: str) -> GeoLocationResult:
    path = Path(db_path)
    if not path.is_file():
        return GeoLocationResult(country="Unknown", city="Unknown", latitude=None, longitude=None)
    try:
        import geoip2.database  # type: ignore[import-not-found]
        from geoip2.errors import AddressNotFoundError  # type: ignore[import-not-found]

        with geoip2.database.Reader(str(path)) as reader:
            response = reader.city(ip_address)
            return GeoLocationResult(
                country=response.country.name or "Unknown",
                city=response.city.name or "Unknown",
                latitude=response.location.latitude,
                longitude=response.location.longitude,
                approximate=True,
            )
    except (ImportError, OSError, ValueError):
        return GeoLocationResult(country="Unknown", city="Unknown", latitude=None, longitude=None)
    except Exception as exc:
        # Handle AddressNotFoundError cleanly without fabricating values.
        if exc.__class__.__name__ == "AddressNotFoundError":
            return GeoLocationResult(country="Unknown", city="Unknown", latitude=None, longitude=None)
        return GeoLocationResult(country="Unknown", city="Unknown", latitude=None, longitude=None)


def resolve_geolocation(ip_address: str, *, geoip_db_path: str = "") -> GeoLocationResult:
    """Resolve approximate location offline; returns Unknown when unavailable."""
    ip_obj = parse_ip(ip_address)
    scope = classify_ip_scope(ip_obj)

    if scope == "loopback":
        return GeoLocationResult(
            country="Localhost",
            city="Loopback",
            latitude=None,
            longitude=None,
            approximate=True,
        )
    if scope == "private":
        return GeoLocationResult(
            country="Private Network",
            city="Internal",
            latitude=None,
            longitude=None,
            approximate=True,
        )
    if scope == "unknown" or ip_obj is None:
        return GeoLocationResult(
            country="Unknown",
            city="Unknown",
            latitude=None,
            longitude=None,
            approximate=True,
        )

    cleaned_path = geoip_db_path.strip()
    if not cleaned_path:
        return GeoLocationResult(
            country="Unknown",
            city="Unknown",
            latitude=None,
            longitude=None,
            approximate=True,
        )

    return _lookup_local_mmdb(str(ip_obj), cleaned_path)
