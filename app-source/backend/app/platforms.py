from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from app.settings import get_settings


_PACKAGED_CATALOG = Path(__file__).resolve().parent / "data" / "platform_catalog.json"
_MODEL_TOKEN_RE = re.compile(r"^(?:(?:IAP|AP)[-_ ]?)?([0-9]{3}[A-Z0-9]{0,8})$", re.IGNORECASE)
_VERSION_NUMBER_RE = re.compile(r"\d+")


class PlatformCatalogError(RuntimeError):
    """Raised when a platform catalog or overlay fails closed validation."""


@dataclass(frozen=True, slots=True)
class PlatformDefinition:
    model: str
    series: str
    family: str
    instant_min: str | None
    instant_max: str | None
    wifi_generation: str
    wlan_bands: tuple[str, ...]
    form_factor: str
    management_modes: tuple[str, ...]
    common_wlan_profile: bool
    bridge_bands: tuple[str, ...]
    notes: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> "PlatformDefinition":
        required = {
            "model",
            "series",
            "family",
            "wifi_generation",
            "wlan_bands",
            "form_factor",
            "management_modes",
            "common_wlan_profile",
        }
        missing = sorted(required - raw.keys())
        if missing:
            raise PlatformCatalogError(f"platform entry is missing required fields: {', '.join(missing)}")
        model = normalize_model(str(raw["model"]))
        if not model:
            raise PlatformCatalogError(f"invalid platform model: {raw.get('model')!r}")
        management_modes = tuple(str(item).strip().lower() for item in raw.get("management_modes", []))
        if not management_modes or any(item not in {"instant8", "aos10"} for item in management_modes):
            raise PlatformCatalogError(f"{model} has an invalid management_modes policy")
        bands = tuple(str(item).strip() for item in raw.get("wlan_bands", []))
        if any(item not in {"2.4", "5", "6"} for item in bands):
            raise PlatformCatalogError(f"{model} has an invalid WLAN band")
        if "instant8" in management_modes and (not raw.get("instant_min") or not raw.get("instant_max")):
            raise PlatformCatalogError(f"{model} allows Instant AOS-8 but lacks a supported version range")
        return cls(
            model=model,
            series=str(raw["series"]).strip(),
            family=str(raw["family"]).strip(),
            instant_min=str(raw["instant_min"]).strip() if raw.get("instant_min") else None,
            instant_max=str(raw["instant_max"]).strip() if raw.get("instant_max") else None,
            wifi_generation=str(raw["wifi_generation"]).strip(),
            wlan_bands=bands,
            form_factor=str(raw["form_factor"]).strip(),
            management_modes=management_modes,
            common_wlan_profile=bool(raw["common_wlan_profile"]),
            bridge_bands=tuple(str(item).strip() for item in raw.get("bridge_bands", [])),
            notes=tuple(str(item).strip() for item in raw.get("notes", []) if str(item).strip()),
        )

    def public_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["wlan_bands"] = list(self.wlan_bands)
        value["management_modes"] = list(self.management_modes)
        value["bridge_bands"] = list(self.bridge_bands)
        value["notes"] = list(self.notes)
        return value


@dataclass(frozen=True, slots=True)
class PlatformAssessment:
    model: str | None
    cataloged: bool
    os_family: str
    management_mode: str
    compatibility_status: str
    compatibility_reason: str
    write_eligible: bool
    catalog_version: str
    capabilities: dict[str, Any]
    definition: PlatformDefinition | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "cataloged": self.cataloged,
            "os_family": self.os_family,
            "management_mode": self.management_mode,
            "compatibility_status": self.compatibility_status,
            "compatibility_reason": self.compatibility_reason,
            "write_eligible": self.write_eligible,
            "catalog_version": self.catalog_version,
            "capabilities": self.capabilities,
        }


@dataclass(frozen=True, slots=True)
class ProfileCompatibility:
    compatible: bool
    code: str
    reason: str
    warnings: tuple[str, ...] = ()


class PlatformCatalog:
    def __init__(
        self,
        *,
        schema_version: int,
        catalog_version: str,
        effective_instant_release: str,
        generated_at: str,
        description: str,
        sources: list[dict[str, str]],
        definitions: Iterable[PlatformDefinition],
        overlay: dict[str, Any] | None = None,
    ) -> None:
        self.schema_version = schema_version
        self.catalog_version = catalog_version
        self.effective_instant_release = effective_instant_release
        self.generated_at = generated_at
        self.description = description
        self.sources = sources
        self.overlay = overlay
        self._models: dict[str, PlatformDefinition] = {}
        for definition in definitions:
            if definition.model in self._models:
                raise PlatformCatalogError(f"duplicate platform model: {definition.model}")
            self._models[definition.model] = definition

    @property
    def model_count(self) -> int:
        return len(self._models)

    def get(self, model: str | None) -> PlatformDefinition | None:
        normalized = normalize_model(model)
        return self._models.get(normalized) if normalized else None

    def models(self) -> list[PlatformDefinition]:
        return [self._models[key] for key in sorted(self._models, key=_model_sort_key)]

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "catalog_version": self.catalog_version,
            "effective_instant_release": self.effective_instant_release,
            "generated_at": self.generated_at,
            "description": self.description,
            "model_count": self.model_count,
            "sources": self.sources,
            "overlay": self.overlay,
            "models": [item.public_dict() for item in self.models()],
        }

    @staticmethod
    def _aos10_reason(model: str | None, definition: Any, identity: dict) -> str:
        central = str(identity.get("aruba_central") or "").strip().lower()
        if "not set up" not in central:
            return (
                "AOS 10 is Aruba Central managed; direct local configuration is blocked. "
                "Use a future Central API connector instead of the Instant adapter."
            )
        instant = ""
        if definition is not None and "instant8" in definition.management_modes:
            instant = f" (the catalog lists {model} for Instant {definition.instant_min} through {definition.instant_max})"
        return (
            "This access point runs AOS 10 firmware and reports that it is not connected to Aruba Central. "
            "Local changes are limited to the models and AOS 10 releases that were written to on hardware "
            f"({', '.join(f'{m} on {r}' for m, rels in AOS10_LOCAL_WRITE_VALIDATED.items() for r in rels)}); this one is not on that list. "
            f"Convert it to a supported Instant release{instant}, or onboard it in Aruba Central."
        )

    def assess(
        self,
        model: str | None,
        firmware_version: str | None,
        *,
        managed_via: str | None = None,
        identity: dict | None = None,
    ) -> PlatformAssessment:
        identity = identity if isinstance(identity, dict) else {}
        managed_via = managed_via or identity.get("managed_via")
        normalized = normalize_model(model)
        definition = self.get(normalized)
        major = firmware_major(firmware_version)

        base_capabilities: dict[str, Any] = {
            "catalog_version": self.catalog_version,
            "cataloged_model": bool(definition),
            "common_wlan_profile": bool(definition and definition.common_wlan_profile),
            "wlan_bands": list(definition.wlan_bands) if definition else [],
            "bridge_bands": list(definition.bridge_bands) if definition else [],
            "wifi_generation": definition.wifi_generation if definition else None,
            "series": definition.series if definition else None,
            "family": definition.family if definition else None,
            "form_factor": definition.form_factor if definition else None,
            "management_modes": list(definition.management_modes) if definition else [],
            "instant_min": definition.instant_min if definition else None,
            "instant_max": definition.instant_max if definition else None,
            "hardware_six_ghz_capable": bool(definition and "6" in definition.wlan_bands),
            "runtime_radio_inventory_authoritative": True,
        }

        if major == 10 and normalized and definition is not None and aos10_local_write_validated(normalized, firmware_version, identity, managed_via):
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="aos10",
                management_mode="aos10_local",
                compatibility_status="supported_aos10_local",
                compatibility_reason=(
                    f"{normalized} on AOS {firmware_version} is not set up in Aruba Central and is managed locally; the common WLAN "
                    "transaction was validated on this model and release. 802.11v is not available in the AOS 10 SSID profile and is not applied."
                ),
                write_eligible=True,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        if major == 10:
            return PlatformAssessment(
                model=normalized,
                cataloged=bool(definition),
                os_family="aos10",
                management_mode="central",
                compatibility_status="central_managed",
                compatibility_reason=self._aos10_reason(normalized, definition, identity),
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        if not normalized:
            return PlatformAssessment(
                model=None,
                cataloged=False,
                os_family=_os_family(major),
                management_mode="unknown",
                compatibility_status="model_unknown",
                compatibility_reason="The AP model could not be identified; inventory and backup may continue, but writes are blocked.",
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
            )

        if definition is None:
            return PlatformAssessment(
                model=normalized,
                cataloged=False,
                os_family=_os_family(major),
                management_mode="unknown",
                compatibility_status="uncataloged_read_only",
                compatibility_reason=(
                    f"{normalized} is not present in the hash-pinned platform catalog. "
                    "Onboarding and backup remain available; configuration writes require a reviewed catalog update."
                ),
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
            )

        if major is None:
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="unknown",
                management_mode="unknown",
                compatibility_status="firmware_unknown",
                compatibility_reason="Firmware could not be identified; writes are blocked until the OS family and version are known.",
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        if major != 8:
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family=f"aos{major}",
                management_mode="unknown",
                compatibility_status="unsupported_os_family",
                compatibility_reason=f"Firmware major version {major} is not supported by the Instant AOS-8 local adapter.",
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        if "instant8" not in definition.management_modes:
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="instant8",
                management_mode="standalone",
                compatibility_status="instant_not_supported",
                compatibility_reason=f"{normalized} is cataloged for detection but is not approved for standalone Instant AOS-8 writes.",
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        version = version_tuple(firmware_version)
        if version is None:
            # Defensive; major was parsed, but the full release could still be malformed.
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="instant8",
                management_mode="standalone",
                compatibility_status="firmware_unknown",
                compatibility_reason="The Instant firmware release could not be compared with platform policy.",
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        minimum = policy_version_tuple(definition.instant_min, wildcard_value=0)
        maximum = policy_version_tuple(definition.instant_max, wildcard_value=999_999)
        if minimum is None or maximum is None:
            raise PlatformCatalogError(f"{definition.model} has an invalid Instant version range")
        if version < minimum:
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="instant8",
                management_mode="standalone",
                compatibility_status="firmware_below_minimum",
                compatibility_reason=(
                    f"{normalized} requires at least Instant {definition.instant_min}; detected {firmware_version}."
                ),
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )
        if version > maximum:
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="instant8",
                management_mode="standalone",
                compatibility_status="catalog_refresh_required",
                compatibility_reason=(
                    f"Detected Instant {firmware_version}, newer than the reviewed range ending {definition.instant_max}. "
                    "A reviewed, hash-pinned catalog update is required before writes."
                ),
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )
        if not definition.common_wlan_profile:
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="instant8",
                management_mode="standalone",
                compatibility_status="common_profile_not_validated",
                compatibility_reason=f"The common WLAN transaction has not been validated for {normalized}.",
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        # An AP that reports it is managed by something other than itself (AirWave, Central, ...) has its
        # configuration owned by that service: local changes would be overwritten or rejected. Only a
        # reported value is acted on; an AP that does not report one is unaffected.
        if managed_via and managed_via.strip().lower() != "local":
            return PlatformAssessment(
                model=normalized,
                cataloged=True,
                os_family="instant8",
                management_mode="external",
                compatibility_status="externally_managed",
                compatibility_reason=(
                    f"This access point reports \"Managed Via: {managed_via.strip()[:40]}\". Its configuration is "
                    "controlled by that service, so changes made here would be overwritten or rejected. "
                    "Only access points managed locally can be changed by this manager."
                ),
                write_eligible=False,
                catalog_version=self.catalog_version,
                capabilities=base_capabilities,
                definition=definition,
            )

        return PlatformAssessment(
            model=normalized,
            cataloged=True,
            os_family="instant8",
            management_mode="standalone",
            compatibility_status="supported",
            compatibility_reason=(
                f"{normalized} on Instant {firmware_version} is within the reviewed range "
                f"{definition.instant_min} through {definition.instant_max}."
            ),
            write_eligible=True,
            catalog_version=self.catalog_version,
            capabilities=base_capabilities,
            definition=definition,
        )


# AOS 10 firmware on an AP that is NOT set up in Aruba Central ("Aruba Central: Not Set Up", "Managed Via: Local") runs the same
# local, Instant-style CLI. Writes are allowed only for the model + firmware pairs that were actually exercised on hardware:
# a commit-model SSID transaction, read back from the running configuration, then deleted (AP-325, 10.4.1.10, 2026-11-22).
# Extend this list only after repeating that on the new model or release.
AOS10_LOCAL_WRITE_VALIDATED: dict[str, tuple[str, ...]] = {
    "AP-325": ("10.4.1.10", "10.4.1.9"),
}


def aos10_local_write_validated(model: str | None, firmware_version: str | None, identity: dict | None, managed_via: str | None) -> bool:
    identity = identity if isinstance(identity, dict) else {}
    central = str(identity.get("aruba_central") or "").strip().lower()
    local = str(managed_via or identity.get("managed_via") or "").strip().lower() == "local"
    releases = AOS10_LOCAL_WRITE_VALIDATED.get(model or "", ())
    return bool(local and "not set up" in central and firmware_version and str(firmware_version).strip() in releases)


def normalize_model(value: str | None) -> str | None:
    if value is None:
        return None
    token = str(value).strip().upper()
    token = re.sub(r"^(?:HPE\s+)?ARUBA(?:\s+NETWORKING)?\s+", "", token)
    token = token.replace("_", "-").replace(" ", "-")
    token = re.sub(r"-+", "-", token)
    match = _MODEL_TOKEN_RE.fullmatch(token)
    if not match:
        return None
    return f"AP-{match.group(1).upper()}"


def version_tuple(value: str | None) -> tuple[int, int, int, int] | None:
    if not value:
        return None
    numbers = [int(item) for item in _VERSION_NUMBER_RE.findall(str(value))[:4]]
    if not numbers:
        return None
    numbers.extend([0] * (4 - len(numbers)))
    return tuple(numbers[:4])  # type: ignore[return-value]


def policy_version_tuple(value: str | None, *, wildcard_value: int) -> tuple[int, int, int, int] | None:
    if not value:
        return None
    parts = re.split(r"[._-]", value.strip().lower())
    result: list[int] = []
    for part in parts:
        if len(result) == 4:
            break
        if part in {"x", "*"}:
            result.append(wildcard_value)
        elif part.isdigit():
            result.append(int(part))
        elif part:
            match = re.match(r"(\d+)", part)
            if match:
                result.append(int(match.group(1)))
            else:
                break
    if not result:
        return None
    result.extend([wildcard_value if "x" in value.lower() or "*" in value else 0] * (4 - len(result)))
    return tuple(result[:4])  # type: ignore[return-value]


def firmware_major(value: str | None) -> int | None:
    parsed = version_tuple(value)
    return parsed[0] if parsed else None


def _os_family(major: int | None) -> str:
    if major is None:
        return "unknown"
    if major == 8:
        return "instant8"
    if major == 10:
        return "aos10"
    return f"aos{major}"


def _model_sort_key(value: str) -> tuple[int, str]:
    match = re.search(r"(\d{3})", value)
    return (int(match.group(1)) if match else 9999, value)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PlatformCatalogError(f"platform catalog is unavailable: {path}") from exc
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PlatformCatalogError(f"platform catalog is invalid JSON: {path}") from exc
    if not isinstance(value, dict):
        raise PlatformCatalogError("platform catalog root must be an object")
    return value


def _validate_document(value: dict[str, Any], *, source: str) -> None:
    if value.get("schema_version") != 1:
        raise PlatformCatalogError(f"{source} uses an unsupported platform catalog schema")
    if not str(value.get("catalog_version") or "").strip():
        raise PlatformCatalogError(f"{source} does not define catalog_version")
    models = value.get("models")
    if not isinstance(models, list):
        raise PlatformCatalogError(f"{source} models must be an array")


def load_platform_catalog(
    *,
    builtin_file: Path = _PACKAGED_CATALOG,
    overlay_file: Path | None = None,
    overlay_sha256: str | None = None,
) -> PlatformCatalog:
    base = _read_json(builtin_file)
    _validate_document(base, source="built-in catalog")
    definitions = {
        item.model: item
        for item in (PlatformDefinition.from_mapping(raw) for raw in base["models"])
    }
    overlay_metadata: dict[str, Any] | None = None

    if bool(overlay_file) != bool(overlay_sha256):
        raise PlatformCatalogError(
            "PLATFORM_CATALOG_OVERLAY_FILE and PLATFORM_CATALOG_OVERLAY_SHA256 must be configured together"
        )
    if overlay_file and overlay_sha256:
        try:
            raw = overlay_file.read_bytes()
        except OSError as exc:
            raise PlatformCatalogError(f"platform catalog overlay is unavailable: {overlay_file}") from exc
        actual = hashlib.sha256(raw).hexdigest()
        expected = overlay_sha256.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise PlatformCatalogError("platform catalog overlay SHA-256 must contain 64 lowercase hexadecimal characters")
        if actual != expected:
            raise PlatformCatalogError(
                f"platform catalog overlay SHA-256 mismatch: expected {expected}, got {actual}"
            )
        try:
            overlay = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise PlatformCatalogError("platform catalog overlay is invalid JSON") from exc
        if not isinstance(overlay, dict):
            raise PlatformCatalogError("platform catalog overlay root must be an object")
        _validate_document(overlay, source="platform catalog overlay")
        for raw_entry in overlay["models"]:
            definition = PlatformDefinition.from_mapping(raw_entry)
            # A catalog data update can enable a future Instant model, but it can never
            # turn an AOS-10-only entry into a locally writable AOS-8 target unless an
            # Instant release range is explicitly supplied and reviewed.
            definitions[definition.model] = definition
        overlay_metadata = {
            "catalog_version": str(overlay["catalog_version"]),
            "sha256": actual,
            "path": str(overlay_file),
        }
        catalog_version = f"{base['catalog_version']}+{overlay['catalog_version']}"
    else:
        catalog_version = str(base["catalog_version"])

    return PlatformCatalog(
        schema_version=int(base["schema_version"]),
        catalog_version=catalog_version,
        effective_instant_release=str(base.get("effective_instant_release") or "unknown"),
        generated_at=str(base.get("generated_at") or "unknown"),
        description=str(base.get("description") or ""),
        sources=[dict(item) for item in base.get("sources", []) if isinstance(item, dict)],
        definitions=definitions.values(),
        overlay=overlay_metadata,
    )


@lru_cache(maxsize=1)
def get_platform_catalog() -> PlatformCatalog:
    settings = get_settings()
    return load_platform_catalog(
        overlay_file=settings.platform_catalog_overlay_file,
        overlay_sha256=settings.platform_catalog_overlay_sha256,
    )


def identity_of(device_data: dict | None) -> dict:
    """The identity facts an access point reported at discovery (empty if none)."""
    identity = (device_data or {}).get("identity")
    return identity if isinstance(identity, dict) else {}


def managed_via_of(device_data: dict | None) -> str | None:
    """The "Managed Via" value an access point reported at discovery, if any."""
    identity = (device_data or {}).get("identity")
    value = identity.get("managed_via") if isinstance(identity, dict) else None
    return value if isinstance(value, str) and value.strip() else None


def assess_platform(
    model: str | None,
    firmware_version: str | None,
    *,
    managed_via: str | None = None,
    identity: dict | None = None,
) -> PlatformAssessment:
    return get_platform_catalog().assess(model, firmware_version, managed_via=managed_via, identity=identity)


def profile_compatibility(assessment: PlatformAssessment, desired: dict[str, Any]) -> ProfileCompatibility:
    if not assessment.write_eligible or assessment.definition is None:
        return ProfileCompatibility(
            compatible=False,
            code=assessment.compatibility_status,
            reason=assessment.compatibility_reason,
        )

    requested = str(desired.get("rf_band") or "all")
    required = {"2.4", "5"} if requested == "all" else {requested}
    available = set(assessment.definition.wlan_bands)
    missing = sorted(required - available)
    if missing:
        return ProfileCompatibility(
            compatible=False,
            code="unsupported_wlan_band",
            reason=(
                f"{assessment.model} does not provide the required WLAN band(s): {', '.join(missing)}. "
                f"Cataloged WLAN bands: {', '.join(assessment.definition.wlan_bands) or 'none'}."
            ),
        )

    warnings: list[str] = []
    if assessment.os_family == "aos10" and desired.get("dot11v"):
        warnings.append(
            "802.11v (BSS transition) is not an SSID setting on AOS 10 in local mode: it is not sent to this AP and not compared "
            "afterwards. The profile keeps it for Instant APs."
        )
    if desired.get("security_mode") in {"wpa3-personal", "wpa2-wpa3-personal", "enhanced-open"}:
        warnings.append(
            "WPA3 / Enhanced Open were written to and read back from an AP-325 on AOS 10.4.1.9. This AP's own read-back decides: an AP that "
            "stores something else (an unknown mode is stored as an OPEN network) fails verification and the change is rolled back."
        )
    if "6" in available:
        warnings.append(
            "This AP is 6 GHz capable, but v0.1.4.5 common profiles intentionally manage only 2.4/5 GHz. "
            "6 GHz/WPA3 policy remains disabled until the dedicated capability module is enabled."
        )
    if assessment.definition.bridge_bands:
        warnings.append(
            "Specialized bridge radios are inventory-only and are not modified by the common WLAN transaction."
        )
    if requested == "all":
        warnings.append("In v0.1.4.5, rf_band=all means the common 2.4 + 5 GHz WLAN bands, not every hardware radio.")

    return ProfileCompatibility(
        compatible=True,
        code="compatible",
        reason="The common structured WLAN profile is compatible with this platform and reviewed firmware range.",
        warnings=tuple(warnings),
    )


def apply_assessment_to_access_point(ap: Any, assessment: PlatformAssessment) -> None:
    ap.model = assessment.model or ap.model
    ap.platform_key = assessment.model
    ap.os_family = assessment.os_family
    ap.management_mode = assessment.management_mode
    ap.compatibility_status = assessment.compatibility_status
    ap.compatibility_reason = assessment.compatibility_reason
    ap.platform_catalog_version = assessment.catalog_version
    ap.write_eligible = assessment.write_eligible
    ap.capabilities = {
        **(ap.capabilities or {}),
        **assessment.capabilities,
        "write_eligible": assessment.write_eligible,
        "compatibility_status": assessment.compatibility_status,
        "compatibility_reason": assessment.compatibility_reason,
    }
