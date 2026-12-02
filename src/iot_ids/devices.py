"""Map a destination IP to the IoT device it belongs to.

The public datasets do not ship a device inventory, so we build a stable,
deterministic one: every private destination IP is assigned one of the IoT
device types used in the TON_IoT testbed. The same IP always maps to the same
device, which is what lets Gold/Grafana answer "which device is targeted?".
"""

import ipaddress
import zlib

DEVICE_TYPES = [
    "thermostat", "fridge", "garage_door", "gps_tracker",
    "modbus_plc", "motion_light", "weather_station", "ip_camera",
]


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def device_for_ip(ip: str):
    """Return (device_id, device_type) for a destination IP."""
    ip = (ip or "").strip()
    if not ip or ip in ("-", "0.0.0.0"):
        return "unknown", "unknown"
    if not is_private(ip):
        return "internet", "external"
    dtype = DEVICE_TYPES[zlib.crc32(ip.encode()) % len(DEVICE_TYPES)]
    suffix = ip.split(".")[-1] if "." in ip else format(zlib.crc32(ip.encode()) % 10000, "04d")
    return f"{dtype}-{suffix}", dtype
