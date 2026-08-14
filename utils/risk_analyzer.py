def analyze_risk(ip_type, data):

    if ip_type == "Private":
        return {
            "level": "INFORMATIONAL",
            "reason": "Private IP address detected. No public geolocation lookup was performed."
        }

    if ip_type == "Loopback":
        return {
            "level": "INFORMATIONAL",
            "reason": "Loopback address detected. This address refers to the local computer."
        }

    if ip_type == "Reserved":
        return {
            "level": "INFORMATIONAL",
            "reason": "Reserved IP address detected. No public geolocation lookup was performed."
        }

    if data:
        return {
            "level": "INFORMATIONAL",
            "reason": "Public IP metadata was retrieved successfully."
        }

    return {
        "level": "INFORMATIONAL",
        "reason": "No additional assessment available."
    }