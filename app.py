from flask import Flask, render_template, request, redirect, url_for
import requests
import sqlite3
import ipaddress

from utils.risk_analyzer import analyze_risk


app = Flask(__name__)

DATABASE = "ip_history.db"


# ============================================================
# DATABASE
# ============================================================

def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS searches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            ip_type TEXT,
            risk_level TEXT,
            assessment TEXT,
            country TEXT,
            region TEXT,
            city TEXT,
            isp TEXT,
            organization TEXT,
            timezone TEXT,
            searched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


# ============================================================
# IP CLASSIFICATION
# ============================================================

def get_ip_type(ip):
    try:
        address = ipaddress.ip_address(ip)

        if address.is_loopback:
            return "Loopback"

        if address.is_private:
            return "Private"

        if address.is_reserved:
            return "Reserved"

        if address.version == 4:
            return "Public IPv4"

        return "Public IPv6"

    except ValueError:
        return "Invalid"


# ============================================================
# PUBLIC IP LOOKUP
# ============================================================

def lookup_ip(ip):

    url = f"http://ip-api.com/json/{ip}"

    params = {
        "fields": (
            "status,message,country,countryCode,"
            "region,regionName,city,zip,lat,lon,"
            "timezone,isp,org,as,query"
        )
    }

    response = requests.get(
        url,
        params=params,
        timeout=10
    )

    response.raise_for_status()

    data = response.json()

    if data.get("status") != "success":
        return None

    return data


# ============================================================
# SAVE SEARCH
# ============================================================

def save_search(data, ip_type, risk):

    connection = get_connection()

    connection.execute("""
        INSERT INTO searches (
            ip_address,
            ip_type,
            risk_level,
            assessment,
            country,
            region,
            city,
            isp,
            organization,
            timezone
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        data.get("query"),
        ip_type,
        risk.get("level") if risk else None,
        risk.get("reason") if risk else None,
        data.get("country"),
        data.get("regionName"),
        data.get("city"),
        data.get("isp"),
        data.get("org"),
        data.get("timezone")
    ))

    connection.commit()
    connection.close()


# ============================================================
# SEARCH HISTORY
# ============================================================

def get_history(limit=20):

    connection = get_connection()

    history = connection.execute("""
        SELECT
            id,
            ip_address,
            ip_type,
            risk_level,
            assessment,
            country,
            region,
            city,
            isp,
            organization,
            timezone,
            searched_at
        FROM searches
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()

    return history


# ============================================================
# DASHBOARD STATISTICS
# ============================================================

def get_dashboard_statistics():

    connection = get_connection()

    total_searches = connection.execute("""
        SELECT COUNT(*) AS count
        FROM searches
    """).fetchone()["count"]

    unique_ips = connection.execute("""
        SELECT COUNT(DISTINCT ip_address) AS count
        FROM searches
    """).fetchone()["count"]

    unique_countries = connection.execute("""
        SELECT COUNT(DISTINCT country) AS count
        FROM searches
        WHERE country IS NOT NULL
        AND country != ''
    """).fetchone()["count"]

    public_ipv4 = connection.execute("""
        SELECT COUNT(*) AS count
        FROM searches
        WHERE ip_type = 'Public IPv4'
    """).fetchone()["count"]

    public_ipv6 = connection.execute("""
        SELECT COUNT(*) AS count
        FROM searches
        WHERE ip_type = 'Public IPv6'
    """).fetchone()["count"]

    private_ips = connection.execute("""
        SELECT COUNT(*) AS count
        FROM searches
        WHERE ip_type = 'Private'
    """).fetchone()["count"]

    loopback_ips = connection.execute("""
        SELECT COUNT(*) AS count
        FROM searches
        WHERE ip_type = 'Loopback'
    """).fetchone()["count"]

    reserved_ips = connection.execute("""
        SELECT COUNT(*) AS count
        FROM searches
        WHERE ip_type = 'Reserved'
    """).fetchone()["count"]

    risk_stats = connection.execute("""
        SELECT
            risk_level,
            COUNT(*) AS count
        FROM searches
        WHERE risk_level IS NOT NULL
        AND risk_level != ''
        GROUP BY risk_level
        ORDER BY count DESC
    """).fetchall()

    ip_type_stats = connection.execute("""
        SELECT
            ip_type,
            COUNT(*) AS count
        FROM searches
        WHERE ip_type IS NOT NULL
        AND ip_type != ''
        GROUP BY ip_type
        ORDER BY count DESC
    """).fetchall()

    countries = connection.execute("""
        SELECT
            country,
            COUNT(*) AS count
        FROM searches
        WHERE country IS NOT NULL
        AND country != ''
        GROUP BY country
        ORDER BY count DESC
        LIMIT 10
    """).fetchall()

    most_searched_ips = connection.execute("""
        SELECT
            ip_address,
            COUNT(*) AS count
        FROM searches
        GROUP BY ip_address
        ORDER BY count DESC
        LIMIT 10
    """).fetchall()

    search_activity = connection.execute("""
        SELECT
            DATE(searched_at) AS search_date,
            COUNT(*) AS count
        FROM searches
        GROUP BY DATE(searched_at)
        ORDER BY search_date DESC
        LIMIT 10
    """).fetchall()

    recent_searches = connection.execute("""
        SELECT
            ip_address,
            ip_type,
            risk_level,
            country,
            city,
            isp,
            searched_at
        FROM searches
        ORDER BY id DESC
        LIMIT 20
    """).fetchall()

    connection.close()

    return {
        "total_searches": total_searches,
        "unique_ips": unique_ips,
        "unique_countries": unique_countries,
        "public_ipv4": public_ipv4,
        "public_ipv6": public_ipv6,
        "private_ips": private_ips,
        "loopback_ips": loopback_ips,
        "reserved_ips": reserved_ips,
        "risk_stats": risk_stats,
        "ip_type_stats": ip_type_stats,
        "countries": countries,
        "most_searched_ips": most_searched_ips,
        "search_activity": search_activity,
        "recent_searches": recent_searches
    }


# ============================================================
# SEARCH PAGE
# ============================================================

@app.route("/", methods=["GET", "POST"])
def index():

    result = None
    error = None
    ip_type = None
    risk = None

    if request.method == "POST":

        ip = request.form.get("ip", "").strip()

        if not ip:
            error = "Please enter an IP address."

        else:

            ip_type = get_ip_type(ip)

            # ------------------------------------------------
            # INVALID
            # ------------------------------------------------

            if ip_type == "Invalid":

                error = "Invalid IP address. Please enter a valid IPv4 or IPv6 address."

            # ------------------------------------------------
            # PRIVATE
            # ------------------------------------------------

            elif ip_type == "Private":

                risk = analyze_risk(
                    ip_type,
                    None
                )

                error = (
                    "Private IP detected. "
                    "Public geolocation metadata is not available "
                    "for private addresses."
                )

            # ------------------------------------------------
            # LOOPBACK
            # ------------------------------------------------

            elif ip_type == "Loopback":

                risk = analyze_risk(
                    ip_type,
                    None
                )

                error = (
                    "Loopback IP detected. "
                    "This address refers to the local computer."
                )

            # ------------------------------------------------
            # RESERVED
            # ------------------------------------------------

            elif ip_type == "Reserved":

                risk = analyze_risk(
                    ip_type,
                    None
                )

                error = (
                    "Reserved IP address detected. "
                    "Public geolocation lookup is not performed."
                )

            # ------------------------------------------------
            # PUBLIC IP
            # ------------------------------------------------

            else:

                try:

                    result = lookup_ip(ip)

                    if result is None:

                        error = (
                            "No public metadata was returned "
                            "for this IP address."
                        )

                    else:

                        risk = analyze_risk(
                            ip_type,
                            result
                        )

                        save_search(
                            result,
                            ip_type,
                            risk
                        )

                except requests.Timeout:

                    error = (
                        "The IP information service took too long "
                        "to respond. Please try again."
                    )

                except requests.RequestException:

                    error = (
                        "Unable to contact the IP information service. "
                        "Check your internet connection and try again."
                    )

    history = get_history()

    return render_template(
        "index.html",
        result=result,
        error=error,
        ip_type=ip_type,
        risk=risk,
        history=history
    )


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
def dashboard():

    statistics = get_dashboard_statistics()

    return render_template(
        "dashboard.html",
        **statistics
    )


# ============================================================
# CLEAR SEARCH HISTORY
# ============================================================

@app.route("/clear-history", methods=["POST"])
def clear_history():

    connection = get_connection()

    connection.execute("DELETE FROM searches")

    connection.commit()
    connection.close()

    return redirect(url_for("dashboard"))


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":

    init_database()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )