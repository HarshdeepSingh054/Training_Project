from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

import socket
import shutil
import re
import winreg
import psutil
import platform
import getpass
import os
import sqlite3
import hashlib
from datetime import datetime

from backend.security_monitor import scan_directory, quarantine_file

from database.database import (
    initialize_database,
    initialize_quarantine_table,
    initialize_security_events_table,
    save_scan,
    get_scan_history,
    get_quarantine_history,
    save_quarantine,
    save_security_event,
    get_security_events,
    get_events_for_correlation,
)

# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")

CORS(app)


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

initialize_database()
initialize_quarantine_table()
initialize_security_events_table()


# ==========================================
# FRONTEND / DASHBOARD
# ==========================================


@app.route("/")
def home():
    """
    Serve the main dashboard.
    """

    return send_from_directory(FRONTEND_DIR, "index.html")


# ==========================================
# SYSTEM HEALTH API
# ==========================================


@app.route("/api/health")
def get_health():

    try:

        cpu_usage = psutil.cpu_percent(interval=1)

        ram_usage = psutil.virtual_memory().percent

        system_drive = os.environ.get("SystemDrive", "C:")

        storage_usage = psutil.disk_usage(system_drive + "\\").percent

        return jsonify(
            {
                "success": True,
                "cpu": round(cpu_usage, 2),
                "ram": round(ram_usage, 2),
                "storage": round(storage_usage, 2),
                "operating_system": platform.system(),
            }
        )

    except Exception as error:

        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================
# USB DRIVE DETECTION API
# ==========================================


@app.route("/api/usb-drives")
def get_usb_drives():

    try:

        usb_drives = []

        for partition in psutil.disk_partitions(all=True):

            if "removable" in partition.opts.lower():

                usb_drives.append(
                    {
                        "drive": partition.device,
                        "mountpoint": partition.mountpoint,
                        "filesystem": partition.fstype,
                    }
                )

        return jsonify(
            {"success": True, "total": len(usb_drives), "drives": usb_drives}
        )

    except Exception as error:

        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================
# USB FILE SECURITY SCANNER API - ENHANCED
# ==========================================


@app.route("/api/usb-scan")
def scan_usb_files():

    drive_path = request.args.get("drive", "").strip()
    scan_mode = request.args.get("mode", "quick").lower()

    if scan_mode not in ("quick", "full"):
        return (
            jsonify(
                {"success": False, "message": "Invalid scan mode. Use quick or full."}
            ),
            400,
        )

    if not drive_path:
        return (
            jsonify({"success": False, "message": "Please select a USB drive."}),
            400,
        )

    removable_drives = [
        partition.mountpoint
        for partition in psutil.disk_partitions(all=True)
        if "removable" in partition.opts.lower()
    ]

    if drive_path.lower() not in [d.lower() for d in removable_drives]:
        return (
            jsonify(
                {
                    "success": False,
                    "message": "Selected drive is not detected as removable.",
                }
            ),
            400,
        )

    risky_extensions = {
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".wsf",
        ".hta",
        ".com",
        ".msi",
    }

    decoy_extensions = {
        ".pdf",
        ".jpg",
        ".jpeg",
        ".png",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".txt",
    }

    # Harmless antivirus test signature (EICAR)
    eicar_signature = (
        b"X5O!P%@AP[4\\PZX54(P^)7CC)" b"7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )

    inventory = []
    errors = []
    file_count = 0
    folder_count = 0

    status_counts = {"CLEAN": 0, "REVIEW": 0, "DETECTED": 0, "UNREADABLE": 0}

    def scan_file(full_path, filename):

        nonlocal file_count

        file_count += 1

        extension = os.path.splitext(filename)[1].lower()
        reasons = []
        sha256_hash = None
        file_size = 0
        eicar_found = False

        try:
            file_size = os.path.getsize(full_path)

            # Full Scan: calculate SHA-256 and inspect file contents
            if scan_mode == "full":

                digest = hashlib.sha256()
                overlap = b""

                with open(full_path, "rb") as file:

                    while True:

                        chunk = file.read(1024 * 1024)

                        if not chunk:
                            break

                        digest.update(chunk)

                        combined = overlap + chunk

                        if eicar_signature in combined:
                            eicar_found = True

                        overlap = combined[-(len(eicar_signature) - 1) :]

                sha256_hash = digest.hexdigest()

        except (OSError, PermissionError) as error:

            status_counts["UNREADABLE"] += 1

            inventory.append(
                {
                    "item_type": "FILE",
                    "file_name": filename,
                    "file_path": full_path,
                    "extension": extension,
                    "size_bytes": file_size,
                    "sha256": None,
                    "status": "UNREADABLE",
                    "threat_level": "UNKNOWN",
                    "reasons": [f"File could not be read: {error}"],
                }
            )

            return

        lower_name = filename.lower()
        parts = lower_name.split(".")

        # Detect disguised files such as report.pdf.exe
        if len(parts) >= 3:

            previous_extension = "." + parts[-2]

            if previous_extension in decoy_extensions and extension in risky_extensions:
                reasons.append("Document-like double extension detected")

        if extension in risky_extensions:
            reasons.append("Executable or script file requires review")

        if eicar_found:

            status = "DETECTED"
            reasons.append("EICAR antivirus test signature detected")

        elif scan_mode == "quick":

            status = "REVIEW" if reasons else "CLEAN"
            reasons.append("Quick Scan: file contents were not inspected.")

        elif reasons:

            status = "REVIEW"

        else:

            status = "CLEAN"

        status_counts[status] += 1

        inventory.append(
            {
                "item_type": "FILE",
                "file_name": filename,
                "file_path": full_path,
                "relative_path": os.path.relpath(full_path, drive_path),
                "extension": extension,
                "size_bytes": file_size,
                "sha256": sha256_hash,
                "status": status,
                "threat_level": status,
                "reasons": reasons,
            }
        )

    def walk_error(error):

        errors.append({"path": getattr(error, "filename", None), "message": str(error)})

    try:

        for root, directories, files in os.walk(drive_path, onerror=walk_error):
            # Skip protected Windows system folders
            directories[:] = [
                directory
                for directory in directories
                if directory.casefold() != "system volume information"
            ]

            # Display folders separately
            for directory in directories:

                folder_count += 1

                folder_path = os.path.join(root, directory)

                inventory.append(
                    {
                        "item_type": "FOLDER",
                        "file_name": directory,
                        "file_path": folder_path,
                        "relative_path": os.path.relpath(folder_path, drive_path),
                        "extension": "",
                        "size_bytes": 0,
                        "sha256": None,
                        "status": "FOLDER",
                        "threat_level": "INFO",
                        "reasons": ["Directory entry; no file scan performed."],
                    }
                )

            # Scan every file, including nested folders
            for filename in files:

                full_path = os.path.join(root, filename)

                scan_file(full_path, filename)

        suspicious_count = status_counts["REVIEW"] + status_counts["DETECTED"]

        return jsonify(
            {
                "success": True,
                "drive": drive_path,
                "scan_mode": scan_mode,
                "scanned_files": file_count,
                "scanned_folders": folder_count,
                "total_items": file_count + folder_count,
                "clean_count": status_counts["CLEAN"],
                "review_count": status_counts["REVIEW"],
                "detected_count": status_counts["DETECTED"],
                "unreadable_count": status_counts["UNREADABLE"],
                "suspicious_count": suspicious_count,
                "status_counts": status_counts,
                "inventory": inventory,
                # Compatibility with the old frontend
                "suspicious_files": [
                    item
                    for item in inventory
                    if item["status"] in ("REVIEW", "DETECTED")
                ],
                "scan_errors": errors,
                "message": (
                    "Scan completed. Results are based on configured "
                    "checks and do not guarantee malware-free status."
                ),
            }
        )

    except Exception as error:

        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================
# SECURITY MONITORING API
# ==========================================


@app.route("/api/security")
def get_security():

    total_processes = 0
    suspicious_processes = []

    # Trusted Windows/system processes
    trusted_processes = {
        "system idle process",
        "system",
        "registry",
        "memory compression",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
    }

    # Process names that deserve extra attention
    suspicious_names = {
        "mimikatz.exe",
        "keylogger.exe",
        "cryptominer.exe",
        "miner.exe",
        "xmrig.exe",
    }

    for process in psutil.process_iter(
        ["pid", "name", "username", "cpu_percent", "memory_percent", "exe"]
    ):

        try:

            process_info = process.info

            total_processes += 1

            process_name = (process_info.get("name") or "").lower()

            cpu_usage = process_info.get("cpu_percent") or 0

            memory_usage = process_info.get("memory_percent") or 0

            executable_path = process_info.get("exe") or ""

            # ==========================================
            # IGNORE TRUSTED WINDOWS PROCESSES
            # ==========================================

            if process_name in trusted_processes:
                continue

            # ==========================================
            # IGNORE OUR FLASK/PYTHON PROCESS
            # ==========================================

            if process_name in {"python.exe", "pythonw.exe"}:
                continue

            # ==========================================
            # THREAT SCORING
            # ==========================================

            threat_score = 0
            detection_reasons = []

            # HIGH CPU
            # High CPU usage alone is not evidence of malware.
            # It will be monitored separately as a performance indicator.
            if cpu_usage > 80:
                pass

            # HIGH MEMORY
            if memory_usage > 30:

                threat_score += 1

                detection_reasons.append("High memory usage")

            # SUSPICIOUS PROCESS NAME
            if process_name in suspicious_names:

                threat_score += 3

                detection_reasons.append("Suspicious process name")

            # ==========================================
            # SUSPICIOUS EXECUTABLE LOCATION
            # ==========================================

            executable_lower = executable_path.lower()

            # Temp folder alone is NOT considered a threat.
            # Downloads folder gets only a small indicator.

            if "\\downloads\\" in executable_lower:

                threat_score += 1

                detection_reasons.append("Executable running from Downloads folder")

            # ==========================================
            # DETERMINE THREAT LEVEL
            # ==========================================

            if threat_score >= 5:

                threat_level = "HIGH"

            elif threat_score >= 3:

                threat_level = "MEDIUM"

            elif threat_score >= 1:

                threat_level = "LOW"

            else:

                threat_level = "SAFE"

            # ==========================================
            # ADD SUSPICIOUS PROCESS
            # ==========================================

            if threat_score > 0:

                suspicious_processes.append(
                    {
                        "pid": process_info.get("pid"),
                        "name": process_info.get("name"),
                        "cpu_usage": round(cpu_usage, 2),
                        "memory_usage": round(memory_usage, 2),
                        "executable_path": executable_path,
                        "threat_score": threat_score,
                        "threat_level": threat_level,
                        "reasons": detection_reasons,
                    }
                )

        except (psutil.NoSuchProcess, psutil.AccessDenied):

            continue

        except Exception:

            continue

    # ==========================================
    # OVERALL SECURITY STATUS
    # ==========================================

    if not suspicious_processes:

        security_status = "NORMAL"

    else:

        high_threats = sum(
            1 for process in suspicious_processes if process["threat_level"] == "HIGH"
        )

        if high_threats > 0:

            security_status = "HIGH THREAT"

        else:

            security_status = "ATTENTION REQUIRED"

    # ==========================================
    # RETURN SECURITY DATA
    # ==========================================

    return jsonify(
        {
            "total_processes": total_processes,
            "suspicious_count": len(suspicious_processes),
            "suspicious_processes": suspicious_processes,
            "security_status": security_status,
        }
    )


# ==========================================
# ADVANCED PROCESS INVESTIGATION API
# ==========================================


@app.route("/api/processes")
def get_processes():

    process_list = []

    for process in psutil.process_iter(
        [
            "pid",
            "name",
            "username",
            "exe",
            "cpu_percent",
            "memory_percent",
            "create_time",
            "ppid",
            "cmdline",
        ]
    ):

        try:

            process_info = process.info

            process_list.append(
                {
                    "parent_pid": process_info.get("ppid"),
                    "creation_time": process_info.get("create_time"),
                    "command_line": " ".join(process_info.get("cmdline") or []),
                    "pid": process_info.get("pid"),
                    "name": process_info.get("name") or "Unknown",
                    "username": process_info.get("username") or "Unknown",
                    "executable_path": process_info.get("exe") or "Unavailable",
                    "cpu_usage": round(process_info.get("cpu_percent") or 0, 2),
                    "memory_usage": round(process_info.get("memory_percent") or 0, 2),
                }
            )

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

        except Exception:
            continue

    # Sort processes by CPU usage (highest first)
    process_list.sort(key=lambda item: item["cpu_usage"], reverse=True)

    return jsonify(
        {
            "success": True,
            "total_processes": len(process_list),
            "processes": process_list,
        }
    )


def investigate_startup_executable(command):

    command = os.path.expandvars(command.strip())

    # Extract executable from a quoted command
    match = re.match(r'"([^"]+\.(?:exe|com|bat|cmd))"', command, re.IGNORECASE)

    # Handle unquoted executable paths
    if not match:
        match = re.match(r"(.+?\.(?:exe|com|bat|cmd))(?=\s|$)", command, re.IGNORECASE)

    if not match:
        return {"executable_path": None, "file_exists": False}

    executable_path = match.group(1)

    return {
        "executable_path": executable_path,
        "file_exists": os.path.isfile(executable_path),
    }


# ==========================================
# RECORD PROCESS SECURITY EVENTS
# ==========================================


@app.route("/api/processes/record", methods=["POST"])
def record_process_events():

    process_response = get_processes()
    process_data = process_response.get_json()

    if not process_data or not process_data.get("success"):
        return (
            jsonify(
                {"success": False, "message": "Could not collect process information"}
            ),
            500,
        )

    recorded_count = 0

    for process in process_data.get("processes", []):

        pid = process.get("pid")

        # Skip invalid and system idle process entries
        if not pid or pid == 0:
            continue

        save_security_event(
            event_type="PROCESS_OBSERVED",
            source="Process Investigator",
            pid=pid,
            process_name=process.get("name"),
            executable_path=process.get("executable_path"),
            severity="INFO",
            risk_score=0,
            reason="Process observed in system inventory; not independently classified as suspicious.",
            details={
                "parent_pid": process.get("parent_pid"),
                "creation_time": process.get("creation_time"),
                "cpu_usage": process.get("cpu_usage"),
                "memory_usage": process.get("memory_usage"),
            },
        )

        recorded_count += 1

    return jsonify(
        {
            "success": True,
            "recorded_events": recorded_count,
            "message": "Process observations saved successfully",
        }
    )


# ==========================================
# WINDOWS STARTUP INVESTIGATION API
# ==========================================


def analyze_startup_risk(executable_path, file_exists):

    risk_score = 0
    reasons = []

    # Check whether the executable exists
    if not file_exists:
        risk_score += 40
        reasons.append("Startup executable file is missing")

    # Investigate potentially risky executable locations
    if executable_path:

        normalized_path = os.path.normcase(os.path.normpath(executable_path))

        path_parts = normalized_path.replace("/", "\\").split("\\")

        risky_folders = {"temp", "downloads", "desktop", "public"}

        matched_folders = risky_folders.intersection(path_parts)

        if matched_folders:
            folder = sorted(matched_folders)[0]

            risk_score += 20

            reasons.append(
                f"Executable is located in a potentially risky folder: {folder}"
            )

    # Determine risk level
    if risk_score >= 60:
        risk_level = "HIGH"

    elif risk_score >= 40:
        risk_level = "MEDIUM"

    elif risk_score > 0:
        risk_level = "LOW"

    else:
        risk_level = "NO OBVIOUS RISK"

    return {"risk_score": risk_score, "risk_level": risk_level, "risk_reasons": reasons}


@app.route("/api/startup")
def get_startup_programs():

    startup_items = []

    registry_locations = [
        (
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Current User - Run",
        ),
        (
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "Current User - RunOnce",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "All Users - Run",
        ),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "All Users - RunOnce",
        ),
    ]

    for registry_root, registry_path, location_name in registry_locations:

        try:
            with winreg.OpenKey(
                registry_root, registry_path, 0, winreg.KEY_READ
            ) as registry_key:

                value_count = winreg.QueryInfoKey(registry_key)[1]

                for index in range(value_count):

                    try:
                        name, command, value_type = winreg.EnumValue(
                            registry_key, index
                        )

                        executable_info = investigate_startup_executable(str(command))

                        risk_info = analyze_startup_risk(
                            executable_info["executable_path"],
                            executable_info["file_exists"],
                        )

                        startup_items.append(
                            {
                                "name": str(name),
                                "command": str(command),
                                "registry_location": location_name,
                                "value_type": value_type,
                                "executable_path": executable_info["executable_path"],
                                "file_exists": executable_info["file_exists"],
                                "risk_score": risk_info["risk_score"],
                                "risk_level": risk_info["risk_level"],
                                "risk_reasons": risk_info["risk_reasons"],
                            }
                        )

                    except OSError:
                        continue

        except (FileNotFoundError, PermissionError, OSError):
            continue

    return jsonify(
        {
            "success": True,
            "total_startup_items": len(startup_items),
            "startup_programs": startup_items,
        }
    )


# ==========================================
# RECORD STARTUP SECURITY EVENTS
# ==========================================


@app.route("/api/startup/record", methods=["POST"])
def record_startup_events():

    startup_response = get_startup_programs()
    startup_data = startup_response.get_json()

    if not startup_data or not startup_data.get("success"):
        return (
            jsonify(
                {"success": False, "message": "Could not collect startup information"}
            ),
            500,
        )

    recorded_count = 0

    for item in startup_data.get("startup_programs", []):

        risk_score = item.get("risk_score", 0)
        risk_reasons = item.get("risk_reasons", [])

        reason = (
            "; ".join(risk_reasons)
            if risk_reasons
            else "Startup entry observed; no configured risk rule triggered."
        )

        save_security_event(
            event_type="STARTUP_ENTRY",
            source="Startup Auditor",
            process_name=item.get("name"),
            executable_path=item.get("executable_path"),
            severity="INFO",
            risk_score=risk_score,
            reason=reason,
            details={
                "registry_location": item.get("registry_location"),
                "file_exists": item.get("file_exists"),
                "risk_level": item.get("risk_level"),
                "value_type": item.get("value_type"),
            },
        )

        recorded_count += 1

    return jsonify(
        {
            "success": True,
            "recorded_events": recorded_count,
            "message": "Startup observations saved successfully",
        }
    )


# ==========================================
# NETWORK CONNECTION INVESTIGATOR API
# ==========================================


@app.route("/api/network")
def get_network_connections():

    network_connections = []

    # Build a process lookup table
    process_lookup = {}

    for process in psutil.process_iter(["pid", "name", "exe"]):
        try:
            process_lookup[process.info["pid"]] = {
                "name": process.info.get("name") or "Unknown",
                "executable_path": process.info.get("exe") or "Unavailable",
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    try:
        connections = psutil.net_connections(kind="inet")

        for connection in connections:

            process_info = process_lookup.get(connection.pid, {})

            local_address = connection.laddr
            remote_address = connection.raddr

            if connection.type == socket.SOCK_STREAM:
                connection_type = "TCP"
            elif connection.type == socket.SOCK_DGRAM:
                connection_type = "UDP"
            else:
                connection_type = "Unknown"

            network_connections.append(
                {
                    "pid": connection.pid,
                    "process_name": process_info.get("name", "Unknown"),
                    "executable_path": process_info.get(
                        "executable_path", "Unavailable"
                    ),
                    "connection_type": connection_type,
                    "local_ip": local_address.ip if local_address else None,
                    "local_port": local_address.port if local_address else None,
                    "remote_ip": remote_address.ip if remote_address else None,
                    "remote_port": remote_address.port if remote_address else None,
                    "status": connection.status or "NONE",
                }
            )

    except (psutil.AccessDenied, OSError) as error:
        return (
            jsonify(
                {
                    "success": False,
                    "error": str(error),
                    "total_connections": 0,
                    "connections": [],
                }
            ),
            500,
        )

    return jsonify(
        {
            "success": True,
            "total_connections": len(network_connections),
            "connections": network_connections,
        }
    )


# ==========================================
# RECORD NETWORK SECURITY EVENTS
# ==========================================


@app.route("/api/network/record", methods=["POST"])
def record_network_events():

    network_response = get_network_connections()
    network_data = network_response.get_json()

    if not network_data or not network_data.get("success"):
        return (
            jsonify(
                {"success": False, "message": "Could not collect network connections"}
            ),
            500,
        )

    recorded_count = 0

    for connection in network_data.get("connections", []):

        # Record connections with a remote IP address
        if not connection.get("remote_ip"):
            continue

        save_security_event(
            event_type="NETWORK_CONNECTION",
            source="Network Investigator",
            pid=connection.get("pid"),
            process_name=connection.get("process_name"),
            executable_path=connection.get("executable_path"),
            local_ip=connection.get("local_ip"),
            local_port=connection.get("local_port"),
            remote_ip=connection.get("remote_ip"),
            remote_port=connection.get("remote_port"),
            severity="INFO",
            risk_score=0,
            reason="Network connection observed; not independently classified as suspicious.",
            details={
                "connection_type": connection.get("connection_type"),
                "status": connection.get("status"),
            },
        )

        recorded_count += 1

    return jsonify(
        {
            "success": True,
            "recorded_events": recorded_count,
            "message": "Network observations saved successfully",
        }
    )


# ==========================================
# SECURITY EVENT HISTORY API
# ==========================================


@app.route("/api/security-events")
def security_event_history():

    limit = request.args.get("limit", 100, type=int)
    limit = max(1, min(limit or 100, 500))

    events = get_security_events(limit)

    return jsonify({"success": True, "total_events": len(events), "events": events})


# ==========================================
# USER ACCESS MONITORING API
# ==========================================


@app.route("/api/access")
def get_access():

    try:

        current_user = getpass.getuser()

        active_sessions = psutil.users()

        session_count = len(active_sessions)

        if session_count > 1:

            access_status = "MULTIPLE SESSIONS DETECTED"

        else:

            access_status = "NORMAL"

        return jsonify(
            {
                "current_user": current_user,
                "active_sessions": session_count,
                "access_status": access_status,
            }
        )

    except Exception as error:

        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================
# SUSPICIOUS FILE SCAN API
# ==========================================


@app.route("/api/scan-files", methods=["POST"])
def scan_files():

    try:

        data = request.get_json(silent=True)

        scan_path = data.get("path") if data else None

        if not scan_path:

            return jsonify({"success": False, "error": "No folder path provided."}), 400

        scan_path = os.path.abspath(os.path.expanduser(scan_path))

        if not os.path.exists(scan_path):

            return (
                jsonify(
                    {"success": False, "error": "The specified path does not exist."}
                ),
                400,
            )

        if not os.path.isdir(scan_path):

            return (
                jsonify(
                    {"success": False, "error": "The specified path is not a folder."}
                ),
                400,
            )

        # ----------------------------------
        # COUNT TOTAL FILES
        # ----------------------------------

        total_files = 0

        for root, directories, files in os.walk(scan_path):

            total_files += len(files)

        # ----------------------------------
        # PERFORM SCAN
        # ----------------------------------

        results = scan_directory(scan_path)

        # ----------------------------------
        # DETERMINE HIGHEST THREAT
        # ----------------------------------

        highest_threat = "SAFE"

        for file in results:

            if file["threat_level"] == "HIGH":

                highest_threat = "HIGH"

                break

            elif file["threat_level"] == "MEDIUM" and highest_threat != "HIGH":

                highest_threat = "MEDIUM"

            elif file["threat_level"] == "LOW" and highest_threat == "SAFE":

                highest_threat = "LOW"

        # ----------------------------------
        # SAVE SCAN HISTORY
        # ----------------------------------

        save_scan(scan_path, len(results), highest_threat)

        # ----------------------------------
        # RETURN RESULTS
        # ----------------------------------

        return jsonify(
            {
                "success": True,
                "scan_path": scan_path,
                "total_files": total_files,
                "suspicious_count": len(results),
                "suspicious_files": results,
            }
        )

    except Exception as error:

        print("Scan Error:", error)

        return jsonify({"success": False, "error": f"Scan failed: {str(error)}"}), 500


# ==========================================
# QUARANTINE FILE API
# ==========================================


@app.route("/api/quarantine-file", methods=["POST"])
def quarantine_file_api():

    try:

        data = request.get_json(silent=True)

        file_path = data.get("file_path") if data else None

        if not file_path:

            return jsonify({"success": False, "message": "No file path provided."}), 400

        # Move file to quarantine
        result = quarantine_file(file_path)

        # Check whether quarantine succeeded
        if not result["success"]:

            return jsonify(result), 400

        # Get threat level sent by frontend
        threat_level = data.get("threat_level", "UNKNOWN")

        # Save quarantine action in database
        try:

            save_quarantine(
                result["original_path"],
                os.path.basename(result["quarantine_path"]),
                threat_level,
            )

            result["history_saved"] = True

        except Exception as database_error:

            print("Quarantine history error:", database_error)

            result["history_saved"] = False

            result["history_error"] = str(database_error)

        return jsonify(result)

    except Exception as error:

        return (
            jsonify({"success": False, "message": f"Quarantine failed: {str(error)}"}),
            500,
        )


# ==========================================
# RESTORE QUARANTINED FILE API
# ==========================================


@app.route("/api/restore-file", methods=["POST"])
def restore_file():

    try:

        data = request.get_json(silent=True)

        original_path = data.get("original_path") if data else None

        quarantined_name = data.get("quarantined_name") if data else None

        if not original_path or not quarantined_name:

            return (
                jsonify(
                    {
                        "success": False,
                        "message": "Required quarantine information is missing.",
                    }
                ),
                400,
            )

        # ------------------------------------------
        # FIND QUARANTINE FOLDER
        # ------------------------------------------

        project_folder = os.path.dirname(os.path.abspath(__file__))

        quarantine_folder = os.path.join(project_folder, "quarantine")

        quarantined_path = os.path.join(quarantine_folder, quarantined_name)

        # ------------------------------------------
        # CHECK QUARANTINED FILE
        # ------------------------------------------

        if not os.path.isfile(quarantined_path):

            return (
                jsonify(
                    {
                        "success": False,
                        "message": "The quarantined file could not be found.",
                    }
                ),
                404,
            )

        # ------------------------------------------
        # CHECK ORIGINAL LOCATION
        # ------------------------------------------

        original_folder = os.path.dirname(original_path)

        if not os.path.isdir(original_folder):

            return (
                jsonify(
                    {
                        "success": False,
                        "message": "The original folder no longer exists.",
                    }
                ),
                400,
            )

        # ------------------------------------------
        # NEVER OVERWRITE EXISTING FILE
        # ------------------------------------------

        if os.path.exists(original_path):

            return (
                jsonify(
                    {
                        "success": False,
                        "message": "A file already exists at the original location. "
                        "Restore was cancelled to prevent overwriting.",
                    }
                ),
                409,
            )

        # ------------------------------------------
        # RESTORE FILE
        # ------------------------------------------

        os.rename(quarantined_path, original_path)

        # ------------------------------------------
        # REMOVE QUARANTINE HISTORY RECORD
        # ------------------------------------------

        database_path = os.path.join(project_folder, "scan_history.db")

        connection = sqlite3.connect(database_path)

        cursor = connection.cursor()

        cursor.execute(
            """
            DELETE FROM quarantine
            WHERE original_path = ?
            AND quarantined_name = ?
            """,
            (original_path, quarantined_name),
        )

        connection.commit()

        connection.close()

        return jsonify(
            {
                "success": True,
                "message": "File successfully restored.",
                "original_path": original_path,
            }
        )

    except (PermissionError, FileNotFoundError, OSError, sqlite3.Error) as error:

        return (
            jsonify({"success": False, "message": f"Restore failed: {str(error)}"}),
            500,
        )


# ==========================================
# SCAN HISTORY API
# ==========================================


@app.route("/api/history")
def scan_history():

    try:

        history = get_scan_history()

        return jsonify(history)

    except Exception as error:

        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================
# FULL SYSTEM SCAN API
# ==========================================


@app.route("/api/full-scan", methods=["POST"])
def full_system_scan():

    try:

        # ----------------------------------
        # 1. SYSTEM HEALTH
        # ----------------------------------

        cpu_usage = psutil.cpu_percent(interval=1)

        ram_usage = psutil.virtual_memory().percent

        system_drive = os.environ.get("SystemDrive", "C:")

        storage_usage = psutil.disk_usage(system_drive + "\\").percent

        # ----------------------------------
        # 2. PROCESS SECURITY CHECK
        # ----------------------------------

        total_processes = 0
        suspicious_processes = []

        # Normal Windows processes that should never be
        # marked suspicious only because of CPU usage.
        trusted_processes = {
            "system idle process",
            "system",
            "registry",
            "memory compression",
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "svchost.exe",
            "explorer.exe",
        }

        for process in psutil.process_iter(
            ["pid", "name", "username", "cpu_percent", "memory_percent"]
        ):

            try:

                process_info = process.info

                total_processes += 1

                process_name = (process_info.get("name") or "").lower()

                process_cpu = process_info.get("cpu_percent")

                # Do not flag trusted Windows processes
                # merely because they use high CPU.
                if process_name in trusted_processes:
                    continue

            except (psutil.NoSuchProcess, psutil.AccessDenied):

                continue

        # ----------------------------------
        # 3. USER FOLDERS
        # ----------------------------------

        user_folder = os.path.expanduser("~")

        folders_to_scan = [
            os.path.join(user_folder, "Desktop"),
            os.path.join(user_folder, "Downloads"),
            os.path.join(user_folder, "Documents"),
        ]

        # Keep only existing folders
        folders_to_scan = [
            folder for folder in folders_to_scan if os.path.isdir(folder)
        ]

        # ----------------------------------
        # 4. EXCLUDED FOLDERS
        # ----------------------------------

        project_folder = os.path.abspath(os.path.dirname(__file__))

        excluded_folders = []

        # Exclude current project folder
        excluded_folders.append(project_folder)

        # ----------------------------------
        # FIND BACKUP FOLDERS
        # ----------------------------------

        desktop_folder = os.path.join(user_folder, "Desktop")

        if os.path.isdir(desktop_folder):

            try:

                for item in os.listdir(desktop_folder):

                    item_path = os.path.join(desktop_folder, item)

                    if not os.path.isdir(item_path):
                        continue

                    # Exclude any Desktop folder
                    # containing the word "backup"
                    if "backup" in item.lower():

                        excluded_folders.append(os.path.abspath(item_path))

            except OSError:

                pass

        # Normalize excluded paths
        excluded_folders = [
            os.path.normcase(os.path.abspath(folder)) for folder in excluded_folders
        ]

        # ----------------------------------
        # FIND BACKUP FOLDERS ON DESKTOP
        # ----------------------------------

        desktop_folder = os.path.join(user_folder, "Desktop")

        if os.path.isdir(desktop_folder):

            try:

                for item in os.listdir(desktop_folder):

                    item_path = os.path.join(desktop_folder, item)

                    if not os.path.isdir(item_path):
                        continue

                    if "backup" in item.lower():

                        excluded_folders.append(os.path.abspath(item_path))

            except OSError:

                pass

        # Normalize excluded paths
        excluded_folders = [
            os.path.normcase(os.path.abspath(folder)) for folder in excluded_folders
        ]

        print("EXCLUDED FOLDERS:")
        for excluded in excluded_folders:
            print("  ", excluded)

        # ----------------------------------
        # 5. SCAN FILES
        # ----------------------------------

        all_suspicious_files = []

        total_files_scanned = 0

        for folder in folders_to_scan:

            folder_absolute = os.path.normcase(os.path.abspath(folder))

            # Skip excluded root folder
            if folder_absolute in excluded_folders:
                continue

            # ----------------------------------
            # COUNT FILES
            # ----------------------------------

            for root, directories, files in os.walk(folder):

                root_absolute = os.path.normcase(os.path.abspath(root))

                # Skip excluded directory
                if any(
                    root_absolute == excluded
                    or root_absolute.startswith(excluded + os.sep)
                    for excluded in excluded_folders
                ):

                    directories[:] = []

                    continue

                # Remove excluded subdirectories
                directories[:] = [
                    directory
                    for directory in directories
                    if not any(
                        os.path.normcase(os.path.abspath(os.path.join(root, directory)))
                        == excluded
                        or os.path.normcase(
                            os.path.abspath(os.path.join(root, directory))
                        ).startswith(excluded + os.sep)
                        for excluded in excluded_folders
                    )
                ]

                total_files_scanned += len(files)

            # ----------------------------------
            # PERFORM EXISTING SCAN
            # ----------------------------------

            try:

                results = scan_directory(folder, excluded_folders)

            except Exception as scan_error:

                print(f"Scan error in {folder}: " f"{scan_error}")

                results = []

            # ----------------------------------
            # REMOVE EXCLUDED RESULTS
            # ----------------------------------

            for result in results:

                file_path = result.get("file_path", "")

                if not file_path:
                    continue

                file_absolute = os.path.normcase(os.path.abspath(file_path))

                is_excluded = any(
                    file_absolute == excluded
                    or file_absolute.startswith(excluded + os.sep)
                    for excluded in excluded_folders
                )

                if not is_excluded:

                    all_suspicious_files.append(result)

        # ----------------------------------
        # 6. DETERMINE HIGHEST THREAT
        # ----------------------------------

        highest_threat = "SAFE"

        for file in all_suspicious_files:

            threat = file.get("threat_level", "SAFE")

            if threat == "HIGH":

                highest_threat = "HIGH"
                break

            elif threat == "MEDIUM" and highest_threat != "HIGH":

                highest_threat = "MEDIUM"

            elif threat == "LOW" and highest_threat == "SAFE":

                highest_threat = "LOW"

        # ----------------------------------
        # 7. SAVE SCAN HISTORY
        # ----------------------------------

        save_scan("FULL SYSTEM SCAN", len(all_suspicious_files), highest_threat)

        # ----------------------------------
        # 8. RETURN RESULTS
        # ----------------------------------

        return jsonify(
            {
                "success": True,
                "scan_type": "FULL SYSTEM SCAN",
                "folders_scanned": folders_to_scan,
                "total_files": total_files_scanned,
                "suspicious_count": len(all_suspicious_files),
                "suspicious_files": all_suspicious_files,
                "highest_threat": highest_threat,
                "system_health": {
                    "cpu": round(cpu_usage, 2),
                    "ram": round(ram_usage, 2),
                    "storage": round(storage_usage, 2),
                },
                "process_security": {
                    "total_processes": total_processes,
                    "suspicious_count": len(suspicious_processes),
                    "suspicious_processes": suspicious_processes,
                },
            }
        )

    except Exception as error:

        print("FULL SCAN ERROR:", error)

        return (
            jsonify({"success": False, "error": f"Full scan failed: {str(error)}"}),
            500,
        )


# ==========================================
# QUARANTINE HISTORY API
# ==========================================


@app.route("/api/quarantine-history")
def quarantine_history():

    try:

        history = get_quarantine_history()

        return jsonify(history)

    except Exception as error:

        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================
# AEGISAI CORRELATION ENGINE
# ==========================================


@app.route("/api/correlations")
def get_security_correlations():

    events = get_events_for_correlation(limit=1000)

    process_events = [
        event for event in events if event.get("event_type") == "PROCESS_OBSERVED"
    ]

    network_events = [
        event for event in events if event.get("event_type") == "NETWORK_CONNECTION"
    ]

    startup_events = [
        event for event in events if event.get("event_type") == "STARTUP_ENTRY"
    ]

    # Remove duplicate startup observations
    unique_startup_events = []
    seen_startup_entries = set()

    for event in startup_events:

        details = event.get("details") or {}

        startup_key = (
            (event.get("process_name") or "").lower(),
            os.path.normcase(os.path.normpath(event.get("executable_path") or "")),
            (details.get("registry_location") or "").lower(),
        )

        if startup_key in seen_startup_entries:
            continue

        seen_startup_entries.add(startup_key)
        unique_startup_events.append(event)

    startup_events = unique_startup_events

    correlations = []

    # --------------------------------------
    # RULE 1: PROCESS + NETWORK CORRELATION
    # --------------------------------------

    for process_event in process_events:

        process_pid = process_event.get("pid")

        if not process_pid:
            continue

        process_path = process_event.get("executable_path")

        if not process_path or process_path == "Unavailable":
            continue

        normalized_process_path = os.path.normcase(os.path.normpath(process_path))

        process_details = process_event.get("details") or {}
        creation_time = process_details.get("creation_time")

        for network_event in network_events:

            if network_event.get("pid") != process_pid:
                continue

            if process_event.get("process_name") != network_event.get("process_name"):
                continue

            network_path = network_event.get("executable_path")

            if not network_path or network_path == "Unavailable":
                continue

            normalized_network_path = os.path.normcase(os.path.normpath(network_path))

            # Check executable path
            if normalized_process_path != normalized_network_path:
                continue

            # Check process creation time
            if creation_time is not None:

                try:
                    network_time = datetime.fromisoformat(
                        network_event.get("event_time")
                    ).timestamp()

                    if network_time < float(creation_time):
                        continue

                except (ValueError, TypeError, OverflowError):
                    continue

            correlations.append(
                {
                    "correlation_type": "PROCESS_NETWORK",
                    "process_name": process_event.get("process_name"),
                    "pid": process_pid,
                    "executable_path": process_path,
                    "network_remote_ip": network_event.get("remote_ip"),
                    "network_remote_port": network_event.get("remote_port"),
                    "process_observed_at": process_event.get("event_time"),
                    "process_creation_time": creation_time,
                    "network_observed_at": network_event.get("event_time"),
                    "connection_status": (network_event.get("details") or {}).get(
                        "status"
                    ),
                    "connection_type": (network_event.get("details") or {}).get(
                        "connection_type"
                    ),
                    "relationship": (
                        "Process and network observations match by PID, "
                        "process name and executable path."
                    ),
                    "risk_score": 0,
                    "risk_level": "OBSERVATION",
                    "reason": (
                        "The process existed when the network connection "
                        "was observed. Network activity alone does not "
                        "indicate malicious activity."
                    ),
                    "process_event_id": process_event.get("id"),
                    "network_event_id": network_event.get("id"),
                }
            )

    # --------------------------------------
    # RULE 2: PROCESS + STARTUP CORRELATION
    # --------------------------------------

    for process_event in process_events:

        process_path = process_event.get("executable_path")

        if not process_path or process_path == "Unavailable":
            continue

        normalized_process_path = os.path.normcase(os.path.normpath(process_path))

        for startup_event in startup_events:

            startup_path = startup_event.get("executable_path")

            if not startup_path or startup_path == "Unavailable":
                continue

            normalized_startup_path = os.path.normcase(os.path.normpath(startup_path))

            if normalized_process_path != normalized_startup_path:
                continue

            correlations.append(
                {
                    "correlation_type": "PROCESS_STARTUP",
                    "process_name": process_event.get("process_name"),
                    "pid": process_event.get("pid"),
                    "executable_path": process_path,
                    "startup_entry_name": startup_event.get("process_name"),
                    "relationship": "A running process matches an executable registered in Windows startup settings.",
                    "risk_score": 0,
                    "risk_level": "OBSERVATION",
                    "reason": "A startup entry matching a running executable is a relationship to investigate, not proof of a threat.",
                    "process_event_id": process_event.get("id"),
                    "startup_event_id": startup_event.get("id"),
                }
            )

    return jsonify(
        {
            "success": True,
            "total_events_analyzed": len(events),
            "process_events": len(process_events),
            "network_events": len(network_events),
            "startup_events": len(startup_events),
            "total_correlations": len(correlations),
            "correlations": correlations,
        }
    )


# ==========================================
# AEGISAI SECURITY EVENT TIMELINE
# ==========================================


@app.route("/api/incident-timeline")
def get_incident_timeline():

    limit = request.args.get("limit", 100, type=int)
    limit = max(1, min(limit or 100, 500))

    events = get_events_for_correlation(limit=limit)

    timeline = []

    for event in events:

        timeline.append(
            {
                "event_id": event.get("id"),
                "event_time": event.get("event_time"),
                "event_type": event.get("event_type"),
                "process_name": event.get("process_name"),
                "pid": event.get("pid"),
                "executable_path": event.get("executable_path"),
                "remote_ip": event.get("remote_ip"),
                "remote_port": event.get("remote_port"),
                "severity": event.get("severity"),
                "risk_score": event.get("risk_score", 0),
                "reason": event.get("reason"),
                "details": event.get("details") or {},
            }
        )

    # Sort events from oldest to newest
    timeline.sort(key=lambda item: item.get("event_time") or "")

    return jsonify(
        {
            "success": True,
            "timeline_type": "SYSTEM_OBSERVATION_TIMELINE",
            "total_events": len(timeline),
            "message": (
                "Chronological security observations. "
                "Events are not necessarily confirmed incidents."
            ),
            "timeline": timeline,
        }
    )


# ==========================================
# AEGISAI INCIDENT INVESTIGATION API
# ==========================================


@app.route("/api/investigations")
def get_incident_investigations():

    # Get existing correlation results
    correlation_response = get_security_correlations()
    correlation_data = correlation_response.get_json()

    if not correlation_data or not correlation_data.get("success"):
        return (
            jsonify(
                {"success": False, "message": "Could not retrieve correlation results"}
            ),
            500,
        )

    correlations = correlation_data.get("correlations", [])

    # Retrieve recorded security events
    events = get_events_for_correlation(limit=1000)

    # Create event lookup using event ID
    event_lookup = {event.get("id"): event for event in events}

    investigations = []

    for correlation in correlations:

        # Collect event IDs connected by this correlation
        event_ids = [
            correlation.get("process_event_id"),
            correlation.get("network_event_id"),
            correlation.get("startup_event_id"),
        ]

        # Remove missing IDs
        event_ids = [event_id for event_id in event_ids if event_id is not None]

        # Retrieve matching evidence events
        evidence_events = []

        for event_id in event_ids:

            event = event_lookup.get(event_id)

            if event:
                evidence_events.append(
                    {
                        "event_id": event.get("id"),
                        "event_time": event.get("event_time"),
                        "event_type": event.get("event_type"),
                        "process_name": event.get("process_name"),
                        "pid": event.get("pid"),
                        "executable_path": event.get("executable_path"),
                        "remote_ip": event.get("remote_ip"),
                        "remote_port": event.get("remote_port"),
                        "reason": event.get("reason"),
                    }
                )

        # Sort evidence chronologically
        evidence_events.sort(key=lambda item: item.get("event_time") or "")

        investigation_id = (
            str(correlation.get("correlation_type"))
            + "-"
            + str(correlation.get("process_event_id"))
            + "-"
            + str(
                correlation.get("network_event_id")
                or correlation.get("startup_event_id")
            )
        )

        investigations.append(
            {
                "investigation_id": investigation_id,
                "investigation_type": correlation.get("correlation_type"),
                "status": "RELATED_OBSERVATIONS",
                "process_name": correlation.get("process_name"),
                "pid": correlation.get("pid"),
                "executable_path": correlation.get("executable_path"),
                "relationship": correlation.get("relationship"),
                "reason": correlation.get("reason"),
                "risk_score": correlation.get("risk_score", 0),
                "risk_level": correlation.get("risk_level"),
                "evidence_count": len(evidence_events),
                "evidence": evidence_events,
            }
        )

    return jsonify(
        {
            "success": True,
            "total_investigations": len(investigations),
            "message": (
                "Investigations contain correlated observations. "
                "They are not confirmed security incidents."
            ),
            "investigations": investigations,
        }
    )


# ==========================================
# AEGISAI INVESTIGATION SUMMARY
# ==========================================


@app.route("/api/investigation-summary")
def get_investigation_summary():

    # Get investigation records from existing API
    investigation_response = get_incident_investigations()
    investigation_data = investigation_response.get_json()

    if not investigation_data or not investigation_data.get("success"):
        return (
            jsonify({"success": False, "message": "Could not retrieve investigations"}),
            500,
        )

    investigations = investigation_data.get("investigations", [])

    # Count investigation types
    type_counts = {}

    # Count risk levels
    risk_counts = {"OBSERVATION": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0}

    for investigation in investigations:

        investigation_type = investigation.get("investigation_type", "UNKNOWN")

        type_counts[investigation_type] = type_counts.get(investigation_type, 0) + 1

        risk_level = investigation.get("risk_level", "UNKNOWN")

        risk_counts[risk_level] = risk_counts.get(risk_level, 0) + 1

    return jsonify(
        {
            "success": True,
            "total_investigations": len(investigations),
            "investigation_types": type_counts,
            "risk_level_counts": risk_counts,
            "message": (
                "Summary of correlated observations. "
                "Counts do not represent confirmed threats."
            ),
        }
    )


# ==========================================
# APPLICATION START
# ==========================================

if __name__ == "__main__":

    print()
    print("=" * 55)
    print("       AEGISAI")
    print("       PC SECURITY & HEALTH MONITOR")
    print("=" * 55)
    print()
    print("Dashboard:")
    print("http://127.0.0.1:5000")
    print()
    print("Press CTRL+C to stop the server.")
    print()

    app.run(host="127.0.0.1", port=5000, debug=False)
