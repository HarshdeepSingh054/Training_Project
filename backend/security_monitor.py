import psutil
import os
import hashlib

from backend.detection_engine import detect_double_extension, detect_random_filename

# ==========================================
# PROCESS MONITORING
# ==========================================


def get_running_processes():

    processes = []

    for process in psutil.process_iter(
        ["pid", "name", "username", "cpu_percent", "memory_percent", "exe"]
    ):

        try:

            process_info = process.info

            processes.append(
                {
                    "pid": process_info["pid"],
                    "name": process_info["name"],
                    "username": process_info["username"],
                    "exe": process_info.get("exe", ""),
                    "cpu_usage": round(process_info["cpu_percent"] or 0, 2),
                    "memory_usage": round(process_info["memory_percent"] or 0, 2),
                }
            )

        except (psutil.NoSuchProcess, psutil.AccessDenied):

            continue

    return processes


# ==========================================
# FILE HASH FUNCTION
# ==========================================


def calculate_file_hash(file_path):

    sha256_hash = hashlib.sha256()

    try:

        with open(file_path, "rb") as file:

            for block in iter(lambda: file.read(4096), b""):

                sha256_hash.update(block)

        return sha256_hash.hexdigest()

    except (PermissionError, FileNotFoundError, OSError):

        return None


# ==========================================
# FILE THREAT ANALYSIS
# ==========================================


def analyze_file(file_path):

    suspicious_reasons = []

    filename = os.path.basename(file_path)
    extension = os.path.splitext(filename)[1].lower()
    normalized_path = os.path.abspath(file_path).lower()

    # ==========================================
    # DETECTION CHECKS
    # ==========================================

    double_extension_detected = detect_double_extension(filename)

    random_filename_detected = detect_random_filename(filename)

    # ==========================================
    # TRUSTED WINDOWS SYSTEM LOCATIONS
    # ==========================================

    trusted_locations = [
        os.environ.get("WINDIR", r"C:\Windows").lower(),
        os.environ.get("ProgramFiles", r"C:\Program Files").lower(),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").lower(),
    ]

    is_trusted_location = any(
        normalized_path.startswith(location)
        for location in trusted_locations
        if location
    )

    # ==========================================
    # FILE EXTENSIONS
    # ==========================================

    highly_suspicious_extensions = [".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta"]

    moderately_risky_extensions = [".ps1", ".scr", ".bat", ".cmd", ".msi"]

    # ==========================================
    # EXTENSION ANALYSIS
    # ==========================================

    # Highly suspicious script types are an indicator,
    # but are NOT automatically classified as malware.
    if extension in highly_suspicious_extensions:

        suspicious_reasons.append(f"Potentially dangerous script type: {extension}")

    # Risky extensions are only considered suspicious
    # when combined with another suspicious indicator.
    elif extension in moderately_risky_extensions and double_extension_detected:

        suspicious_reasons.append(
            f"Risky executable/script type with double extension: {extension}"
        )

    # ==========================================
    # DOUBLE EXTENSION DETECTION
    # ==========================================

    if double_extension_detected:

        suspicious_reasons.append(
            "Double extension detected (possible disguised executable)"
        )

    # ==========================================
    # RANDOM FILENAME
    # ==========================================
    # Random names alone are NOT treated as threats.
    # Many legitimate installers, temporary files and
    # application files use generated names.

    # ==========================================
    # HIDDEN FILE ANALYSIS
    # ==========================================
    # Hidden files alone are NOT treated as threats.
    # Files such as .gitignore are legitimate.

    # ==========================================
    # SUSPICIOUS LOCATION ANALYSIS
    # ==========================================

    suspicious_locations = [
        os.environ.get("TEMP", "").lower(),
        os.environ.get("APPDATA", "").lower(),
        os.environ.get("LOCALAPPDATA", "").lower(),
    ]

    is_suspicious_location = False

    for location in suspicious_locations:

        if location and normalized_path.startswith(location):

            is_suspicious_location = True
            break

    # Only mention suspicious location when the file
    # is an executable/script type.
    executable_extensions = (
        highly_suspicious_extensions + moderately_risky_extensions + [".exe", ".com"]
    )

    if is_suspicious_location and extension in executable_extensions:

        suspicious_reasons.append(
            "Executable/script found in a commonly abused user-writable location"
        )

    # ==========================================
    # FILE HASH
    # ==========================================

    file_hash = calculate_file_hash(file_path)

    # ==========================================
    # THREAT SCORE
    # ==========================================

    threat_score = 0

    # Double extension is the strongest indicator
    # for this project.
    if double_extension_detected:

        threat_score += 35

    # Dangerous script extensions receive an indicator.
    if extension in highly_suspicious_extensions:

        threat_score += 30

    # Risky extensions alone are NOT enough.
    # They only receive points when combined with
    # suspicious location.
    elif extension in moderately_risky_extensions and is_suspicious_location:

        threat_score += 20

    # Suspicious location + executable
    if is_suspicious_location and extension in executable_extensions:

        threat_score += 25

    # Trusted Windows locations reduce risk.
    if is_trusted_location:

        threat_score -= 20

    if threat_score < 0:

        threat_score = 0

    # ==========================================
    # THREAT LEVEL
    # ==========================================

    if threat_score >= 60:

        threat_level = "HIGH"

    elif threat_score >= 30:

        threat_level = "MEDIUM"

    elif threat_score > 0:

        threat_level = "LOW"

    else:

        threat_level = "SAFE"

    # ==========================================
    # RETURN RESULT
    # ==========================================

    return {
        "file_name": filename,
        "file_path": file_path,
        "extension": extension,
        "sha256": file_hash,
        "threat_score": threat_score,
        "threat_level": threat_level,
        "reasons": suspicious_reasons,
    }


# ==========================================
# SUSPICIOUS FILE SCANNER
# ==========================================


def scan_directory(directory, excluded_directories=None):

    suspicious_files = []

    if excluded_directories is None:
        excluded_directories = []

    # Normalize excluded paths
    excluded_directories = [
        os.path.normcase(os.path.abspath(path)) for path in excluded_directories
    ]

    try:

        for root, directories, files in os.walk(directory):

            root_absolute = os.path.normcase(os.path.abspath(root))

            # ----------------------------------
            # SKIP EXCLUDED DIRECTORIES
            # ----------------------------------

            directories[:] = [
                directory_name
                for directory_name in directories
                if not any(
                    os.path.normcase(
                        os.path.abspath(os.path.join(root, directory_name))
                    )
                    == excluded
                    or os.path.normcase(
                        os.path.abspath(os.path.join(root, directory_name))
                    ).startswith(excluded + os.sep)
                    for excluded in excluded_directories
                )
            ]

            # Skip current root if excluded
            if any(
                root_absolute == excluded or root_absolute.startswith(excluded + os.sep)
                for excluded in excluded_directories
            ):

                continue

            # ----------------------------------
            # ANALYZE FILES
            # ----------------------------------

            for filename in files:

                file_path = os.path.join(root, filename)

                file_analysis = analyze_file(file_path)

                if file_analysis["threat_score"] > 0:

                    suspicious_files.append(file_analysis)

    except (PermissionError, OSError):

        pass

    return suspicious_files


# ==========================================
# SAFE FILE QUARANTINE
# ==========================================


def quarantine_file(file_path):

    try:

        if not os.path.exists(file_path):

            return {"success": False, "message": "File does not exist"}

        # Create quarantine folder inside project
        project_folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        quarantine_folder = os.path.join(project_folder, "quarantine")

        os.makedirs(quarantine_folder, exist_ok=True)

        # Get filename
        filename = os.path.basename(file_path)

        # Destination inside quarantine folder
        destination = os.path.join(quarantine_folder, filename)

        # Avoid overwriting files
        counter = 1

        while os.path.exists(destination):

            name, extension = os.path.splitext(filename)

            destination = os.path.join(
                quarantine_folder, f"{name}_{counter}{extension}"
            )

            counter += 1

        # Move file to quarantine
        os.rename(file_path, destination)

        return {
            "success": True,
            "message": "File moved to quarantine",
            "original_path": file_path,
            "quarantine_path": destination,
        }

    except (PermissionError, FileNotFoundError, OSError) as error:

        return {"success": False, "message": str(error)}


# ==========================================
# SECURITY ANALYSIS
# ==========================================


def analyze_security():

    processes = get_running_processes()

    suspicious_processes = []

    windows_processes = {
        "svchost.exe",
        "explorer.exe",
        "lsass.exe",
        "winlogon.exe",
        "services.exe",
        "csrss.exe",
        "smss.exe",
        "taskhostw.exe",
        "spoolsv.exe",
    }

    windows_folder = os.environ.get("WINDIR", r"C:\Windows").lower()

    for process in processes:

        process_name = (process.get("name") or "").lower()

        process_path = (process.get("exe") or "").lower()

        # Fake Windows process detection
        if (
            process_name in windows_processes
            and process_path
            and not process_path.startswith(windows_folder)
        ):

            suspicious_processes.append(
                {
                    "process": process["name"],
                    "reason": "Windows system process running from suspicious location",
                    "path": process_path,
                }
            )

    return {
        "total_processes": len(processes),
        "suspicious_processes": suspicious_processes,
        "suspicious_count": len(suspicious_processes),
    }


# ==========================================
# TEST
# ==========================================

if __name__ == "__main__":

    result = analyze_security()

    print("===================================")

    print("       SECURITY MONITOR")

    print("===================================")

    print("Total Running Processes:", result["total_processes"])

    print("Suspicious Processes:", result["suspicious_count"])

    print("===================================")
