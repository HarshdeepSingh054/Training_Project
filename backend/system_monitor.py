import psutil
import platform
from datetime import datetime


def get_system_health():
    """
    Collects basic computer health information.
    """

    # CPU usage
    cpu_usage = psutil.cpu_percent(interval=1)

    # RAM usage
    memory = psutil.virtual_memory()
    ram_usage = memory.percent

    # Storage usage
    disk = psutil.disk_usage("/")
    storage_usage = disk.percent

    # Operating system information
    operating_system = platform.system()
    operating_system_version = platform.version()

    # System uptime
    boot_time = datetime.fromtimestamp(psutil.boot_time())
    uptime = datetime.now() - boot_time

    return {
        "cpu_usage": cpu_usage,
        "ram_usage": ram_usage,
        "storage_usage": storage_usage,
        "operating_system": operating_system,
        "os_version": operating_system_version,
        "uptime": str(uptime).split(".")[0]
    }


# Test the system monitor
if __name__ == "__main__":

    system_data = get_system_health()

    print("===================================")
    print("       AI HEALTH CHECKER")
    print("       SYSTEM HEALTH REPORT")
    print("===================================")

    print(f"CPU Usage      : {system_data['cpu_usage']}%")
    print(f"RAM Usage      : {system_data['ram_usage']}%")
    print(f"Storage Usage  : {system_data['storage_usage']}%")
    print(f"Operating System: {system_data['operating_system']}")
    print(f"System Uptime  : {system_data['uptime']}")

    print("===================================")