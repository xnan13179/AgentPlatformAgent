import ipaddress
import json
import platform
import socket
import subprocess


def local_inventory(scope):
    network = ipaddress.ip_network(scope)
    addresses = {"127.0.0.1"}
    notes = []
    if platform.system() == "Windows":
        command = "Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,InterfaceAlias | ConvertTo-Json -Compress"
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, timeout=15, creationflags=0x08000000)
        if result.returncode:
            notes.append("网卡信息读取失败，仅保留其他本机地址记录")
        else:
            rows = json.loads(result.stdout.lstrip("\ufeff") or "[]")
            for row in rows if isinstance(rows, list) else [rows]:
                addresses.add(row["IPAddress"])
    else:
        try:
            addresses.update(item[4][0] for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
        except OSError:
            notes.append("主机名解析失败，仅保留回环地址")
    return {"hostname": socket.gethostname(), "os": platform.platform(),
            "addresses": sorted(value for value in addresses if ipaddress.ip_address(value) in network),
            "notes": notes, "method": "本机操作系统接口"}
