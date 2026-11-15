import errno
import socket
from concurrent.futures import ThreadPoolExecutor


def connect_one(target, port, timeout):
    try:
        with socket.create_connection((target, port), timeout=timeout):
            return {"port": port, "status": "open"}
    except (TimeoutError, socket.timeout):
        return {"port": port, "status": "timeout"}
    except ConnectionRefusedError:
        return {"port": port, "status": "closed"}
    except OSError as error:
        status = "closed" if error.errno in (errno.ECONNREFUSED, 10061) else "error"
        return {"port": port, "status": status}


def check_target(target, ports, timeout):
    with ThreadPoolExecutor(max_workers=min(8, len(ports))) as pool:
        results = list(pool.map(lambda port: connect_one(target, port, timeout), ports))
    return {"target": target, "ports": results, "method": "tcp-connect"}
