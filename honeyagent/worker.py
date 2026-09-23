"""Run independently: python -m honeyagent.worker. Ctrl+C stops the worker, not saved tasks."""
import logging
import os
import time
from uuid import uuid4
from .store import Store


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    store = Store(os.environ.get("DATABASE_URL", "sqlite:///.local/control-plane.db"))
    worker_id = str(uuid4())
    logging.info("Demo worker started; no network probes or host deployments are enabled")
    try:
        while True:
            try:
                store.work_once(worker_id)
            except Exception:
                logging.exception("Worker tick failed; saved state will be retried")
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Worker stopped; runs remain saved")
    finally:
        store.close()


if __name__ == "__main__":
    main()
