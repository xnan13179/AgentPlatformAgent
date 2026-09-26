"""Run independently: python -m honeyagent.worker. Ctrl+C stops the worker, not saved tasks."""
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
from .store import Store
from .configuration import load_local_settings


def main():
    load_local_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    store = Store(os.environ.get("DATABASE_URL", "sqlite:///.local/control-plane.db"))
    worker_id = str(uuid4())
    logging.info("Worker started; TCP collection requires configured scope and an explicit collection task")
    pool = ThreadPoolExecutor(max_workers=3)
    collection, analysis, inventory = None, None, None
    try:
        while True:
            try:
                store.work_once(worker_id)
                store.expire_agent_commands()
                if inventory is None or inventory.done():
                    if inventory:
                        try:
                            inventory.result()
                        except Exception:
                            logging.error('Inventory iteration failed; saved claim will expire')
                    inventory = pool.submit(store.inventory_once)
                if collection is None or collection.done():
                    if collection:
                        try:
                            collection.result()
                        except Exception:
                            logging.exception('Collection iteration failed; saved claim will expire')
                    collection = pool.submit(store.collect_once)
                if analysis is None or analysis.done():
                    if analysis:
                        try:
                            analysis.result()
                        except Exception:
                            logging.exception('Analysis iteration failed; saved claim will expire')
                    analysis = pool.submit(store.analyze_once)
            except Exception:
                logging.exception("Worker tick failed; saved state will be retried")
            time.sleep(1)
    except KeyboardInterrupt:
        logging.info("Worker stopped; runs remain saved")
    finally:
        pool.shutdown(wait=True)
        store.close()


if __name__ == "__main__":
    main()
