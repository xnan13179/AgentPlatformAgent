import threading
from .collector import Collector
from .config import WorkerSettings


def main():
    collector = Collector(WorkerSettings.load())
    stopped = threading.Event()
    print('TraceGrid collector started; outbound connection to control center.', flush=True)
    try:
        collector.serve(stopped)
    except KeyboardInterrupt:
        stopped.set()


if __name__ == '__main__':
    main()
