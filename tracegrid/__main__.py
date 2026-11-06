def main():
    import sys
    if '--standalone' not in sys.argv:
        from .worker.__main__ import main as worker_main
        return worker_main()
    # Explicit legacy compatibility only. The normal collector never imports model transport.
    from .config import Settings
    from .storage.runs import RunStore
    from .model.responses import ResponsesModel
    from .model.assistant import EvidenceAssistant
    from .application.runtime import Runtime
    from .transport.http import make_server
    settings = Settings.load()
    runtime = Runtime(RunStore(settings.data_dir), EvidenceAssistant(ResponsesModel(settings)))
    server = make_server(settings, runtime)
    print(f"TraceGrid Local Agent: http://127.0.0.1:{settings.port} (authenticated, loopback only)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
