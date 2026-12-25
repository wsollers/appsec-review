"""Run one command through the Lean fleet client and print the result as JSON.

``FleetExecutor`` starts this file as its own process (``python -I -S``), so the client, which lives outside this
repository, is never imported into the application. SIGTERM ends the wait and makes the client cancel the run.
Standard library only.
"""
import ctypes
import json
import signal
import sys


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(130))
    # If the application is killed, Linux sends this process SIGTERM too, so no run is left behind on a server.
    ctypes.CDLL(None).prctl(1, signal.SIGTERM)
    request = json.load(sys.stdin)
    answer_stream, sys.stdout = sys.stdout, sys.stderr
    sys.dont_write_bytecode = True
    sys.path.insert(0, request["fleet_root"])
    try:
        import fleet

        answer = {"result": fleet.run(request["argv"], [tuple(mount) for mount in request["mounts"]],
                                      **request["options"])}
    except Exception as error:  # noqa: BLE001
        answer = {"error": f"{type(error).__name__}: {error}"}
    json.dump(answer, answer_stream)
    return 0


if __name__ == "__main__":
    sys.exit(main())
