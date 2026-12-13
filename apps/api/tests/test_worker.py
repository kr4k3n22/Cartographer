from cartographer.worker.tasks import ping


def test_ping_task_runs_eagerly() -> None:
    assert ping.apply().get() == "pong"
