import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import httpx

from tests.fixtures.llm_pool import initial_change
from tests.unit.llm.test_registry_api import ADMIN, wire


@contextmanager
def server(database_url):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen([sys.executable, str(Path(__file__).parents[2] / 'fixtures/registry_process.py'), database_url, str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        with httpx.Client(base_url=f'http://127.0.0.1:{port}', trust_env=False, timeout=2) as client:
            for _ in range(100):
                assert process.poll() is None, 'isolated API process exited'
                try:
                    if client.get('/health').status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.05)
            else:
                raise AssertionError('isolated API process startup timeout')
            yield client
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_real_api_process_restart_loads_committed_database(tmp_path):
    url = f'sqlite:///{tmp_path / "process.sqlite"}'
    with server(url) as client:
        assert not client.get('/v1/admin/llm/status', headers=ADMIN).json()['ready']
        response = client.post('/v1/admin/llm/apply', headers=ADMIN, json=wire(initial_change()))
        assert response.status_code == 200, response.text
        assert response.json()['status']['ready']
    with server(url) as client:
        response = client.get('/v1/admin/llm/status', headers=ADMIN)
        assert response.json()['version'] == response.json()['loaded_version'] == 1
        directory = client.get('/v1/llm/models', headers={'Authorization': 'Bearer dummy-client-token'}).json()
        assert {m['worker_profile'] for m in directory['models']} == {'any-pi-name'}
        assert {m['llm_model_id'] for m in directory['models']} == {'model-a', 'model-b', 'model-c'}
