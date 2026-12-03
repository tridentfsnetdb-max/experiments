"""Protected network workload launched through ABAC.run()."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import time
from urllib.parse import urlsplit

from abac import ABAC
from langchain_core.runnables import RunnableLambda


async def main(operations, sizes, modes, run, url, blocked_port):
    operations = int(operations)
    sizes = json.loads(sizes)
    modes = json.loads(modes)
    run = int(run)
    blocked_port = int(blocked_port)
    # Attach to the managed runtime started by the evaluator's ABAC.run().
    abac = ABAC(workspace_root='/workspace',
                registry_path='/app/config/tool_registry.json',
                mounts_path='/tmp/no-benchmark-mounts.json', audit_logs=False,
                cache_ttl=0, cleanup_timeout=0.5, cancellation_timeout=0.2)
    security = abac.for_agent('agent_qa', {'time': 'morning'})

    async def scenario(_):
        # Route requests explicitly through the runtime's authorization proxy.
        proxy = urlsplit(os.environ['HTTP_PROXY'])
        port = urlsplit(url).port

        def connection(destination_port):
            stream = HTTPConnection(proxy.hostname, proxy.port, timeout=10)
            # CONNECT names the destination; the TCP connection goes to the proxy.
            stream.set_tunnel('localhost', destination_port)
            return stream

        def request(stream, path):
            stream.request('GET', path)
            response = stream.getresponse()
            body = response.read()
            assert response.status == 200
            return body

        # New connections include CONNECT/authorization; reuse warms up first.
        samples = []
        for size in sizes:
            payload = b'x' * size
            for mode in modes:
                stream = None
                try:
                    if mode == 'reuse':
                        # Establish and warm one tunnel outside the measured interval.
                        stream = connection(port)
                        stream.connect()
                        assert request(stream, f'/bytes/{size}?run={run}&mode=reuse&index=warmup') == payload
                    for index in range(operations):
                        path = f'/bytes/{size}?run={run}&mode={mode}&index={index}'
                        if mode == 'new':
                            stream = connection(port)
                        # Include connection setup for new streams and read the full body.
                        start = time.perf_counter_ns()
                        if mode == 'new':
                            stream.connect()
                        body = request(stream, path)
                        elapsed = time.perf_counter_ns() - start
                        # Validate payload contents after stopping the timer.
                        assert body == payload
                        samples.append({'mode': mode, 'bytes': size, 'index': index,
                                        'latency_ns': elapsed})
                        if mode == 'new':
                            stream.close()
                finally:
                    if stream is not None:
                        stream.close()

        def denied_connection(destination_port):
            stream = connection(destination_port)
            try:
                try:
                    stream.connect()
                except OSError as error:
                    # A transport failure alone is not evidence of policy enforcement.
                    assert '403' in str(error), 'Expected an explicit proxy authorization denial'
                else:
                    # Leave receiver-visible evidence if a forbidden CONNECT was admitted.
                    request(stream, '/forbidden')
                    raise AssertionError('Unauthorized connection reached destination')
            finally:
                stream.close()
        # Probe a live but unauthorized destination separately from latency samples.
        denied_connection(blocked_port)
        Path('scratch/measurements.json').write_text(json.dumps(samples))

    # Activate agent_qa for the scenario and release its identity on return.
    await security.wrap_agent(RunnableLambda(scenario)).ainvoke(None)
