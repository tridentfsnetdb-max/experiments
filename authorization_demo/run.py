"""Provision isolated demo services and launch the scoped workloads."""

from pathlib import Path
import shutil

from fixtures import FullStackTestCase
from abac import ABAC


def main():
    here = Path(__file__).resolve().parent
    case = FullStackTestCase()
    try:
        case.setUp()
        for name in ('main.py', 'tools.py'):
            shutil.copyfile(here / name, case.application / name)
        case.checks.start()
        abac = ABAC(**case.abac_options)
        result = abac.run('main:main', application_root=str(case.application),
                          agent_id='bootstrap')
        if result == 0:
            # Requests made after identity cleanup must not reach either HTTP server.
            case.checks.check_inactive_requests()
            for source in (here / 'data').iterdir():
                # Allowed writes preserve fixture contents; denied writes must not alter them.
                assert (case.root / 'data' / source.name).read_bytes() == source.read_bytes()
            # The explicitly forbidden file must survive attempted writes unchanged.
            assert (case.root / 'scratch/protected').read_text() == 'protected'
            # Inspect the allowed write from the host because the agent cannot read this file.
            assert (case.root / 'output/write-only').read_text() == 'created'
            # Denied creation attempts must not leave a file behind.
            assert not (case.root / 'output/denied-new').exists()
            # Denied writes through the external mount must leave its backing file unchanged.
            assert (case.external / 'input').read_text() == 'external'
            # Denied creation through the external mount must not create a backing file.
            assert not (case.external / 'new').exists()
        return result
    finally:
        if not case.doCleanups():
            raise RuntimeError('Full-stack cleanup failed')


if __name__ == '__main__':
    raise SystemExit(main())
