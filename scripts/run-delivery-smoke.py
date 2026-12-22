"""Run the delivery fixture using ProtocolInteropTest's own loopback server and in-memory H2."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
from xml.etree import ElementTree as ET

BACKEND = Path(__file__).resolve().parents[1]
HARNESS = Path('src/test/java/com/digital5/ProtocolInteropTest.java')
METHOD = 'twoLibraryClientsExchangeEncryptedMessagesOverHttp'
FAIL = r'FAIL (setup|accounts|opt-in|pending-request|accept|enqueue-ack|authorized-replay|revoke|drain-after-revoke)( HTTP [1-5][0-9]{2})?'


class GateError(Exception):
    """Fixed labels only; never carry subprocess output or client data."""


def stage_sources(candidate, stage):
    def copy(root, src, dst):
        path = root / src
        if not path.is_file() or path.resolve() != path:
            raise GateError('FAIL missing or linked staging input')
        (stage / dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, stage / dst)

    # A completed handoff can be uncommitted. Never copy its secrets, server config, test results or DB.
    copy(candidate, 'pom.xml', 'pom.xml')
    for folder, suffix in [('src/main/java', '*.java'), ('src/main/resources/db/migration', '*.sql')]:
        files = sorted((candidate / folder).rglob(suffix))
        if not files:
            raise GateError('FAIL missing sources or migrations')
        for file in files:
            rel = file.relative_to(candidate)
            copy(candidate, rel, rel)
    for src in (HARNESS, HARNESS.parent / 'service' / 'TestInvites.java',
                'src/test/resources/application.properties', 'scripts/test-invites.mjs'):
        copy(candidate, src, src)
    copy(candidate, 'scripts/test-delivery-http.mjs', 'scripts/test-protocol-http.mjs')


def run(args):
    with tempfile.TemporaryDirectory(prefix='d5-delivery-') as scratch:
        stage = Path(scratch).resolve()
        stage_sources(args.backend.resolve(), stage)
        if args.stage_only:
            return 'PASS staging (no server or HTTP)'
        lib = Path(os.environ.get('SIGNAL_LIB_DIR') or (args.backend.resolve().parent / 'SignalProtocolReactLib'))
        # Use the wrapper's already-unpacked distribution if mvn isn't installed globally. Never bootstrap online.
        exe = 'mvn.cmd' if os.name == 'nt' else 'mvn'
        cached = (Path.home() / '.m2/wrapper/dists').glob(f'apache-maven-3.9.16*/**/bin/{exe}')
        mvn = shutil.which('mvn') or next((str(p) for p in sorted(cached) if os.access(p, os.X_OK)), None)
        if not lib.is_absolute() or not (lib / 'dist/index.js').is_file() or not shutil.which('node') or not mvn:
            raise GateError('FAIL need built SIGNAL_LIB_DIR, Node and offline Maven on PATH')
        result = stage / 'verdict'
        keep = ('PATH', 'HOME', 'JAVA_HOME', 'SystemRoot', 'ComSpec', 'PATHEXT', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP', 'TMPDIR')
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env.update(SIGNAL_LIB_DIR=str(lib), D5_QA_RESULT=str(result), MAVEN_SKIP_RC='1')
        settings = stage / 'settings.xml'
        settings.write_text('<settings/>', encoding='utf-8')
        # Only explicitly supplied, credential-free settings may override the empty offline settings.
        user_settings = args.maven_settings.resolve() if args.maven_settings else settings
        repo = [f'-Dmaven.repo.local={args.maven_repo.resolve()}'] if args.maven_repo else []
        proc = sp.run([mvn, '-B', '-o', '-gs', str(settings), '-s', str(user_settings), *repo,
                       f'-Dtest=ProtocolInteropTest#{METHOD}', 'test'],
                      cwd=stage, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=300)
        verdict = result.read_text('ascii') if result.is_file() else ''
        if re.fullmatch(FAIL, verdict):
            raise GateError(verdict)
        if proc.returncode or verdict != 'PASS delivery-smoke':
            raise GateError('FAIL build, harness startup or missing client PASS')
        report = ET.parse(stage / 'target/surefire-reports/TEST-com.digital5.ProtocolInteropTest.xml').getroot()
        if [report.get(k) for k in ('tests', 'failures', 'errors', 'skipped')] != ['1', '0', '0', '0'] or not any(
                case.get('name') == METHOD for case in report.findall('testcase')):
            raise GateError('FAIL expected one executed interop method; skips do not pass')
        return verdict


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backend', type=Path, nargs='?', default=BACKEND, help='completed Backend (defaults to this checkout)')
    parser.add_argument('--maven-repo', type=Path, help='offline Maven dependency cache')
    parser.add_argument('--maven-settings', type=Path, help='credential-free settings for a cache with a custom mirror ID')
    parser.add_argument('--stage-only', action='store_true', help='exercise the fixture staging without Maven or HTTP')
    try:
        print(run(parser.parse_args()))
    except GateError as e:
        raise SystemExit(str(e))
    except (OSError, ValueError, sp.SubprocessError, ET.ParseError):
        raise SystemExit('FAIL staging, build timeout or report')
