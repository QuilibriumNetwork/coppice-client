#!/usr/bin/env python3
"""Sample one disposable lifecycle process on macOS. Never attaches to user applications."""
import argparse,pathlib,subprocess,sys
p=argparse.ArgumentParser();p.add_argument('devices',type=int,nargs='?',default=16);p.add_argument('--binary',default='target/release/examples/lifecycle');p.add_argument('--output',default='/tmp/coppice-lifecycle-profile.txt');a=p.parse_args()
if sys.platform!='darwin':raise SystemExit('This helper uses macOS sample; use the platform profiler on other hosts.')
path=pathlib.Path(a.output)
with path.with_suffix('.json').open('w') as stdout,path.with_suffix('.log').open('w') as stderr:
    child=subprocess.Popen([a.binary,str(a.devices)],stdout=stdout,stderr=stderr)
    try:
        sample=subprocess.run(['/usr/bin/sample',str(child.pid),'10','2','-file',str(path)],capture_output=True,text=True,timeout=30)
        if sample.returncode:
            sys.stderr.write(sample.stdout+sample.stderr)
            raise SystemExit(sample.returncode)
        result=child.wait()
    finally:
        if child.poll() is None:child.terminate();child.wait()
raise SystemExit(result)
