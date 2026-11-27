#!/usr/bin/env python3
"""Measure one isolated, already-built lifecycle process. Build time is excluded."""
import argparse,json,resource,subprocess,sys,time
p=argparse.ArgumentParser();p.add_argument('devices',type=int,nargs='?',default=8);p.add_argument('--binary',default='target/release/examples/lifecycle');p.add_argument('--output');a=p.parse_args()
start=time.monotonic();r=subprocess.run([a.binary,str(a.devices)],text=True,capture_output=True)
usage=resource.getrusage(resource.RUSAGE_CHILDREN)
if r.returncode:
    sys.stderr.write(r.stdout+r.stderr);raise SystemExit(r.returncode)
data=json.loads(r.stdout);data['process']={'wall_seconds':time.monotonic()-start,'user_cpu_seconds':usage.ru_utime,'system_cpu_seconds':usage.ru_stime,'peak_rss_bytes':usage.ru_maxrss*(1 if sys.platform=='darwin' else 1024),'rss_scope':'entire fixture process: all endpoints, owner and replicas; not per endpoint','network_scope':'canonical in-process RPC/repair payloads; excludes actual libp2p/TCP/IP and anonymity transport'}
s=json.dumps(data,indent=2)+'\n'
if a.output:
    with open(a.output,'w') as f:f.write(s)
else:print(s,end='')
