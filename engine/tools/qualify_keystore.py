#!/usr/bin/env python3
"""Run the real, disposable eight-process OS key-store check and save its outcome.

On macOS use a signing identity/app ID provisioned for Data Protection keychain
access. An ad-hoc probe is permitted but is not a substitute for a successful OS run.
On Linux run under a fresh dbus-run-session; the daemon uses isolated XDG directories.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--identity', default='-')
    parser.add_argument('--app-id', default='org.coppice.research.native-check')
    parser.add_argument('--output', type=Path, default=ROOT/'target/native-keystore-qualification.json')
    args = parser.parse_args()
    system = platform.system()
    feature = 'apple-keychain' if system == 'Darwin' else 'os-keyring'
    report = {'platform': system, 'qualified': False, 'feature': feature}
    daemon = None
    try:
        subprocess.run(['cargo','build','--features',feature,'--example','key_store_check','--locked','--offline'],cwd=ROOT,check=True)
        suffix = '.exe' if system == 'Windows' else ''
        original = ROOT/'target/debug/examples'/('key_store_check'+suffix)
        with tempfile.TemporaryDirectory(prefix='coppice-native-') as scratch:
            scratch = Path(scratch)
            binary = scratch/('key_store_check'+suffix)
            shutil.copy2(original,binary)
            env = os.environ.copy()
            if system == 'Darwin':
                entitlements = scratch/'entitlements.plist'
                entitlements.write_bytes(plistlib.dumps({'com.apple.application-identifier':args.app_id,'keychain-access-groups':[args.app_id]}))
                subprocess.run(['codesign','--force','--sign',args.identity,'--identifier',args.app_id,'--entitlements',str(entitlements),str(binary)],check=True,capture_output=True,text=True)
                subprocess.run(['codesign','--verify','--strict',str(binary)],check=True,capture_output=True,text=True)
                report['signing'] = 'ad-hoc probe' if args.identity == '-' else 'provided signing identity'
            elif system == 'Linux':
                if not env.get('DBUS_SESSION_BUS_ADDRESS'):
                    raise RuntimeError('run under a fresh dbus-run-session for the isolated Secret Service test')
                for variable, name in [('XDG_DATA_HOME','data'),('XDG_RUNTIME_DIR','runtime'),('GNOME_KEYRING_CONTROL','control')]:
                    directory = scratch/name
                    directory.mkdir(mode=0o700)
                    env[variable] = str(directory)
                daemon = subprocess.Popen(['gnome-keyring-daemon','--foreground','--unlock','--components=secrets','--control-directory',env['GNOME_KEYRING_CONTROL']],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,text=True)
                daemon.stdin.write('coppice-disposable-test\n')
                daemon.stdin.close()
                subprocess.run(['gdbus','wait','--session','--timeout=15','org.freedesktop.secrets'],env=env,check=True,capture_output=True,text=True,timeout=20)
            result = subprocess.run([str(binary)],env=env,capture_output=True,text=True,timeout=60)
            report.update(exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr,qualified=result.returncode == 0)
    except (OSError,RuntimeError,subprocess.SubprocessError) as error:
        report['error'] = str(error)
    finally:
        if daemon is not None:
            daemon.terminate()
            try: daemon.wait(timeout=5)
            except subprocess.TimeoutExpired: daemon.kill(); daemon.wait(timeout=5)
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    return 0 if report['qualified'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
