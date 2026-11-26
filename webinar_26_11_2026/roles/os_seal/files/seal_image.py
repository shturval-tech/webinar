#!/usr/bin/env python3
"""Run only as the final action on an audited disposable cloud-init build VM."""
import argparse
import os
import pwd
import re
import shutil
import stat
import subprocess
from pathlib import Path


def verify_authorized_keys(text, key_type, key_blob):
    keys = [
        line.split(maxsplit=2)[:2]
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith('#')
    ]
    expected = [key_type, key_blob]
    if expected not in keys:
        raise SystemExit('Supplied build public key is absent; sealing aborted')
    if any(key != expected for key in keys):
        raise SystemExit(
            'Unexpected authorized_keys entry; review and remove other build-user '
            'keys before sealing'
        )


def get_build_home(user, key_blob):
    if os.geteuid() != 0:
        raise SystemExit('Run as root')
    account = pwd.getpwnam(user)
    if account.pw_uid == 0 or not re.fullmatch(r'[A-Za-z0-9+/]{30,}={0,2}', key_blob):
        raise SystemExit('Invalid non-root build account or key')
    home = Path(account.pw_dir)
    if home.parent != Path('/home') or home.resolve() != home:
        raise SystemExit('This example requires a real build-user home directly under /home')
    return home


def preflight(ssh_dir_fd, key_type, key_blob):
    try:
        os.stat('authorized_keys2', dir_fd=ssh_dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise SystemExit('Unexpected authorized_keys2 file; review it before sealing')
    keys_fd = os.open(
        'authorized_keys', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=ssh_dir_fd
    )
    with os.fdopen(keys_fd, encoding='utf-8') as keys:
        if not stat.S_ISREG(os.fstat(keys.fileno()).st_mode):
            raise SystemExit('Require a regular authorized_keys file')
        verify_authorized_keys(keys.read(), key_type, key_blob)
    if Path('/etc/kubernetes/kubelet.conf').exists():
        raise SystemExit('Refusing to seal an existing Kubernetes node')
    reports = Path('/var/tmp/os-image-audit')
    if reports.is_symlink() or (reports.exists() and not reports.is_dir()):
        raise SystemExit('Unexpected report-directory type')
    for executable in ('cloud-init', 'usermod', 'shutdown'):
        if not shutil.which(executable):
            raise SystemExit(f'Required executable missing: {executable}')
    clean_help = subprocess.run(
        ['cloud-init', 'clean', '--help'], check=True, capture_output=True, text=True
    ).stdout
    if any(flag not in clean_help for flag in ('--machine-id', '--seed', '--logs')):
        raise SystemExit('This cloud-init version lacks required image-cleanup flags')
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preflight', action='store_true')
    parser.add_argument('user')
    parser.add_argument('key_type')
    parser.add_argument('key_blob')
    args = parser.parse_args()
    home = get_build_home(args.user, args.key_blob)
    ssh_dir_fd = os.open(home / '.ssh', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        reports = preflight(ssh_dir_fd, args.key_type, args.key_blob)
        if args.preflight:
            print('Build credentials and image-cleanup prerequisites checked.')
            return

        # All checks above precede cleanup. No later action requires a new SSH login.
        subprocess.run(['cloud-init', 'clean', '--logs', '--machine-id', '--seed'], check=True)
        for history in [Path('/root/.bash_history'), home / '.bash_history']:
            history.unlink(missing_ok=True)
        if reports.exists():
            shutil.rmtree(reports)
        for host_key in Path('/etc/ssh').glob('ssh_host_*_key*'):
            if host_key.is_file() or host_key.is_symlink():
                host_key.unlink()
        # Replace the temporary password hash with a lock marker.
        subprocess.run(['usermod', '-p', '!', '--', args.user], check=True)
        os.unlink('authorized_keys', dir_fd=ssh_dir_fd)
    finally:
        os.close(ssh_dir_fd)
    Path(__file__).unlink(missing_ok=True)
    subprocess.run(['shutdown', '-h', '+1'], check=True)
    print('Cleanup completed. Wait for powered-off state before capturing the image.')


if __name__ == '__main__':
    main()
