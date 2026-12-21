"""python -m dpls: customer-side commands, the same as the Node CLI's client commands.

Common options: --state DIR --product CODE --root root.pub.hex [--version V] [--key-protection auto|dpapi|tpm|file]
  device-init
  request     --out FILE.req [--customer-ref REF]
  activate    --perm FILE.perm
  status
  import-rev  --rev FILE.rev
  check       [--feature F] [--table T] [--field F] [--write]
  decrypt     --in FILE.edb --out FILE
  query       --db FILE.db --asset ID --sql "SELECT ..."
  verify-pkg  --pkg FILE.pkg
  install-pkg --pkg FILE.pkg --dir INSTALL_DIR
Issuer-side helpers:
  inspect-req --req FILE.req
  vault-keys  --vault vault.cbor            (passphrase in DPLS_PASSPHRASE)
"""
import argparse
import json
import os
import re
import sys

from . import SDK_VERSION, DplsClient, DplsError
from .license import verify_activation_request


def _client(a):
    with open(a.root, 'r') as f:
        root = bytes.fromhex(f.read().strip())
    return DplsClient.initialize(a.state, a.product, a.version, [('root', root)], key_protection=a.key_protection)


def _read(p):
    with open(p, 'rb') as f:
        return f.read()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='python -m dpls', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('command')
    for opt in ('state', 'product', 'root', 'out', 'customer-ref', 'perm', 'rev', 'feature', 'table', 'field', 'in', 'db',
                'asset', 'sql', 'pkg', 'dir', 'req', 'vault'):
        ap.add_argument('--' + opt)
    ap.add_argument('--version', default='1.0.0')
    ap.add_argument('--key-protection', default='auto', choices=['auto', 'dpapi', 'tpm', 'file'])
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args(argv)
    cmd = a.command
    out = None
    try:
        if cmd == 'inspect-req':
            r = verify_activation_request(_read(a.req))
            out = {k: (v.hex() if isinstance(v, bytes) else v) for k, v in r.items()}
        elif cmd == 'vault-keys':
            from .vault import KeyVault
            out = KeyVault.open(a.vault, os.environ.get('DPLS_PASSPHRASE', '')).list()
        else:
            for need in ('state', 'product', 'root'):
                if not getattr(a, need):
                    ap.error('missing --%s' % need)
            c = _client(a)
            if cmd == 'device-init':
                out = {'deviceId': c.generate_device_keys()}
            elif cmd == 'request':
                data = c.create_activation_request(a.customer_ref)
                with open(a.out, 'wb') as f:
                    f.write(data)
                out = {'deviceId': c.device_id, 'request': a.out}
            elif cmd == 'activate':
                v = c.activate_license(_read(a.perm))
                out = {'status': v.status, 'licenseId': v.payload['licenseId'], 'expiresAt': v.expires_at}
            elif cmd == 'status':
                status, code = c.get_license_status()
                out = {'status': status, 'code': code, 'deviceId': c.device_id}
                if status in ('valid', 'grace'):
                    out['license'] = {k: v for k, v in c.get_license_info().items() if not isinstance(v, bytes)}
            elif cmd == 'import-rev':
                c.import_revocation_list(_read(a.rev))
                out = {'status': c.get_license_status()[0]}
            elif cmd == 'check':
                out = {'allowed': c.check_permission(feature=a.feature, table=a.table, field=a.field, write=a.write)}
            elif cmd == 'decrypt':
                h = c.decrypt_to_file(getattr(a, 'in'), a.out)
                out = {'out': a.out, 'size': h['size']}
            elif cmd == 'query':
                # The authorizer refuses writes; VACUUM INTO is not seen by it, so only reading statements are run.
                if not re.match(r'\s*(SELECT|WITH|VALUES|PRAGMA|EXPLAIN)\b', a.sql, re.I):
                    raise ValueError('only statements that read are allowed')
                con = c.open_protected_sqlite(a.db, a.asset)
                try:
                    cur = con.execute(a.sql)
                    cols = [d[0] for d in cur.description or []]
                    out = [dict(zip(cols, row)) for row in cur.fetchall()]
                finally:
                    con.close()
            elif cmd == 'verify-pkg':
                m = c.verify_package(a.pkg, SDK_VERSION)
                out = {'packageId': m['packageId'], 'kind': m['kind'], 'version': m['version'], 'files': [f['name'] for f in m['files']]}
            elif cmd == 'install-pkg':
                out = c.apply_update(a.pkg, a.dir, SDK_VERSION)
            else:
                ap.error('unknown command %s' % cmd)
    except DplsError as e:
        print(json.dumps({'error': {'code': e.code, 'message': e.detail}}), file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, default=lambda o: o.hex() if isinstance(o, bytes) else str(o)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
