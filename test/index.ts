// Unit tests store device keys in plain files; the keystore and interop tests opt in to DPAPI.
process.env.DPLS_KEY_PROTECTION = process.env.DPLS_KEY_PROTECTION || 'file';
import './core.test';
import './flow.test';
import './mgmt.test';
import './api.test';
import './dist.test';
import './interop.test';
import './data.test';
import './mysql.test';
import './jobs.test';
import './lease.test';
import './revocation.test';
import './backup.test';
import './java.test';
import './c.test';
import './chttp.test';
import './sdkpkg.test';
import './csqlite.test';
import './jsqlite.test';
import './android.test';
import './ceremony.test';
import './desktop.test';
import { run } from './harness';

run();
