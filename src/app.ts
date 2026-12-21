/** Composition root: opens a workspace and wires the management services. */
import { KdfParams } from './core/vault';
import { IssuerStudio } from './issuer/studio';
import { AuthService, seedRbac } from './mgmt/auth';
import { CatalogService, seedReferenceData } from './mgmt/catalog';
import { DistributorService } from './mgmt/distributors';
import { LicensingService } from './mgmt/licensing';
import { ReportService } from './mgmt/reports';
import { SalesService } from './mgmt/sales';

export class DplsApp {
  readonly auth: AuthService;
  readonly catalog: CatalogService;
  readonly sales: SalesService;
  readonly licensing: LicensingService;
  readonly reports: ReportService;
  readonly distributors: DistributorService;

  private constructor(readonly studio: IssuerStudio) {
    const { db, audit } = studio;
    seedRbac(db);
    seedReferenceData(db);
    this.auth = new AuthService(db, audit);
    this.catalog = new CatalogService(db, audit);
    this.sales = new SalesService(db, audit, this.catalog);
    this.licensing = new LicensingService(db, audit, studio, this.catalog);
    this.reports = new ReportService(db);
    this.distributors = new DistributorService(db, audit, studio, this.catalog);
  }

  /** Create a workspace and its first super administrator. */
  static async create(
    dir: string,
    vaultPassphrase: string,
    o: { issuerId: string; issuerName: string; adminUsername: string; adminPassword: string; kdf?: KdfParams },
  ): Promise<DplsApp> {
    const studio = await IssuerStudio.init(dir, vaultPassphrase, { issuerId: o.issuerId, issuerName: o.issuerName, kdf: o.kdf, actor: 'setup' });
    const app = new DplsApp(studio);
    await app.auth.createUser(o.adminUsername, 'Administrator', o.adminPassword, ['super_admin'], 'setup');
    return app;
  }

  static async open(dir: string, vaultPassphrase: string): Promise<DplsApp> {
    return new DplsApp(await IssuerStudio.open(dir, vaultPassphrase));
  }

  close(): void {
    this.studio.close();
  }

  async closeAsync(): Promise<void> {
    await this.studio.closeAsync();
  }
}
