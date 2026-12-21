# -*- coding: utf-8 -*-
"""Builds userguide.pdf for DPLS 0.1.0. Run: python build_guide.py OUTPUT.pdf"""
import sys

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate, PageBreak,
                                PageTemplate, Paragraph, Preformatted, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

OUT = sys.argv[1] if len(sys.argv) > 1 else 'userguide.pdf'
VERSION = '0.1.0'
DATE = 'December 2026'

NAVY = colors.HexColor('#1F3A5F')
ACCENT = colors.HexColor('#2E6DA4')
INK = colors.HexColor('#222222')
MUTED = colors.HexColor('#5A6470')
RULE = colors.HexColor('#C9D3DE')
CODEBG = colors.HexColor('#F3F5F8')
HEADBG = colors.HexColor('#E6EDF5')
NOTEBG = colors.HexColor('#EEF5FB')
WARNBG = colors.HexColor('#FDF3E7')
WARNEDGE = colors.HexColor('#D98A1F')

ss = getSampleStyleSheet()
BODY = ParagraphStyle('body', parent=ss['Normal'], fontName='Helvetica', fontSize=10, leading=14.2, textColor=INK, spaceAfter=6)
SMALL = ParagraphStyle('small', parent=BODY, fontSize=8.6, leading=11.4, spaceAfter=0)
CELL = ParagraphStyle('cell', parent=BODY, fontSize=8.8, leading=11.8, spaceAfter=0)
CELLB = ParagraphStyle('cellb', parent=CELL, fontName='Helvetica-Bold')
H1 = ParagraphStyle('h1', parent=BODY, fontName='Helvetica-Bold', fontSize=19, leading=24, textColor=NAVY, spaceBefore=0, spaceAfter=10)
H2 = ParagraphStyle('h2', parent=BODY, fontName='Helvetica-Bold', fontSize=13, leading=17, textColor=NAVY, spaceBefore=12, spaceAfter=5, keepWithNext=1)
H3 = ParagraphStyle('h3', parent=BODY, fontName='Helvetica-Bold', fontSize=10.5, leading=14, textColor=ACCENT, spaceBefore=8, spaceAfter=3, keepWithNext=1)
BUL = ParagraphStyle('bul', parent=BODY, leftIndent=14, bulletIndent=3, spaceAfter=2.5)
NUM = ParagraphStyle('num', parent=BODY, leftIndent=18, bulletIndent=2, spaceAfter=3)
CODE = ParagraphStyle('code', parent=BODY, fontName='Courier', fontSize=8.3, leading=10.6, textColor=colors.HexColor('#1B2733'))
TOC1 = ParagraphStyle('toc1', parent=BODY, fontName='Helvetica-Bold', fontSize=10, leading=13, leftIndent=0, spaceBefore=3, spaceAfter=0)
TOC2 = ParagraphStyle('toc2', parent=BODY, fontSize=9, leading=11.5, leftIndent=16, spaceAfter=0)

story = []
_chapter = [0]
_section = [0]


class Doc(BaseDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Paragraph) and getattr(f, '_toc', None):
            level, text, key = f._toc
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=level, closed=level > 0)
            self.notify('TOCEntry', (level, text, self.page, key))


def esc(s):
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def chapter(title):
    _chapter[0] += 1
    _section[0] = 0
    story.append(PageBreak())
    text = '%d. %s' % (_chapter[0], title)
    p = Paragraph(text, H1)
    p._toc = (0, text, 'ch%d' % _chapter[0])
    story.append(p)
    story.append(Table([['']], colWidths=[170 * mm], rowHeights=[1.2], style=[('LINEABOVE', (0, 0), (-1, -1), 1.2, ACCENT)]))
    story.append(Spacer(1, 6))


def section(title):
    _section[0] += 1
    text = '%d.%d %s' % (_chapter[0], _section[0], title)
    p = Paragraph(text, H2)
    p._toc = (1, text, 'ch%d_%d' % (_chapter[0], _section[0]))
    story.append(CondPageBreak(40 * mm))
    story.append(p)


def sub(title):
    story.append(CondPageBreak(25 * mm))
    story.append(Paragraph(title, H3))


def para(text):
    story.append(Paragraph(text, BODY))


def bullets(items):
    for it in items:
        story.append(Paragraph(it, BUL, bulletText='\u2022'))
    story.append(Spacer(1, 3))


def steps(items):
    for i, it in enumerate(items, 1):
        story.append(Paragraph(it, NUM, bulletText='%d.' % i))
    story.append(Spacer(1, 3))


def code(text):
    pre = Preformatted(text.strip('\n'), CODE)
    t = Table([[pre]], colWidths=[170 * mm])
    t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), CODEBG), ('BOX', (0, 0), (-1, -1), 0.5, RULE),
                           ('LEFTPADDING', (0, 0), (-1, -1), 7), ('RIGHTPADDING', (0, 0), (-1, -1), 7),
                           ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]))
    story.append(t)
    story.append(Spacer(1, 7))


def callout(kind, text):
    label = {'note': 'Note', 'tip': 'Tip', 'important': 'Important', 'warning': 'Warning'}[kind]
    bg, edge = (WARNBG, WARNEDGE) if kind in ('important', 'warning') else (NOTEBG, ACCENT)
    p = Paragraph('<b>%s.</b> %s' % (label, text), ParagraphStyle('co', parent=BODY, spaceAfter=0))
    t = Table([[p]], colWidths=[170 * mm])
    t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), bg), ('LINEBEFORE', (0, 0), (0, -1), 3, edge),
                           ('LEFTPADDING', (0, 0), (-1, -1), 9), ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                           ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6)]))
    story.append(KeepTogether([t, Spacer(1, 8)]))


def table(header, rows, widths, mono_cols=()):
    total = sum(widths)
    ws = [w * 170.0 / total * mm for w in widths]
    data = [[Paragraph(h, CELLB) for h in header]]
    for r in rows:
        line = []
        for i, c in enumerate(r):
            if i in mono_cols:
                line.append(Paragraph('<font name="Courier" size="8.2">%s</font>' % c, CELL))
            else:
                line.append(Paragraph(c, CELL))
        data.append(line)
    t = Table(data, colWidths=ws, repeatRows=1)
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), HEADBG), ('LINEBELOW', (0, 0), (-1, 0), 0.8, ACCENT),
        ('LINEBELOW', (0, 1), (-1, -1), 0.3, RULE), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 5), ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('TOPPADDING', (0, 0), (-1, -1), 3.5), ('BOTTOMPADDING', (0, 0), (-1, -1), 3.5),
    ]))
    story.append(t)
    story.append(Spacer(1, 9))


def c(s):
    """Inline code."""
    return '<font name="Courier" size="9">%s</font>' % esc(s)


# ---------------------------------------------------------------------------------------------- page decoration

def cover(canv, doc):
    w, h = A4
    canv.saveState()
    canv.setFillColor(NAVY)
    canv.rect(0, h - 118 * mm, w, 118 * mm, stroke=0, fill=1)
    canv.setFillColor(ACCENT)
    canv.rect(0, h - 121 * mm, w, 3 * mm, stroke=0, fill=1)
    canv.setFillColor(colors.white)
    canv.setFont('Helvetica', 12)
    canv.drawString(22 * mm, h - 40 * mm, 'DPLS')
    canv.setFont('Helvetica-Bold', 30)
    canv.drawString(22 * mm, h - 62 * mm, 'User Guide')
    canv.setFont('Helvetica', 13)
    canv.drawString(22 * mm, h - 74 * mm, 'Database Protection, Licensing and Sales Management System')
    canv.setFont('Helvetica', 10.5)
    canv.drawString(22 * mm, h - 100 * mm, 'Version %s   |   %s' % (VERSION, DATE))
    canv.setFillColor(INK)
    canv.setFont('Helvetica-Bold', 11)
    y = h - 145 * mm
    canv.drawString(22 * mm, y, 'This guide is for')
    canv.setFont('Helvetica', 10.5)
    for line in ['Publisher staff who prepare, sell and license protected databases',
                 'Administrators who install, secure and back up the issuer workspace',
                 'Customer IT staff who activate licences and run a site licence server',
                 'Developers who build products on the Node, Python, Java or C SDK']:
        y -= 7 * mm
        canv.setFillColor(ACCENT)
        canv.circle(24 * mm, y + 1.2 * mm, 0.9 * mm, stroke=0, fill=1)
        canv.setFillColor(INK)
        canv.drawString(28 * mm, y, line)
    canv.setFillColor(MUTED)
    canv.setFont('Helvetica', 8.5)
    canv.drawString(22 * mm, 20 * mm, 'Works fully offline. Implements specification DPLS-SRS-001.')
    canv.restoreState()


def normal_page(canv, doc):
    w, h = A4
    canv.saveState()
    canv.setStrokeColor(RULE)
    canv.setLineWidth(0.5)
    canv.line(20 * mm, h - 14 * mm, w - 20 * mm, h - 14 * mm)
    canv.setFont('Helvetica', 8)
    canv.setFillColor(MUTED)
    canv.drawString(20 * mm, h - 11.5 * mm, 'DPLS User Guide')
    canv.drawRightString(w - 20 * mm, h - 11.5 * mm, 'Version %s' % VERSION)
    canv.line(20 * mm, 14 * mm, w - 20 * mm, 14 * mm)
    canv.drawRightString(w - 20 * mm, 9.5 * mm, 'Page %d' % doc.page)
    canv.restoreState()


# ---------------------------------------------------------------------------------------------- front matter

story.append(NextPageTemplate('normal'))
story.append(PageBreak())
story.append(Paragraph('Contents', H1))
toc = TableOfContents()
toc.levelStyles = [TOC1, TOC2]
toc.dotsMinLevel = 0
story.append(toc)

# ============================================================================================== 1
chapter('About this guide')
para('DPLS lets a data publisher sell databases without losing control of them. The publisher encrypts each product, '
     'sells it through an ordinary sales process, and issues a signed licence that unlocks the data only on the '
     'customer computers that were paid for. Everything works without an internet connection: files move between the '
     'publisher and the customer on a USB drive or over a local network.')
para('This guide explains how to install DPLS, how to run the publisher\'s daily work in the Management Studio, how '
     'customers activate and use what they bought, and how developers build the licence checks into their own '
     'software. It describes version %s.' % VERSION)

section('Who should read which chapters')
table(['Reader', 'Start with', 'Also read'], [
    ['Publisher administrator', 'Chapters 3 to 7 (installation, workspace, Management Studio, users, settings)', '16 (backups), 21 (security practices)'],
    ['Product manager, database engineer', '8 (products) and 9 (Database Studio)', '13 (packages)'],
    ['Sales staff and accountants', '10 (customers) and 11 (sales)', '15 (reports)'],
    ['Licence manager', '12 (devices and licences)', '14 (distributors), 17 (customer side)'],
    ['Customer IT staff', '17 (customer side) and 18 (site licence server)', '20 (troubleshooting)'],
    ['Software developer', '19 (SDKs)', 'Appendices A to C'],
], [30, 45, 35])

section('Conventions')
bullets([
    'Text in %s is something you type, a file name or a value shown by the program.' % c('this font'),
    'Names in <b>bold</b> are buttons, pages and fields in the Management Studio, for example <b>Record payment</b>.',
    'Command examples use the Windows command prompt unless they say otherwise. Lines that start with %s are '
    'comments. In PowerShell, set environment variables with %s instead of %s.' % (c('rem'), c('$env:NAME = "value"'), c('set NAME=value')),
    '%s stands for the folder of the portable DPLS build, for example %s.' % (c('DPLS_HOME'), c('C:\\DPLS\\dpls-0.1.0-win-x64')),
    'Money amounts are shown with their currency code, for example KES 2,500.00.',
])
callout('note', 'Notes give extra background. <b>Important</b> and <b>Warning</b> boxes mark steps where a mistake can '
        'lock you out of your data or expose it. Read those before you carry out the step.')

# ============================================================================================== 2
chapter('DPLS at a glance')
section('What DPLS does')
para('DPLS combines four jobs that are normally done in separate tools:')
bullets([
    '<b>Protect.</b> Import a database (SQLite, CSV, JSON, Excel or a MySQL dump), select the tables, columns and rows '
    'that a customer buys, and encrypt them. The result is an encrypted SQLite database (SQLCipher) or an encrypted '
    'file container (%s).' % c('.edb'),
    '<b>Sell.</b> Keep a catalogue of products, editions and prices; record customers, orders, invoices, payments '
    'and refunds; print invoices and receipts as PDF.',
    '<b>License.</b> Turn a paid order into a signed licence (%s) that is bound to the customer\'s computers. Renew, '
    'upgrade and revoke licences, and sell through distributors who work offline.' % c('.perm'),
    '<b>Use.</b> On the customer side, the DPLS SDK checks the licence and opens the protected data read-only, '
    'without writing a decrypted copy to disk. A site licence server can lend seats to workstations on a LAN.',
])

section('The main parts')
table(['Part', 'Who uses it', 'What it is'], [
    ['Issuer workspace', 'Publisher', 'A folder that holds the encrypted key vault, the encrypted management database, the audit log and the output files. Created with %s.' % c('dpls init')],
    ['Management Studio', 'Publisher staff', 'A browser application served by %s on the publisher\'s computer. It is the normal way to do daily work.' % c('dpls serve')],
    ['REST API', 'Publisher integrations', 'The same functions as the Management Studio, under %s.' % c('/api/v1')],
    ['Client SDK and CLI', 'Customers, developers', 'Node, Python, Java and C libraries, and the %s client commands, that activate licences and open protected data.' % c('dpls')],
    ['Site licence server', 'Customer IT', 'A small server on the customer\'s LAN that lends concurrent or network seats to workstations.'],
    ['Distributor tool', 'Resellers', 'A library that lets an approved distributor issue licences offline within a quota, and report the sales back.'],
], [26, 24, 70])

section('How a sale flows from start to finish')
steps([
    'The <b>database engineer</b> uploads the source data in the Database Studio and protects the part that will be sold. This creates a protected <i>asset</i>.',
    'The <b>product manager</b> defines the product, its editions (what each edition allows) and the prices.',
    'The <b>sales operator</b> records the customer and an order, and issues the invoice.',
    'The <b>accountant</b> records the payment. A receipt is produced.',
    'The <b>customer</b> installs the product, creates an activation request (%s) on each computer and sends it to the publisher.' % c('.req'),
    'The <b>licence manager</b> imports the request and issues the licence (%s), which goes back to the customer.' % c('.perm'),
    'The customer activates the licence. The product now opens the protected data on that computer only.',
    'If the licence must be withdrawn, the licence manager revokes it and sends the customer a revocation list (%s).' % c('.rev'),
])

section('Key ideas')
table(['Term', 'Meaning'], [
    ['Root key', 'The publisher\'s top-level signing key. Its public half (%s) is built into every product and is how customers know a licence is genuine. Keep the private half on an offline computer (see Keeping the root key offline).' % c('trust/root.pub.hex')],
    ['Key vault', 'An encrypted file in the workspace that holds every private key and data key. It opens only with the vault passphrase.'],
    ['Product, edition', 'A product is what you sell (for example a crop database). An edition is a variant with its own entitlements: licence type, features, tables, number of devices, validity, versions, seats.'],
    ['Asset', 'A protected database or file that belongs to a product, identified by an asset id such as %s.' % c('agri-2026.1')],
    ['Device', 'A customer computer, identified by a device id derived from keys that are created on that computer and never leave it.'],
    ['Licence (.perm)', 'A signed file stating who may use what, on which devices, until when. It carries the data keys, encrypted so that only the named devices can read them.'],
    ['Revocation list (.rev)', 'A signed list of withdrawn licences, devices and keys. Each new list includes everything in the earlier ones.'],
    ['Seat, lease', 'For concurrent and network licences: the right of one workstation to use the product for a short time, lent by a site licence server.'],
], [26, 94])

# ============================================================================================== 3
chapter('Installation')
section('System requirements')
table(['Component', 'Requirement'], [
    ['Operating system', 'Windows 10 or 11, 64-bit, for the portable build. The source build also runs on Linux and macOS with Node.js.'],
    ['Issuer workspace, Management Studio, CLI, site licence server', 'Included in the portable build (Node.js 12.22). From source: Node.js 12.17 or later.'],
    ['Browser for the Management Studio', 'A current version of Microsoft Edge, Chrome or Firefox, or the DPLS Studio desktop app included in the portable build.'],
    ['Python SDK (optional)', 'Python 3.7 or later with %s and %s; %s to open SQLCipher databases.' % (c('cryptography'), c('argon2-cffi'), c('sqlcipher3-wheels'))],
    ['Java SDK (optional)', 'Java 8 or later. No other libraries.'],
    ['C SDK (optional)', 'Prebuilt for Windows x64. To build it yourself: any C99 compiler (Zig, GCC, Clang or Microsoft Visual C++).'],
    ['Disk space', 'About 40 MB for the program (about 260 MB with the DPLS Studio desktop app), plus room for your source data, protected assets and backups (allow at least three times the size of your largest database).'],
    ['Network', 'None required. A LAN is needed only to use the Management Studio from other computers or to run a site licence server.'],
], [38, 82])

section('Installing the portable build')
para('The portable build needs no administrator rights and runs from any folder, including a USB stick. Installing it is optional. Nothing is downloaded when it runs.')
steps([
    'Copy the folder %s to the target computer, for example to %s.' % (c('dpls-0.1.0-win-x64'), c('C:\\DPLS')),
    'Check that the files arrived intact. Open PowerShell in the folder and compare the checksums with %s:' % c('SHA256SUMS.txt'),
])
code(r'''
Get-FileHash -Algorithm SHA256 .\node.exe
Get-Content .\SHA256SUMS.txt | Select-String "node.exe"
''')
steps([
    'Open a command prompt in the folder and run %s. It prints the list of commands.' % c('dpls.cmd'),
])
para('The folder contains:')
table(['Item', 'Purpose'], [
    [c('dpls.cmd'), 'The command-line program. Every command in this guide starts with it.'],
    [c('start-studio.cmd'), 'Starts the Management Studio for a workspace: %s.' % c('start-studio.cmd C:\\DPLS-Workspace')],
    [c('dpls-studio.cmd'), 'Starts the DPLS Studio desktop app (see Start the Management Studio).'],
    [c('desktop\\'), 'The DPLS Studio desktop app (Electron 22).'],
    [c('install.cmd'), 'Optional per-user installer (see the next section). %s is copied into the install folder.' % c('uninstall.ps1')],
    [c('node.exe'), 'The bundled Node.js runtime.'],
    [c('app\\'), 'The compiled program and its libraries.'],
    [c('python\\'), 'The Python SDK.'],
    [c('sdk-java\\'), 'The Java SDK, with a prebuilt %s.' % c('dpls-sdk.jar')],
    [c('sdk-c\\'), 'The C SDK: source and header, and in %s a prebuilt %s, %s and %s.' % (c('bin\\'), c('dpls-c.exe'), c('dpls.dll'), c('dpls.lib'))],
    [c('docs\\'), 'Technical documentation: architecture, REST API reference, security review.'],
    [c('SHA256SUMS.txt'), 'Checksums of every file in the folder.'],
], [30, 90])
tip = ('Add %s to the %s environment variable so that you can type %s from any folder. The examples in this guide '
       'assume you have done this.' % (c('DPLS_HOME'), c('PATH'), c('dpls')))
callout('tip', tip)

section('Installing for the current user (optional)')
para('Instead of running the folder in place, you can install it with %s. This needs no administrator rights. '
     'The installer:' % c('install.cmd'))
bullets([
    'checks every file against %s first, and stops without changing anything if a file is missing or altered;' % c('SHA256SUMS.txt'),
    'copies the program to %s;' % c('%LOCALAPPDATA%\\Programs\\DPLS\\0.1.0'),
    'adds Start-menu shortcuts: DPLS Studio (the desktop app), DPLS Management Studio, DPLS Command Prompt, DPLS User Guide and Uninstall DPLS;',
    'adds the program folder to your %s, so %s works in any new console (this replaces the tip above);' % (c('PATH'), c('dpls')),
    'adds an entry under Settings > Apps > Installed apps, from which DPLS can also be uninstalled.',
])
code(r'''
install.cmd                                  rem default locations
install.cmd -Destination D:\Apps\DPLS -NoPath     rem other folder, PATH unchanged
''')
para('Other options: %s (shortcut folder), %s (no Settings > Apps entry) and %s. To upgrade, run %s from the newer '
     'package. Workspaces, vaults, backups, client state folders, licences and device keys live outside the program '
     'folder. Neither an upgrade nor the uninstaller touches them.'
     % (c('-StartMenu DIR'), c('-NoRegister'), c('-Quiet'), c('install.cmd')))
callout('note', 'The installer and uninstaller tell Windows that PATH has changed. With many windows open this can take '
        'a minute or two. Consoles that were already open keep the old PATH.')

section('Building from source (developers)')
code(r'''
npm install
npm test                         rem compiles and runs the test suite
npm run package                  rem writes release\dpls-0.1.0-win-x64
''')

# ============================================================================================== 4
chapter('Setting up the issuer workspace')
para('The issuer workspace is the publisher\'s secure home. It holds the keys that sign every licence, so set it up '
     'on a computer that only trusted staff can reach, keep the disk encrypted (for example with BitLocker), and back '
     'it up as described in chapter 16.')

section('Choose your passphrases')
para('DPLS uses three secrets. It reads them from environment variables, never from the command line, so that other '
     'users of the computer cannot see them in the process list.')
table(['Variable', 'Used for', 'Guidance'], [
    [c('DPLS_PASSPHRASE'), 'Unlocking the key vault every time the workspace is opened.', 'At least 16 characters; a sentence of several unrelated words is good. Known only to the key custodians.'],
    [c('DPLS_ADMIN_PASSWORD'), 'The password of the first administrator account, set once by %s.' % c('dpls init'), 'At least 12 characters. The administrator can change it later.'],
    [c('DPLS_RECOVERY_PASSPHRASE'), 'Encrypting backups, and automatic backups while the Studio runs.', 'At least 16 characters, different from the vault passphrase. Store it offline (for example sealed in a safe), apart from the backups.'],
], [30, 40, 50], mono_cols=())
callout('warning', 'There is no way to recover a forgotten vault passphrase. Without it, or without a backup and its '
        'recovery passphrase, the keys are lost and no new licences can be issued for existing products.')

section('Create the workspace')
code(r'''
set DPLS_PASSPHRASE=a long vault passphrase only the custodians know
set DPLS_ADMIN_PASSWORD=first admin password
dpls init --ws C:\DPLS-Workspace --issuer-id acme --name "ACME Data Ltd" --admin admin
''')
para('%s is a short, permanent identifier for your organisation (letters, digits and hyphens). It appears in every '
     'licence. %s is the name printed for people.' % (c('--issuer-id'), c('--name')))
para('The command creates the vault, the root key and an issuer key, an encrypted management database, and the '
     'administrator account, and prints the root public key. The workspace contains:')
table(['Folder or file', 'Contents'], [
    [c('vault.cbor'), 'The encrypted key vault.'],
    [c('dpls.db'), 'The management database (customers, sales, licences), encrypted with a key from the vault.'],
    [c('audit.log'), 'A tamper-evident log of every security-relevant action.'],
    [c('trust\\root.pub.hex'), 'The root public key. Give this file to your developers: it is built into every product.'],
    [c('trust\\issuer.cert'), 'The certificate of the key that signs licences.'],
    [c('import\\'), 'Files uploaded to the Database Studio.'],
    [c('out\\'), 'Protected assets, licences, revocation lists and packages that DPLS produces.'],
    [c('backups\\'), 'Backups written from the Studio or by the scheduler.'],
], [32, 88])
callout('important', 'Clear the variables after use (%s) or close the command window, so that the passphrase does not '
        'stay in memory of an open session.' % c('set DPLS_PASSPHRASE='))

section('Start the Management Studio')
code(r'''
set DPLS_PASSPHRASE=...
set DPLS_RECOVERY_PASSPHRASE=...        rem optional: enables automatic backups
dpls serve --ws C:\DPLS-Workspace
''')
para('Or double-click %s and pass the workspace folder. The program prints the address, by default '
     '%s. Open it in a browser on the same computer. Press <b>Ctrl+C</b> in the command window to stop the server; it '
     'finishes running work, closes the database cleanly and exits.' % (c('start-studio.cmd'), c('http://127.0.0.1:7443/')))

sub('Using the DPLS Studio desktop app')
para('The portable build includes <b>DPLS Studio</b>, a desktop window for the Management Studio. Start it from the Start '
     'menu (DPLS > DPLS Studio) or with %s. It needs no command window and no environment variables:' % c('dpls-studio.cmd'))
steps([
    'Select <b>Browse...</b> and pick the workspace folder (the folder that contains %s). The app remembers the folder for next time.' % c('workspace.json'),
    'Type the vault passphrase and select <b>Unlock</b>. The app starts the Studio server in the background on a free local port, and passes it the passphrase privately, not on a command line or in an environment variable.',
    'Sign in with your Studio user name and password, as in the browser.',
])
para('<b>File > Lock</b> (Ctrl+L) stops the server and returns to the unlock screen. Closing the window does the same. '
     'Links to other web sites open in your browser, not in the app. The window cannot be used for LAN access or for '
     'automatic backups. For those, use %s as shown above.' % c('dpls serve'))
callout('note', 'The desktop app is built on Electron 22, which no longer receives security updates. It only ever shows '
        'pages from this computer, which limits the risk. If your security policy requires a supported browser engine, '
        'use %s with a current browser instead.' % c('start-studio.cmd'))

sub('Allowing other computers on the LAN')
para('By default only the computer running %s can open the Studio. To let operators use it from their own '
     'computers, listen on the LAN address and list the operators\' IP addresses explicitly:' % c('dpls serve'))
code(r'''
dpls serve --ws C:\DPLS-Workspace --host 192.168.1.20 --port 7443 ^
           --allow-clients 192.168.1.31,192.168.1.32
''')
para('Requests from any other address are refused. Open the chosen port in Windows Defender Firewall for those addresses only.')
callout('warning', 'The Studio uses plain HTTP. Use LAN mode only on a trusted office network, never across the internet '
        'or on public Wi-Fi.')

# ============================================================================================== 5
chapter('Working in the Management Studio')
section('Signing in')
para('Enter your user name and password and select <b>Sign in</b>. The session rules are:')
bullets([
    'A session ends after <b>30 minutes</b> without activity and after <b>8 hours</b> in any case. Sign in again to continue.',
    'After <b>5</b> wrong passwords the account is locked for <b>15 minutes</b>. An administrator cannot shorten the lock; wait, then try again.',
    'Changing a user\'s roles ends that user\'s open sessions immediately.',
])

section('Layout')
para('The menu on the left lists only the pages your roles allow. The top bar holds the <b>Language</b> selector '
     '(English and French are included) and the <b>Theme</b> selector (light or dark). Messages about the result of '
     'an action appear briefly in the corner of the screen; error messages stay a little longer so that you can read them.')
table(['Page', 'Used for', 'Needs permission'], [
    ['Dashboard', 'Sales totals, outstanding invoices, licences that expire soon.', c('reports.read')],
    ['Database Studio', 'Upload, convert, inspect, compare and protect databases.', c('assets.read')],
    ['Products', 'Products, editions, prices and versions.', c('products.read')],
    ['Customers', 'Customer records and their history.', c('customers.read')],
    ['Sales', 'Orders, invoices, payments, refunds, licence issue.', c('sales.read')],
    ['Devices &amp; Licences', 'Activation requests, licences, devices, revocation.', c('licenses.read')],
    ['Package Builder', 'Signed installation and update packages.', c('products.read')],
    ['Distributors', 'Resellers, quotas, kits, sales imports, commissions.', c('distributors.manage')],
    ['Reports', 'Sales, outstanding and expiry reports as CSV, Excel or PDF.', c('reports.read')],
    ['Security Audit', 'The audit log and its integrity check.', c('audit.read')],
    ['Users', 'User accounts and roles.', c('users.manage')],
    ['Settings', 'Company details, number formats, policies, backup schedule.', c('settings.manage')],
    ['Backups', 'Create, list and verify backups.', c('keys.manage')],
], [28, 62, 30])

# ============================================================================================== 6
chapter('Users and roles')
section('Built-in roles')
para('Access is granted through roles. A user can hold several roles; the permissions add up. Give each person only '
     'the roles their job needs, and keep the number of super administrators small.')
table(['Role', 'Intended for', 'Main permissions'], [
    [c('super_admin'), 'System owner', 'Everything.'],
    [c('security_admin'), 'Security officer', 'Manage users and settings, read the audit log and licences.'],
    [c('key_custodian'), 'Holder of the vault passphrase', 'Manage keys and backups, read the audit log.'],
    [c('database_engineer'), 'Data team', 'Read and protect assets, build packages.'],
    [c('product_manager'), 'Product owner', 'Edit products, editions and prices; build packages; read reports.'],
    [c('license_manager'), 'Licensing desk', 'Import activation requests; issue, renew and revoke licences.'],
    [c('sales_manager'), 'Sales lead', 'All sales work, price overrides, licence exceptions, distributors, reports.'],
    [c('sales_operator'), 'Sales desk', 'Customers, orders and invoices.'],
    [c('accountant'), 'Finance', 'Record payments and refunds; read sales and reports.'],
    [c('auditor'), 'Internal or external auditor', 'Read-only access to the audit log, reports, sales, licences, customers, products and assets.'],
], [30, 30, 60])
callout('note', 'Some rules separate duties regardless of roles. For example, the person who approves issuing a licence '
        'before payment must not be the person who created the order.')

section('Adding a user')
steps([
    'Open <b>Users</b> and, under <b>New user</b>, fill in the user name (3 to 64 letters, digits, dots, hyphens or underscores), the name and an initial password of at least 12 characters.',
    'Choose the person\'s main <b>Role</b> and select <b>Create</b>.',
    'Give the person their password through a separate channel and ask them to keep it private.',
])
para('The user list shows each account\'s roles, status and last sign-in. To give someone several roles, or to change or '
     'remove roles later, a user administrator calls %s with the full list of roles (see %s). Removing all roles '
     'removes access; the account and its history stay in the audit log.' % (c('PUT /api/v1/users/{id}/roles'), c('docs\\API.md')))
callout('tip', 'Keep key custody, licence issuing and sales in different hands. This separation of duties means no single '
        'person can both take money and create licences unnoticed.')

# ============================================================================================== 7
chapter('Settings')
para('Open <b>Settings</b> before the first sale. The page has three groups; change the fields you need and select '
     '<b>Save</b> in that group. Values are stored in the management database and every change is audited.')
table(['Setting', 'Effect'], [
    ['<b>Company</b>: name, address, tax id, email, phone', 'Printed on every invoice, receipt and report.'],
    ['<b>Company</b>: invoice footer', 'Extra text at the bottom of invoices, for example payment instructions or bank details.'],
    ['<b>Numbering</b>: invoice, order, receipt, credit note and customer numbers', 'The pattern used for new document numbers, for example the default %s, where {YYYY} is the year and {N:6} a six-digit running number. Numbers already issued never change.' % c('INV-{YYYY}-{N:6}')],
    ['<b>Automatic backups</b>: every N hours (%s)' % c('backup.interval_hours'), '0 (the default) turns automatic backups off. For example, 24 makes a backup every day while the Studio runs.'],
    ['<b>Automatic backups</b>: keep the newest N (%s)' % c('backup.keep'), 'How many automatic backups to keep (default 7). Older automatic backups are deleted; backups you make by hand are never deleted.'],
], [42, 78])
sub('Settings available through the API')
para('Two settings are changed through the REST API by a user with the %s permission:' % c('settings.manage'))
bullets([
    '%s: when %s (the default), a full refund automatically revokes the licences of that order and produces a revocation list. Set it to %s to decide case by case.' % (c('policy.revoke_on_full_refund'), c('true'), c('false')),
    '<b>Tax rules</b> (%s): a name, a rate in basis points (1600 means 16%%) and optionally a country. The rules then appear in the <b>Tax</b> list when you create an order; choose <b>No tax</b> for exempt sales.' % c('POST /api/v1/tax-rules'),
])

# ============================================================================================== 8 products
chapter('Products and editions')
section('Creating a product')
para('Open <b>Products</b>, enter a <b>Code</b> (lowercase letters, digits, dots, hyphens and underscores, for example '
     '%s) and a <b>Name</b>, and select <b>Create</b>. The code is permanent and is the product id your developers '
     'pass to the SDK.' % c('agri-crops'))

section('Editions and entitlements')
para('An edition defines what a customer receives. Every licence issued for that edition gets exactly these '
     'entitlements; staff cannot widen them when issuing a licence.')
table(['Field', 'Meaning'], [
    ['Code, name', 'For example %s / "Professional".' % c('pro')],
    ['Licence type', 'See the next table.'],
    ['Validity (days)', 'How long a licence lasts from issue. Leave empty for a perpetual licence.'],
    ['Grace days', 'Days after expiry during which the product keeps working and warns the user.'],
    ['Max devices', 'How many computers one licence may be bound to.'],
    ['Features', 'Named functions the product may enable, for example %s or %s. Your developers decide the names.' % (c('export'), c('query'))],
    ['Readable tables', 'Which tables (and optionally which columns) the licence allows.'],
    ['Datasets, geography', 'Optional limits on data sets and regions.'],
    ['Min and max version', 'The product versions the licence covers, for example 2.0.0 to 2.99.99.'],
    ['Trial', 'Marks a free trial edition. A trial with a zero price can be licensed without payment.'],
    ['Seats', 'For concurrent and network editions: how many workstations may use the product at once.'],
    ['Usage limit', 'Optional cap on counted uses (for example queries or exports).'],
], [30, 90])
table(['Licence type', 'Typical use'], [
    ['permanent', 'Bought once, no end date.'],
    ['subscription', 'Paid per period; renewed by a new order.'],
    ['trial', 'Short evaluation.'],
    ['device, user, organization, site', 'Bound to named devices, users, an organisation or a site.'],
    ['concurrent', 'A pool of seats shared by any workstations on the customer\'s LAN, up to the seat count at any moment.'],
    ['network', 'Like concurrent, served by the customer\'s site licence server.'],
    ['feature, table, record, field, geographic, version, usage', 'Licences that mainly restrict one dimension; combine with the entitlement fields above.'],
], [45, 75])
callout('important', 'Only <b>concurrent</b> and <b>network</b> editions with a seat count can be served by a site '
        'licence server. Other licence types cannot be shared over a network.')

section('Prices and versions')
para('Add one price per currency to each edition with <b>Set price</b>. Amounts are entered in the normal way and stored '
     'exactly, without rounding. Setting a new price closes the previous one; orders already placed keep their price.')
para('Record each product release under <b>Versions</b> (for example 2.1.0 with release notes). Versions are used by '
     'the Package Builder and when checking the version range of a licence.')

# ============================================================================================== 9 studio
chapter('Database Studio: preparing protected data')
para('The Database Studio turns your source data into protected assets. All work happens inside the workspace folder; '
     'nothing is sent anywhere.')

section('Uploading source files')
para('In <b>Source files</b>, choose a file and select <b>Upload</b>. Files are stored in the workspace %s folder and are '
     'never overwritten; upload under a new name to replace a file. Files up to 2 GiB are accepted.' % c('import\\'))
table(['Format', 'Notes'], [
    ['SQLite (.db, .sqlite)', 'Used as is.'],
    ['CSV, TSV', 'Read as a stream, so large files are fine. Choose the delimiter and whether the first row is a header.'],
    ['Excel (.xlsx)', 'Each worksheet becomes a table.'],
    ['JSON, NDJSON', 'An array of objects, an object of arrays, or one object per line. Up to 64 MiB; export larger data as CSV.'],
    ['MySQL dump (.sql)', 'CREATE TABLE and INSERT statements from mysqldump (MySQL or MariaDB, any of its output options), read in a stream, up to 1 GiB. '
     'Every value is kept exactly: DECIMAL columns with more than 15 digits and BIT(64) become text, and binary columns keep their bytes with or without %s. '
     'TIMESTAMP values stay in UTC, as mysqldump writes them. A BIGINT UNSIGNED value above 9223372036854775807 stops the import, because SQLite cannot hold it; '
     'change that column to DECIMAL(20,0) before dumping.' % c('--hex-blob')],
], [28, 92])

section('Converting, inspecting and comparing')
bullets([
    '<b>Convert to SQLite</b> turns a CSV, JSON, Excel or MySQL file into a SQLite database in %s. The result lists the tables, row counts and any warnings (for example values that did not fit a column type).' % c('import\\'),
    '<b>Inspect</b> shows tables, columns, indexes, relations, the integrity check result and the file\'s SHA-256 checksum. Select a table to preview its rows.',
    '<b>Compare two databases</b> shows, per table, the schema changes and the rows added, removed, changed and unchanged. Use it to check a new release against the previous one before you protect it. If the two files have no tables in common, the Studio says so.',
    '<b>Delete</b> removes a file from %s.' % c('import\\'),
])

section('Protecting data')
para('Choose a source database, the <b>Product</b>, and an <b>Asset id</b> (for example %s; it must be unique). '
     'Then choose how to protect it:' % c('agri-2026.1'))
table(['Method', 'Result', 'Use when'], [
    ['Protect selected data (SQLCipher)', 'An encrypted SQLite database. The SDK opens it read-only in memory, with no decrypted copy on disk.', 'The product queries the data with SQL. This is the usual choice.'],
    ['Encrypt a file (.edb)', 'An authenticated encrypted container for any file (maps, documents, images). Choose AES-256-GCM or ChaCha20-Poly1305.', 'The data is not a database, or the product reads whole files.'],
], [30, 50, 40])
para('With SQLCipher you can protect only part of the database: pick the tables, the columns of each table, and an '
     'optional row filter. Ship each customer only what they bought; data that is not in the file cannot leak.')
sub('Background jobs')
para('Protection runs as a background job. The <b>Jobs</b> panel shows each job\'s status (queued, running, done, failed, '
     'cancelled) and progress, and refreshes by itself. <b>Cancel</b> stops a job and removes its partial output. '
     'Finished assets appear under <b>Protected assets</b> and their files are written to %s.' % c('out\\'))
callout('note', 'Large imports run on the Studio\'s server. While a very large CSV is being converted, the Studio may '
        'respond slowly for other users.')

# ============================================================================================== 10 customers
chapter('Customers')
para('Open <b>Customers</b> to add individuals or organisations. Enter at least a name; email, phone, country and tax id '
     'are optional but appear on invoices when given. Each customer gets a code such as %s.' % c('C-000001'))
para('Selecting a customer shows their orders, licences and devices. Use the search box to find customers by name, code or email.')
sub('Removing personal data')
para('To honour a deletion request, open the customer and select <b>Anonymise customer</b>. This cannot be undone. The customer\'s personal details are removed. Invoices keep the '
     'snapshot of the details printed on them, as accounting law requires.')

# ============================================================================================== 11 sales
chapter('Sales: orders, invoices, payments and refunds')
section('The rules DPLS enforces')
bullets([
    'A licence can be issued only for an order item that is <b>paid</b>, that has an <b>approved licence exception</b>, or that is a <b>zero-price trial</b>.',
    'An order item of quantity <i>n</i> produces at most <i>n</i> licences, renewals included.',
    'Entitlements always come from the purchased edition.',
    'Invoices, payments, refunds, issued licences and revocations cannot be edited or deleted. Mistakes are corrected with new entries (for example a refund), so the record stays complete.',
])

section('Creating an order')
steps([
    'Open <b>Sales</b> and select <b>New order</b>.',
    'Choose the customer, the currency and the tax rule.',
    'Choose the edition, the quantity and any discount, and select <b>Create</b>. The edition\'s current price for that currency is used.',
    'The order is open until you invoice it. <b>Cancel order</b> is available while it has no payments.',
])
para('The Studio creates orders with one line. Orders with several lines, and unit prices that differ from the price list '
     '(which needs the %s permission), are created through %s.' % (c('sales.price_override'), c('POST /api/v1/orders')))

section('Invoicing')
para('Select <b>Issue invoice</b>. The order is frozen into an invoice with a number such as %s. Select <b>Invoice PDF</b> '
     'to download the printable invoice with your company details, the lines, tax and payments so far.' % c('INV-2026-000001'))

section('Recording payments')
para('Accountants select <b>Record payment</b> and enter the amount, the method (for example bank transfer, card, '
     'mobile money or cash) and the reference from the bank or payment provider. Partial payments are allowed; the order '
     'shows <i>partially paid</i> until the total is reached. Select <b>Receipt PDF</b> next to a payment to print its receipt.')

section('Licence exceptions')
para('Sometimes a trusted customer needs a licence before the money arrives. A sales manager can select <b>Approve licence '
     'exception</b> on an invoiced order and give a reason. The approver must be a different person from the one who '
     'created the order. The exception is recorded in the audit log.')

section('Refunds')
para('Refunds are recorded through the API (%s) by an accountant, against a payment, with an amount and a reason. '
     'When a payment is refunded in full and the refund policy is on,' % c('POST /api/v1/refunds') + ' DPLS revokes the order\'s licences and produces a new revocation list. Send that list to the '
     'customer (see chapter 12).')

# ============================================================================================== 12 licensing
chapter('Devices and licences')
section('Activation: the complete exchange')
para('Licences are bound to computers. The exchange takes one round trip and works entirely offline:')
steps([
    'The customer runs %s and then %s on each computer (chapter 17). Device keys are created on that computer and never leave it.' % (c('dpls device-init'), c('dpls request')),
    'The customer sends the %s file to you by email, USB drive or any other channel. It contains only public keys and is signed, so it cannot be altered in transit.' % c('.req'),
    'In <b>Devices &amp; Licences</b>, under <b>Import activation request (.req)</b>, choose the file, optionally enter the customer code, and select <b>Import</b>. The device appears in the <b>Devices</b> list.',
    'In <b>Sales</b>, open the paid order, choose the order item and the device, and select <b>Issue &amp; download .perm</b>.',
    'Send the %s file to the customer, who activates it with %s.' % (c('.perm'), c('dpls activate')),
])
callout('tip', 'For an order with several computers, import all the requests first, then issue one licence per device '
        'or one licence listing several devices, up to the edition\'s maximum.')

section('Renewals and upgrades')
para('To renew or upgrade, create and pay a new order for the new edition, then renew the existing licence against the '
     'new order item with %s. The new licence takes the entitlements of the new edition, keeps the same devices, replaces '
     'the old one as soon as the customer activates it, and extends the end date. If the new edition allows fewer devices, '
     'deactivate the extra devices first.' % c('POST /api/v1/licenses/renew'))

section('Revoking licences and deactivating devices')
para('Use <b>Revoke</b> next to a licence, or <b>Deactivate</b> next to a device (for example a stolen laptop), and give a '
     'reason. DPLS signs a new cumulative revocation list, stores it in %s and your browser downloads it as %s. The latest '
     'list is also available at any time from %s.' % (c('out\\'), c('revocations-000004.rev'), c('GET /api/v1/revocations/latest')))
callout('important', 'Customer computers are offline, so a revocation takes effect only when the customer imports the '
        '%s file (%s), or, for workstations on a site licence, when the site licence server has imported it. Include the '
        'latest list with every update you ship.' % (c('.rev'), c('dpls import-rev')))

section('Checking a licence')
para('The <b>Licences</b> list shows each licence\'s customer, product, status and expiry. Select <b>.perm</b> to download '
     'a licence again, for example when a customer has lost the file. To confirm that a %s file a customer sends you is '
     'genuine and current, use %s.' % (c('.perm'), c('POST /api/v1/licenses/verify')))

# ============================================================================================== 13 packages
chapter('Package Builder')
para('A package bundles the protected assets and documents of a product release into one signed file. Customers install '
     'it with the SDK, which checks the signature and every file before anything is changed.')
table(['Kind', 'Contents'], [
    ['Full (.pkg)', 'A complete installation of a version.'],
    ['Update (.upd)', 'The changes from a previous version: new and changed files, and files to remove.'],
], [25, 95])
steps([
    'Open <b>Package Builder</b> and choose the product.',
    'Choose <b>Full (.pkg)</b> or <b>Update (.upd)</b> and enter the <b>Version</b>. For an update, also enter the <b>Previous version</b>.',
    'List the <b>Asset ids</b> to include and, for updates, any files to remove from the installation.',
    'Select <b>Build &amp; sign</b>. The package is written to %s and listed on the page.' % c('out\\'),
])
para('Installation is all-or-nothing: if a file fails its check, the installed version stays as it was. Installing an '
     'older version over a newer one is refused unless the package was built to allow it.')

# ============================================================================================== 14 distributors
chapter('Distributors')
para('Distributors sell your products in their own territory and can issue licences offline. You stay in control '
     'through quotas, certificates that limit what they can sign, and the sales reports they return.')
steps([
    '<b>Create the distributor</b> on the <b>Distributors</b> page with an id, a name, territories, a commission rate and a currency.',
    '<b>Register their keys.</b> The distributor\'s tool produces a registration file. Import it under <b>Register keys</b>; DPLS issues the distributor a certificate limited to your products.',
    '<b>Set wholesale prices</b> per edition.',
    '<b>Allocate quotas</b>: the number of licences per edition and the date until which they may be issued.',
    '<b>Issue the kit.</b> Select <b>Issue &amp; download .dkit</b> with a validity in days. The kit holds the product keys, encrypted so that only that distributor can open them. Send it to the distributor.',
    '<b>Import sales.</b> The distributor sends signed %s files. Import them on the Distributors page. DPLS checks every licence again and flags sales over quota or outside the territory.' % c('.sales'),
    '<b>Commission statements.</b> Choose a month and select <b>Generate</b> to see licences sold, wholesale owed and commission.',
])
para('<b>Suspend</b> stops new kits for a distributor. Sales made before suspension can still be imported.')
callout('note', 'The distributor tool is currently provided as a programming library (%s) for integration into the '
        'distributor\'s own software. Contact your DPLS supplier for a packaged distributor application.' % c('DistributorTool'))

# ============================================================================================== 15 reports + audit
chapter('Reports and the security audit')
section('Dashboard and reports')
para('The <b>Dashboard</b> shows active, expiring, expired and revoked licences, the number of customers, products, '
     'protected assets and active devices, the money received today and this month, the amount outstanding, and the '
     'licences that expire in the next 30 days. The <b>Reports</b> page provides:')
table(['Report', 'Options'], [
    ['Sales', 'By day, month or year, for a date range.'],
    ['Outstanding', 'Invoices not yet fully paid, with amounts due.'],
    ['Expiry', 'Licences that expire within a chosen number of days, so you can offer renewals in time.'],
], [25, 95])
para('Each report can be downloaded as <b>CSV</b>, <b>Excel</b> or <b>PDF</b>.')

section('Security audit')
para('Every sign-in, key operation, licence, revocation, payment, setting change and backup is written to the audit log. '
     'Each entry is chained to the previous one with a cryptographic hash, so any change or deletion breaks the chain.')
bullets([
    'The <b>Integrity</b> panel at the top of the <b>Security Audit</b> page checks the whole chain each time you open it and shows the number of records. A failed check means the log was altered outside DPLS; restore from a backup and investigate.',
    'Filter the events by the start of the action name or by user.',
    'From the command line, %s writes a signed checkpoint of the log to %s, and %s checks it.' % (c('dpls checkpoint'), c('out\\'), c('dpls audit-verify')),
])

section('Keeping the root key offline')
para('A new workspace keeps the root key in its vault. Before you sell for real, move it to an offline computer: one '
     'that is never connected to a network. Day-to-day work does not need it. The root is used only to renew the issuer '
     'certificate (valid for five years; %s shows how long is left), to certify a new licence-signing key, and to certify '
     'a distributor key for a kit. Each of these becomes a certificate request that a person carries to the offline '
     'computer and back.' % c('dpls issuer-cert'))
steps([
    'Choose a root key file passphrase of at least 16 characters and set it in %s.' % c('DPLS_ROOT_PASSPHRASE'),
    'Run %s. The vault still holds the root.' % c(r'dpls root-export --ws C:\DPLS-Workspace --out E:\root.dplskey'),
    'Copy the file to a second drive. On the offline computer, check both copies with %s and compare the public key with %s.' % (c(r'dpls root-info --key E:\root.dplskey'), c('root.pub.hex')),
    'Run %s. DPLS removes the key only after proving that the file holds it.' % c(r'dpls root-remove --ws C:\DPLS-Workspace --key E:\root.dplskey'),
    'Keep the two drives in separate safes. Destroy, or lock away just as carefully, any backup made before this step.',
])
para('To sign a request, show it first on the offline computer with %s, compare its fingerprint with the one the Studio '
     'printed, then run the same command with %s and %s. Import the result in the Studio with %s. The Studio accepts only a '
     'certificate it asked for.' % (c('dpls root-sign --key ... --request FILE.certreq'), c('--fingerprint'), c('--out FILE.cert'), c('dpls cert-import')))
table(['Task', 'Command in the Studio'], [
    ['Renew the issuer certificate', c('dpls issuer-renew --ws DIR')],
    ['New licence-signing key', c('dpls issuer-renew --ws DIR --rotate-key')],
    ['Distributor kit', c('dpls cert-request distributor --ws DIR --distributor ID --out FILE.certreq')],
    ['Withdraw a stolen key', c('dpls revoke-key --ws DIR --key-id HEX --reason TEXT')],
], [40, 80])
callout('important', 'If the licence-signing key may have been copied, first create a new one (%s), then withdraw the old '
        'one with %s and send the new revocation list to every customer. Licences signed with the old key stop working, '
        'so reissue the ones customers still need. The full procedure is in %s.' % (c('--rotate-key'), c('dpls revoke-key'), c('docs/ROOT_KEY.md')))

# ============================================================================================== 16 backups
chapter('Backups and recovery')
para('Back up the workspace regularly and keep copies in at least two places, one of them away from the office. A '
     'backup is useless without its recovery passphrase, and the passphrase must be stored separately from the backups.')

section('What a backup contains')
para('A workspace backup (%s) holds the key vault (re-sealed under the recovery passphrase), the management database, '
     'the audit log and the trust files, optionally with the output files. Everything is encrypted and the whole file is '
     'authenticated, so a damaged or altered backup is detected.' % c('.dplsbak'))

section('Making a backup')
sub('From the Studio')
para('Open <b>Backups</b>. Under <b>New workspace backup</b>, keep or change the suggested name, enter the recovery '
     'passphrase twice, tick <b>Include generated files (out/)</b> if you want them, and select <b>Back up now</b>. The file '
     'is written to the workspace %s folder; copy it to offline media.' % c('backups\\'))
para('Under <b>Verify a backup</b>, choose a backup, enter its recovery passphrase and select <b>Verify</b>. DPLS checks '
     'that every file is intact, that the database opens and that the audit chain verifies.')
sub('Automatically')
para('Start the Studio with %s set and choose an interval under <b>Settings</b>. Automatic backups are named with the '
     'prefix %s and the oldest are pruned to the number you chose.' % (c('DPLS_RECOVERY_PASSPHRASE'), c('auto-')))
sub('From the command line')
code(r'''
set DPLS_PASSPHRASE=...
set DPLS_RECOVERY_PASSPHRASE=...
dpls backup        --ws C:\DPLS-Workspace --dest D:\Backups\2026-12-18.dplsbak
dpls backup-verify --in D:\Backups\2026-12-18.dplsbak
''')
para('Add %s to include the files in %s. %s writes only the key vault, which is small enough to keep on paper-safe media.'
     % (c('--include-outputs'), c('out\\'), c('--vault-only')))

section('Restoring')
para('Restore into a new, empty folder. The restored vault is sealed under the passphrase in %s, so you can set a new '
     'vault passphrase during recovery.' % c('DPLS_PASSPHRASE'))
code(r'''
set DPLS_RECOVERY_PASSPHRASE=the passphrase used for the backup
set DPLS_PASSPHRASE=the vault passphrase for the restored workspace
dpls restore --in D:\Backups\2026-12-18.dplsbak --ws C:\DPLS-Workspace-restored
''')
para('Check the result with %s and by signing in to the Studio, then retire the old folder.' % c('dpls audit-verify'))
callout('tip', 'Test a restore at least once a quarter on a spare computer. A backup that has never been restored is '
        'only a hope.')

# ============================================================================================== 17 customer side
chapter('Customer side: activating and using a product')
para('This chapter is for the customer\'s IT staff. Products built on DPLS usually wrap these steps in their own screens; '
     'the commands below do the same from the command line and are useful for support.')

section('Common options')
para('Every client command needs to know where to keep its state and which product it serves:')
table(['Option', 'Meaning'], [
    [c('--state DIR'), 'Folder for this computer\'s device keys, licence and revocations. Keep it on a local disk with access limited to the product\'s users.'],
    [c('--product CODE'), 'The product code from the publisher.'],
    [c('--root FILE'), 'The publisher\'s root public key file (%s), shipped with the product.' % c('root.pub.hex')],
    [c('--version V'), 'The installed product version, for example 2.1.0.'],
], [30, 90])
code(r'''
set C=--state C:\ProgramData\AgriDB --product agri --root root.pub.hex --version 2.1.0
''')

section('Activating')
code(r'''
dpls device-init %C%
dpls request  %C% --out device.req --customer-ref PO-1234
rem ... send device.req to the publisher, receive license.perm ...
dpls activate %C% --perm license.perm
dpls status   %C%
''')
para('On Windows the device keys are protected with DPAPI, so they cannot simply be copied to another computer. A '
     'licence works only on the devices it names.')
para('For stronger binding, create the keys with %s. The keys are then sealed by a key that never leaves the '
     "computer's TPM (Trusted Platform Module). The state folder is useless on any other computer, even with the same "
     'Windows account and a full backup. All SDKs accept the option (%s in Python and C, %s in Node and Java) and share '
     'the format, so state sealed by one SDK opens in the others.'
     % (c('dpls device-init %C% --key-protection tpm'), c('key_protection="tpm"'), c("keyProtection: 'tpm'")))
callout('warning', 'A TPM-sealed key cannot be backed up or moved. If the TPM is cleared, the motherboard is replaced or '
        'Windows is reinstalled, the device must be activated again with a new licence. That is why TPM sealing is '
        'opt-in and %s stays with DPAPI.' % c('auto'))

section('Using protected data')
code(r'''
dpls check   %C% --feature export
dpls check   %C% --table crops --field yield
dpls query   %C% --db agri-2026.db --asset agri-2026 ^
             --sql "SELECT name, yield FROM crops LIMIT 5"
dpls decrypt %C% --in maps.edb --out maps.zip
''')
bullets([
    '%s answers whether the licence allows a feature, table or field.' % c('check'),
    '%s opens a protected SQLCipher database read-only and runs one SELECT statement. Statements that change anything, '
    '%s, %s and most PRAGMAs are refused, so no decrypted copy can be written, and temporary data stays in memory.'
    % (c('query'), c('ATTACH'), c('VACUUM INTO')),
    '%s writes the contents of an %s container to a file. Use it only where the licence allows exporting the data.' % (c('decrypt'), c('.edb')),
])

section('Revocation lists and updates')
code(r'''
dpls import-rev %C% --rev revocations-000004.rev
''')
para('Import every revocation list the publisher sends. Lists are cumulative and can be imported in any order.')

section('Clocks and expiry')
para('Licences with an end date rely on the computer\'s clock. DPLS records the latest time it has seen; if the clock is '
     'set back by more than the allowed skew (24 hours by default), the product refuses to open data until the clock is '
     'corrected. Keep computer clocks synchronised.')

# ============================================================================================== 18 site licence
chapter('Site licence server')
para('A site licence lets several workstations share a pool of seats without each one needing its own licence. One '
     'computer on the customer\'s LAN holds the licence and runs the site licence server; workstations borrow a seat for a '
     'short time (15 minutes by default) and renew it while they work.')

section('Setting up the server computer')
steps([
    'Buy a <b>concurrent</b> or <b>network</b> edition with the required number of seats.',
    'On the server computer, activate the licence as in chapter 17.',
    'Start the server, allowing only your workstation network:',
])
code(r'''
dpls license-server %C% --allow 192.168.1.0/24 --port 7450 --lease-minutes 15
''')
table(['Option', 'Meaning'], [
    [c('--allow'), 'Required. Addresses or networks (CIDR) that may ask for seats, separated by commas.'],
    [c('--port'), 'Port to listen on (default 7450). Open it in the firewall for the allowed networks only.'],
    [c('--host'), 'Address to listen on (default all addresses).'],
    [c('--lease-minutes'), 'How long a seat is lent before it must be renewed (0.5 to 1,440 minutes). Shorter leases free the seats of crashed workstations sooner.'],
    [c('--devices'), 'Optional list of workstation device ids that may borrow seats. Recommended on networks you do not fully trust.'],
    [c('--seats-per-host'), 'How many seats one network address may hold at once (default 2).'],
], [30, 90])
para('Run the server as a Windows service or scheduled task that starts with the computer, so seats are available after a restart.')

section('Workstations')
para('Workstations need no licence of their own, only the product and the address of the server:')
code(r'''
dpls query %C% --lease-server http://licence-pc:7450 --user alice ^
           --db agri-2026.db --asset agri-2026 --sql "SELECT ..."
''')
para('In products built with the SDK, the application borrows a seat at start-up, renews it in the background and gives '
     'it back on exit. All four SDKs (Node, Python, Java and C) can do this. If every seat is in use, the user sees a message '
     'that all seats are taken (%s).' % c('DPLS_E_SEATS_EXHAUSTED'))

section('Monitoring and administration')
bullets([
    'On the server computer, open %s to see seats in use, who holds them and when they expire.' % c('http://127.0.0.1:7450/v1/status'),
    'To free a seat held by a workstation that will not return (for example a computer that was switched off), run on the server computer:',
])
code(r'''
curl -X POST -H "X-DPLS-Admin: 1" "http://127.0.0.1:7450/v1/evict?device=DEVICE_ID"
''')
bullets([
    'Import revocation lists on the server computer. Workstations receive them with their next lease.',
    'Leases are signed and their keys encrypted for each workstation, so the server can run over plain HTTP on the LAN. Still, keep it on the internal network only.',
])

# ============================================================================================== 19 SDK
chapter('For developers: the DPLS SDKs')
para('Four SDKs implement the same file formats and checks. They can share one state folder, so a product can mix '
     'languages. Every error carries the same %s code in all four.' % c('DPLS_E_...'))
table(['SDK', 'Runtime', 'Covers'], [
    ['Node.js', 'Node 12.17+', 'Everything: activation, licence checks, SQLCipher, .edb, packages, site licence leases.'],
    ['Python', 'Python 3.7+', 'Everything the Node SDK covers, plus a command line (%s).' % c('python -m dpls')],
    ['Java', 'Java 8+', 'Activation, licence checks, revocation lists, .edb decryption, site licence leases and signed packages (%s, %s). SQLCipher databases through %s, with %s next to %s.' % (c('verify-pkg'), c('install-pkg'), c('openProtectedSqlite()'), c('dpls_jni.dll'), c('dpls-sdk.jar'))],
    ['C', 'C99, DLL', 'The same scope as Java, with SQLCipher databases opened through %s and the %s command (the prebuilt DLL includes SQLite3 Multiple Ciphers). Also usable from C++, C#, Go, Rust or Python %s through %s.' % (c('dpls_open_protected_sqlite()'), c('query'), c('ctypes'), c('dpls.dll'))],
], [16, 18, 86])

section('Typical integration')
steps([
    'Embed the publisher\'s root public key (the contents of %s) in the product.' % c('root.pub.hex'),
    'At first start, if no device keys exist, create them and offer the user an activation request file.',
    'Let the user load the %s file the publisher sends, and activate it.' % c('.perm'),
    'Before each protected function, call the permission check for the feature, table or field.',
    'Open protected data only through the SDK, which keeps the decrypted data in memory.',
    'Handle the error codes (Appendix B) with clear messages, for example "Your licence expired on ...".',
])

section('Node.js')
code(r'''
// The SDK ships in the portable build under app\dist\src\sdk\client.js
const { DplsClient } = require('./dpls/app/dist/src/sdk/client');

const dpls = DplsClient.initialize({
  stateDir: 'C:/ProgramData/AgriDB', productId: 'agri', productVersion: '2.1.0',
  trustAnchors: [{ name: 'acme-root',
                   publicKey: Buffer.from(ROOT_PUBLIC_KEY_HEX, 'hex') }],
});
if (!dpls.deviceId) dpls.generateDeviceKeys();
fs.writeFileSync('device.req', dpls.createActivationRequest('PO-1234'));
dpls.activateLicense(fs.readFileSync('license.perm'));

if (dpls.checkPermission({ table: 'crops', field: 'yield' })) {
  const db = dpls.openProtectedSqlite('agri-2026.db', 'agri-2026');   // read-only
  console.log(db.prepare('SELECT name, yield FROM crops LIMIT 5').all());
  db.close();
}

// Site licence instead of a local licence:
await dpls.acquireLease('http://licence-pc:7450', 'alice');
// renew about every third of the lease time
setInterval(() => dpls.renewLease(), 5 * 60 * 1000);
process.on('exit', () => dpls.releaseLease());
''')

section('Python')
code(r'''
from dpls.sdk import DplsClient
from dpls.errors import DplsError

root = bytes.fromhex(open('root.pub.hex').read().strip())
c = DplsClient.initialize('state', 'agri', '2.1.0', [('acme-root', root)])
try:
    c.activate_license(open('license.perm', 'rb').read())
    status, code = c.get_license_status()               # ('valid', None)
    if c.check_permission(table='crops', field='yield'):
        con = c.open_protected_sqlite('agri-2026.db', 'agri-2026')
        print(con.execute('SELECT name, yield FROM crops LIMIT 5').fetchall())
except DplsError as e:
    print('Licence problem:', e.code)
''')

section('Java')
code(r'''
List<byte[]> roots = Collections.singletonList(hex(ROOT_PUBLIC_KEY_HEX));
try (DplsClient c = DplsClient.initialize(new File("state"), "agri", "2.1.0",
                                          roots)) {
    c.activateLicense(Files.readAllBytes(Paths.get("license.perm")));
    if ("valid".equals(c.getLicenseStatus())
            && c.checkPermission("query", "crops", "yield", false)) {
        byte[] data = c.readProtectedResource(new File("maps.edb"));
        try (ProtectedDatabase db = c.openProtectedSqlite(new File("crops.db"), "crops-2026")) {
            List<Map<String, Object>> rows = db.query("SELECT name FROM crops WHERE id = ?", 7);
        }
    }
} catch (DplsException e) {
    System.err.println(e.getCode());
}
''')
para('Build the jar with %s in %s. It runs a self-test of the cryptography at the end. SQLCipher databases need the '
     'native library %s, which the portable build places next to %s. Everything else in the Java SDK is pure Java.'
     % (c('build.cmd'), c('sdk-java'), c('dpls_jni.dll'), c('dpls-sdk.jar')))
para('The same jar runs in Android apps (Android 8.0 and later). There the device keys are kept by the Android Keystore '
     'by default, so a copied state folder or a reinstalled app needs a new activation. Keep the state folder in '
     'app-private storage and leave it out of Auto Backup.')
para('Handles from %s in Node accept any SQL your code gives them. If your application passes user-typed SQL to one, '
     'run only statements whose %s is true: %s and %s could otherwise write a decrypted copy. The Python and Java '
     'handles refuse such statements themselves. With the %s handle from the C SDK, check %s before running SQL you did not write.'
     % (c('openProtectedSqlite'), c('statement.readonly'), c('VACUUM INTO'), c('ATTACH'), c('sqlite3*'), c('sqlite3_stmt_readonly')))

section('C and other languages')
code(r"""
#include "dpls.h"

uint8_t root[1][32];                        /* ROOT_PUBLIC_KEY_HEX as bytes */
dpls_client *c = NULL;
dpls_license_status st;
int allowed = 0;
dpls_status rc = dpls_open(&c, "state", "agri", "2.1.0",
                           (const uint8_t (*)[32])root, 1, "auto");
if (rc == DPLS_OK) rc = dpls_activate_license(c, perm, perm_len, &st);
if (rc == DPLS_OK) rc = dpls_check_permission(c, "query", "crops", "yield",
                                              0, &allowed);
if (rc == DPLS_OK && allowed)
    rc = dpls_decrypt_to_file(c, "maps.edb", "maps.bin");
if (rc != DPLS_OK)
    fprintf(stderr, "%s: %s\n", dpls_error_code(rc), dpls_last_error(c));
dpls_close(c);
""")
para('Every function returns %s or an error code. Free what the SDK returns with %s, and decrypted data with %s, '
     'which zeroes it first. A client handle is not thread-safe: use one per thread. Programs in other languages '
     'load %s and call the same functions. %s in %s shows a complete integration.'
     % (c('DPLS_OK'), c('dpls_free'), c('dpls_free_secret'), c('dpls.dll'), c('examples\\example.c'), c('sdk-c')))
para('%s in %s has the same commands as the Java command line and is handy for checking a state folder, for example '
     '%s.' % (c('dpls-c.exe'), c('sdk-c\\bin'), c('dpls-c status --state DIR --product agri --root root.pub.hex')))

section('Management REST API')
para('Everything in the Management Studio is also available through the REST API at %s. Sign in with %s, then send '
     'the token as %s. Bodies are JSON, and money is given in minor units with a currency code (%s means KES 2,500.00). '
     'The full reference is %s in the portable build.'
     % (c('http://127.0.0.1:7443/api/v1'), c('POST /auth/login'), c('Authorization: Bearer <token>'), c('amountMinor: 250000'), c('docs\\API.md')))

# ============================================================================================== 20 troubleshooting
chapter('Troubleshooting')
table(['Symptom or code', 'Likely cause', 'What to do'], [
    ['"set DPLS_PASSPHRASE" when starting', 'The environment variable is missing in this window.', 'Set it in the same command window, then run the command again.'],
    [c('DPLS_E_VAULT_BAD_PASSPHRASE'), 'Wrong vault passphrase.', 'Check keyboard layout and Caps Lock. If it is truly lost, restore from a backup.'],
    ['"client not allowed" (403) in the browser', 'The computer is not in %s, or the Studio listens on 127.0.0.1 only.' % c('--allow-clients'), 'Restart %s with the correct %s and %s.' % (c('dpls serve'), c('--host'), c('--allow-clients'))],
    ['Account locked (423)', 'Five wrong passwords.', 'Wait 15 minutes.'],
    ['"licence cannot be issued" on an order', 'The order item is not paid and has no exception, or its quantity is used up.', 'Record the payment, ask a sales manager for an exception, or sell additional quantity.'],
    [c('DPLS_E_ISSUER_UNTRUSTED'), 'The product has a different root key from the one that signed the file.', 'Ship the correct %s from the issuer workspace.' % c('root.pub.hex')],
    [c('DPLS_E_DEVICE_UNAUTHORIZED'), 'The licence was issued for another computer, or the device keys were recreated.', 'Send a new activation request from this computer and issue a licence for it.'],
    [c('DPLS_E_PRODUCT_MISMATCH'), 'The licence is for another product.', 'Check the product code configured in the application.'],
    [c('DPLS_E_VERSION_UNSUPPORTED'), 'The installed version is outside the licence\'s range.', 'Install a covered version or sell an upgrade.'],
    [c('DPLS_E_LICENSE_EXPIRED'), 'The end date and grace period have passed.', 'Renew: new order, payment, renewed licence.'],
    [c('DPLS_E_LICENSE_REVOKED'), 'The licence or device is on an imported revocation list.', 'Contact the publisher. A new licence is needed.'],
    [c('DPLS_E_CLOCK_ROLLBACK'), 'The computer clock was set back.', 'Correct the date and time, then try again.'],
    [c('DPLS_E_SEATS_EXHAUSTED'), 'All seats of a site licence are in use, or this address already holds its maximum.', 'Wait for a seat, close the product on another workstation, or buy more seats.'],
    [c('DPLS_E_LEASE_INVALID'), 'The site licence server\'s licence is not a seat-counted network or concurrent licence, or the lease is for another workstation.', 'Check the server\'s licence and that the workstation uses the right server.'],
    ['Upload rejected as too large', 'JSON and NDJSON files are limited to 64 MiB, MySQL dumps and CSV to 1 GiB; uploads to 2 GiB.', 'Export JSON data as CSV, or split the dump per table.'],
    ['Backup verify fails', 'Wrong recovery passphrase, or the file was damaged or altered.', 'Try the passphrase again; otherwise use another copy of the backup.'],
], [44, 38, 38])

# ============================================================================================== 21 security
chapter('Security practices and limits')
section('Recommended practices')
bullets([
    'Run the issuer workspace on a dedicated computer with full-disk encryption, current updates and no unnecessary software.',
    'Give the vault passphrase to two key custodians only. Never send it by email or chat.',
    'Keep the Management Studio on 127.0.0.1, or on a trusted LAN with an explicit list of operator addresses.',
    'Ship each customer only the tables, columns and rows they bought.',
    'Back up daily, store the recovery passphrase apart from the backups, and test a restore every quarter.',
    'Review the Security Audit regularly and verify its chain.',
    'Send revocation lists with every update, and import them on site licence servers promptly.',
    'Use the %s option on site licence servers in shared or untrusted networks.' % c('--devices'),
])

section('What DPLS cannot prevent')
para('Offline licensing raises the cost of misuse but cannot make it impossible. Plan your commercial terms with these limits in mind:')
bullets([
    'A person with full control of a licensed computer can, with enough effort, extract data that the product has opened on it.',
    'Without a connection, expiry can be defeated by someone who resets the computer\'s clock and its stored state. DPLS detects simple clock changes, not a determined attacker.',
    'Offline computers learn about revocations only when someone imports the revocation list.',
    'A workstation that borrowed a seat holds the data keys during the lease; a modified workstation could keep them.',
    'The Java SDK\'s own cryptography is not constant-time, and the C SDK\'s AES uses table look-ups. Use them only where untrusted code cannot run on the same computer, or choose ChaCha20-Poly1305 for products used with the C SDK.',
])
para('A detailed review of these limits and of the security tests performed is in %s. An independent security review and '
     'penetration test are recommended before production use.' % c('docs\\SECURITY_REVIEW.md'))

# ============================================================================================== appendices
chapter('Appendix A: command reference')
para('Workspace commands need %s. Client commands need %s, %s, %s and optionally %s.'
     % (c('DPLS_PASSPHRASE'), c('--state'), c('--product'), c('--root'), c('--version')))
table(['Command', 'Options', 'Purpose'], [
    [c('init'), c('--ws DIR --issuer-id ID --name NAME [--admin USER]'), 'Create a workspace. Needs %s.' % c('DPLS_ADMIN_PASSWORD')],
    [c('serve'), c('--ws DIR [--port 7443] [--host 127.0.0.1] [--allow-clients IP,IP]'), 'Run the Management Studio and API.'],
    [c('keys'), c('--ws DIR'), 'List the keys in the vault (ids and status only).'],
    [c('checkpoint'), c('--ws DIR'), 'Write a signed audit checkpoint to %s.' % c('out\\')],
    [c('audit-verify'), c('--ws DIR'), 'Check the audit chain.'],
    [c('backup'), c('--ws DIR --dest FILE [--include-outputs] [--vault-only]'), 'Write a backup. Needs %s.' % c('DPLS_RECOVERY_PASSPHRASE')],
    [c('backup-verify'), c('--in FILE'), 'Check a backup.'],
    [c('restore'), c('--in FILE --ws NEW_DIR'), 'Rebuild a workspace from a backup.'],
    [c('inspect'), c('--in FILE.sqlite'), 'Schema, row counts, integrity and checksum of a SQLite file.'],
    [c('device-init'), '', 'Create this computer\'s device keys.'],
    [c('request'), c('--out FILE.req [--customer-ref REF]'), 'Write an activation request.'],
    [c('activate'), c('--perm FILE.perm'), 'Install a licence.'],
    [c('status'), '', 'Show the licence status.'],
    [c('import-rev'), c('--rev FILE.rev'), 'Import a revocation list.'],
    [c('check'), c('[--feature F] [--table T] [--field F]'), 'Check an entitlement.'],
    [c('decrypt'), c('--in FILE.edb --out FILE'), 'Decrypt an .edb container.'],
    [c('query'), c('--db FILE --asset ID --sql "SELECT ..."'), 'Query a protected SQLCipher database.'],
    [c('license-server'), c('--allow CIDR [--port 7450] [--host] [--lease-minutes 15] [--devices ID,ID] [--seats-per-host 2]'), 'Run a site licence server.'],
], [25, 52, 43])
para('%s, %s and %s also accept %s to borrow a seat from a site licence server.' % (c('check'), c('decrypt'), c('query'), c('--lease-server URL [--user NAME]')))

chapter('Appendix B: error codes')
table(['Code', 'Meaning'], [
    [c('DPLS_E_FORMAT_INVALID'), 'A file is damaged or not the expected type.'],
    [c('DPLS_E_FORMAT_UNSUPPORTED_VERSION'), 'A file was made by a newer DPLS version.'],
    [c('DPLS_E_SIGNATURE_INVALID'), 'A signature does not match: the file was altered.'],
    [c('DPLS_E_ISSUER_UNTRUSTED'), 'The file is not signed by a trusted publisher key, or the key may not sign this kind of file.'],
    [c('DPLS_E_KEY_UNKNOWN'), 'A key the file refers to is not available.'],
    [c('DPLS_E_KEY_REVOKED'), 'The publisher key that signed the file has been revoked.'],
    [c('DPLS_E_PRODUCT_MISMATCH'), 'The file is for another product.'],
    [c('DPLS_E_VERSION_UNSUPPORTED'), 'The product version is outside the licence\'s range.'],
    [c('DPLS_E_DEVICE_UNAUTHORIZED'), 'This computer is not named in the licence.'],
    [c('DPLS_E_LICENSE_NOT_YET_VALID'), 'The licence start date is in the future.'],
    [c('DPLS_E_LICENSE_EXPIRED'), 'The licence and its grace period have ended.'],
    [c('DPLS_E_LICENSE_REVOKED'), 'The licence or device has been revoked.'],
    [c('DPLS_E_CLOCK_ROLLBACK'), 'The computer clock was set back.'],
    [c('DPLS_E_PERMISSION_DENIED'), 'The licence does not allow this feature, table, field or usage.'],
    [c('DPLS_E_DECRYPTION_FAILED'), 'Data could not be decrypted with the available keys.'],
    [c('DPLS_E_INTEGRITY_FAILED'), 'Protected data failed its integrity check.'],
    [c('DPLS_E_VAULT_LOCKED'), 'The key vault is not open.'],
    [c('DPLS_E_VAULT_BAD_PASSPHRASE'), 'Wrong vault passphrase.'],
    [c('DPLS_E_AUDIT_CHAIN_BROKEN'), 'The audit log has been altered.'],
    [c('DPLS_E_REQUEST_INVALID'), 'A request is malformed, expired or a replay.'],
    [c('DPLS_E_LEASE_INVALID'), 'A site licence lease could not be accepted.'],
    [c('DPLS_E_SEATS_EXHAUSTED'), 'No site licence seat is free.'],
    [c('DPLS_E_IO'), 'C SDK only: a file could not be read or written.'],
    [c('DPLS_E_INVALID_ARGUMENT'), 'C SDK only: a function was called with a missing or malformed argument.'],
    [c('DPLS_E_INTERNAL'), 'C SDK only: out of memory, no random numbers available, or Windows DPAPI or the TPM failed (for example, device keys created by another Windows user). Keys sealed by the TPM of another computer give DPLS_E_DEVICE_UNAUTHORIZED in every SDK.'],
], [52, 68])

chapter('Appendix C: file types')
table(['Extension', 'Made by', 'Sent to', 'Contents'], [
    [c('.req'), 'Customer computer', 'Publisher', 'Activation request: device public keys, signed by the device.'],
    [c('.perm'), 'Publisher', 'Customer', 'Signed licence with entitlements and the data keys encrypted for each device.'],
    [c('.rev'), 'Publisher', 'Customers, site servers', 'Signed cumulative revocation list.'],
    [c('.edb'), 'Publisher', 'Customer', 'Encrypted file container.'],
    [c('.db'), 'Publisher', 'Customer', 'Protected SQLCipher database.'],
    [c('.pkg / .upd'), 'Publisher', 'Customer', 'Signed full or update package.'],
    [c('.cert'), 'Publisher', 'Inside other files', 'Certificate of a signing key, signed by the root key.'],
    [c('.dkit'), 'Publisher', 'Distributor', 'Distributor kit with quotas and encrypted product keys.'],
    [c('.sales'), 'Distributor', 'Publisher', 'Signed report of licences the distributor issued.'],
    [c('.dplsbak'), 'Publisher', 'Backup storage', 'Encrypted, authenticated workspace backup.'],
    [c('.vault'), 'Publisher', 'Backup storage', 'Key vault backup sealed under the recovery passphrase.'],
], [16, 22, 24, 58])
para('All signed files can be checked offline with nothing but the publisher\'s root public key.')

story.append(Spacer(1, 18))
story.append(Paragraph('End of the DPLS User Guide, version %s.' % VERSION, ParagraphStyle('end', parent=SMALL, textColor=MUTED, alignment=TA_CENTER)))

# ---------------------------------------------------------------------------------------------- build
doc = Doc(OUT, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=20 * mm, bottomMargin=20 * mm,
          title='DPLS User Guide', author='DPLS', subject='User guide for DPLS %s' % VERSION, creator='DPLS documentation')
frame = Frame(20 * mm, 18 * mm, 170 * mm, A4[1] - 38 * mm, id='f', leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
doc.addPageTemplates([PageTemplate(id='cover', frames=[frame], onPage=cover),
                      PageTemplate(id='normal', frames=[frame], onPage=normal_page)])
doc.multiBuild(story)
print('wrote', OUT)
