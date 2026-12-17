# Banking System Demo

This is a local banking simulation. It is not connected to a bank and must not
be used for real money or sensitive financial records.

## Build and run

Requires Java 25 or newer (the Java LTS release targeted by this project) and Maven:

```powershell
mvn package
java -jar target\banking-system-1.0.0.jar
```

The application opens its Swing interface by default. Run with `--console` to
use the terminal interface:

```powershell
java -jar target\banking-system-1.0.0.jar --console
```

Run the Java tests with:

```powershell
mvn test
```

The interface includes separate customer and admin dashboards, transaction,
loan, and scheduled-transfer tables, and charts for balance history and
monthly outgoing transactions.

## Web version

The Flask web app runs alongside the Java app and stores its data separately
in `web\banking_web.db`. It supports registration and login, multiple checking,
savings, and business accounts, deposits and withdrawals, internal and
scheduled transfers, account freeze/close controls, monthly savings interest,
amortized loans with repayment schedules, transaction charts, and monthly CSV
statements. The first web registrant is an Administrator and can suspend or
reactivate customer access; later registrants are Customers. This local
version does not synchronize with the Java database.

Requires Python 3.10 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m web.app
```

Open `http://127.0.0.1:5000` in a browser. Use `BANKING_WEB_DATABASE` to select
another web database path, `BANKING_WEB_NAME` to change the displayed bank name
(default `Northstar Banking`), `BANKING_WEB_SECRET` to set a persistent session
secret, `BANKING_WEB_HOST` to change the bind address (default `127.0.0.1`),
`BANKING_WEB_SAVINGS_APY` to set the demo savings APY, and
`BANKING_WEB_LOAN_APR` to set the demo loan APR. Defaults are 2% APY, 8% APR,
and 12 months. Due interest, repayments, and scheduled transfers are processed
when a user signs in or opens the dashboard. For automated tests, run:

```powershell
python -m unittest discover -s web -p "test_*.py"
```

### Email password recovery

The web app supports verified recovery email addresses and one-time password
reset links that expire after one hour. Email delivery requires an SMTP provider.
Configure `BANKING_WEB_PUBLIC_URL`, `BANKING_WEB_SMTP_HOST`,
`BANKING_WEB_SMTP_PORT` (usually `587`), `BANKING_WEB_SMTP_USERNAME`,
`BANKING_WEB_SMTP_PASSWORD`, `BANKING_WEB_SMTP_FROM`, and
`BANKING_WEB_SMTP_STARTTLS` (`true` by default). Set these in the hosting
provider's environment settings; keep SMTP credentials private and never add
them to the repository.

On Render, `render.yaml` defines the public URL and prompts for the SMTP
settings. Existing accounts have no recovery email until the account owner
signs in, adds an address under **Account security**, and verifies it from the
email link. Users without a previously verified address cannot recover an
account they can no longer access. This demo uses temporary storage on the free
Render plan, so accounts and recovery tokens may be lost when the service
restarts. Do not use real passwords, personal information, or financial data.

### Reset a local demo password

From the project directory, run:

```powershell
python -m web.reset_password
```

Enter the username (press Enter to use `ashu_user`) and type a new password
twice when prompted. Password input is hidden and is not sent to the app. The
tool updates the database selected by `BANKING_WEB_DATABASE`, or defaults to
`web\banking_web.db`.

Set `BANKING_WEB_ENV=production` only when serving through HTTPS. Production
mode enables secure session cookies and HSTS. A persistent
`BANKING_WEB_SECRET` is required across restarts and should be kept private.

### Container deployment

```powershell
docker build -t banking-system .
docker run --rm -p 5000:5000 `
  -e BANKING_WEB_ENV=development `
  -e BANKING_WEB_SECRET=replace-with-a-random-secret `
  -v banking-data:/data `
  banking-system
```

The container health endpoints are `GET /health` and `GET /ready`. For
production containers behind HTTPS, set `BANKING_WEB_ENV=production` and
configure the database volume plus persistent secret.

### Open the web app on a phone

1. Connect the phone and PC to the same trusted Wi-Fi network.
2. In the PowerShell window where you run the app, set the host and start it:

   ```powershell
   $env:BANKING_WEB_HOST = "0.0.0.0"
   python -m web.app
   ```

3. Run `ipconfig` on the PC and find its IPv4 address under the active Wi-Fi
   adapter (for example, `192.168.1.23`).
4. On the phone, open `http://192.168.1.23:5000`, replacing that example with
   the PC's address.

If Windows Firewall asks, allow Python on **Private networks only**. This demo
uses HTTP without TLS: keep it on a trusted private network, don't forward the
port on your router or expose it to the internet, and don't use real passwords
or financial data. The default `127.0.0.1` setting remains local to the PC.

### Install the web app on a phone

The web app includes installable PWA support. To install it from Chrome on
Android, first serve it from an HTTPS address, open that address in Chrome, then
choose **Install app** from the browser menu. You can also use **Add to Home
screen** where that option is shown.

The local `http://192.168...` phone address above is not a secure context, so
Chrome will not offer full PWA installation from it. PWA installation needs a
valid HTTPS site (or localhost on the same device). The service worker does not
cache account pages or API responses, so the app still needs a network
connection and does not store banking data for offline use.

### Deploy a free demo to Render

The root `render.yaml` defines a free Docker web service with HTTPS, a generated
session secret, and the `/ready` health check. To create it, push the repository
to GitHub, sign in to Render, choose **New → Blueprint**, connect this
repository, and apply the `render.yaml` configuration. Render will provide the
HTTPS URL to open on the phone.

The free service uses temporary storage. Its demo accounts can be erased when
Render restarts or redeploys the service, and free instances may sleep when idle.
Do not enter real financial or personal information. Persistent storage requires
a paid Render disk or a separately configured database; this setup does not
enable paid resources.

The SQLite database is created as `banking.db` in the current working
directory. Choose another location with a Java system property:

```powershell
java "-Dbanking.database.path=C:\data\banking.db" -jar target\banking-system-1.0.0.jar
```

## Demo financial rules

- Savings accounts earn 2% APY, credited monthly for completed calendar months.
- Checking and business accounts earn no interest.
- Loans use an 8% APR and a 12-month amortization schedule by default.
- Scheduled one-time or monthly transfers are processed when the app starts.
- Due loan installments are debited at startup when the linked account is active
  and has sufficient funds. Unpaid installments remain due for a later run.
- Customers can freeze/unfreeze accounts, close eligible zero-balance accounts,
  and export monthly transaction statements as CSV.

Rates and the default loan term can be changed with Java properties:

```powershell
java "-Dbanking.savings.apy=0.025" "-Dbanking.loan.apr=0.075" "-Dbanking.loan.termMonths=24" -jar target\banking-system-1.0.0.jar
```

Rates are decimal fractions (for example, `0.025` means 2.5%); supported loan
terms are 1-60 months. These sample rates and calculations are for demonstration
only. SQLite data is not encrypted at rest.
