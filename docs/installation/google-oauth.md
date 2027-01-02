# Connecting Gmail, Drive and Calendar

> [!WARNING]
> Use a Google account created for testing. Never connect a personal or institutional mailbox: the agent can read its content.

## 1. Google Cloud project

1. Create a project in the [Google Cloud console](https://console.cloud.google.com/).
2. Enable the **Gmail API**, the **Google Drive API** and the **Google Calendar API**.
3. Configure the OAuth consent screen as *External*, in *Testing* mode, and add the test account as a test user.
4. Create an OAuth client of type **Web application** with this authorised redirect URI:

```text
http://localhost:3000/integrations/google/callback
```

The application requests these scopes: `gmail.readonly`, `gmail.send`, `gmail.modify`, `gmail.compose`, `drive.readonly`, `drive.file` and
`calendar.events`.

## 2. Configuration

In `.env`:

```dotenv
GOOGLE_OAUTH_CLIENT_ID=your-client-id
GOOGLE_OAUTH_CLIENT_SECRET=your-client-secret
GOOGLE_TOKEN_ENCRYPTION_KEY=base64-of-32-random-bytes
AGENT_DRIVE_FOLDER_ID=id-of-a-test-folder
AGENT_SEND_ALLOWLIST=address-you-control
```

Generate the encryption key:

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

```bash
openssl rand -base64 32
```

`AGENT_DRIVE_FOLDER_ID` confines the agent to one folder. `AGENT_SEND_ALLOWLIST` limits the addresses that can receive a message. When it is
empty, any address can be used after approval.

Create the folder that the overlay mounts, even if it stays empty:

```powershell
New-Item -ItemType Directory -Force local-credentials/google
```

```bash
mkdir -p local-credentials/google
```

## 3. Connect

Start the stack at [level 3](README.md#4-start), sign in as `admin`, open **Paramètres**, then **Intégrations**, and choose to connect a
Google account. The refresh token is encrypted with AES-256 before it is stored.

## Alternative for a laboratory

With an OAuth client of type *Desktop*, `scripts/google_oauth_setup.py --client-secret FILE` writes `local-credentials/google/token.json`.
It is used only when `GOOGLE_LAB_TOKEN_FALLBACK=true`. This token is **not** encrypted. The folder is ignored by Git.

## Good to know

- In *Testing* mode, Google expires refresh tokens after 7 days. Connect again when `invalid_grant` appears.
- Disconnecting from the application revokes and deletes the token. Access can also be removed from the
  [Google account page](https://myaccount.google.com/permissions).
