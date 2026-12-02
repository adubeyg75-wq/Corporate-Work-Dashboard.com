# CogexAI · Work Tracker

A single-user work-tracking dashboard for daily LinkedIn outreach.

- Check in / check out with a saved timing history
- Excel-style client log (Client Name + Message)
- One-click **Export XLSX** (real `.xlsx` file, no libraries needed)
- Password-protected sign-in
- 100% static: HTML, CSS and JavaScript. No server, no build step, no CDN.

---

## Credentials

| Field | Value |
| --- | --- |
| Name | `CogexAI` (not case-sensitive) |
| Password | `Lemongrass@123` |

Credentials are stored in `app.js` as SHA-256 hashes, not plain text. See
[Security notes](#security-notes).

---

## How the workflow works

1. **Sign in** with the credentials above.
2. Click **Check In**. The check-in time is recorded.
3. Click **Client +** to create a row. Type the **Client Name** and the
   **Message** you sent. Cells grow as you type, like a spreadsheet.
   - `Enter` in the Client cell moves to Message.
   - `Enter` in the Message cell adds the next row.
   - `Shift + Enter` adds a line break inside a cell.
   - `Tab` moves between cells.
4. Click **Export XLSX** (bottom-right of the sheet).
5. Confirm **“Are you sure your work is done?”**
   - The `.xlsx` file downloads.
   - Every row is removed from the app (the browser store is cleared).
   - A second popup shows your check-in / check-out time and a
     **Check Out!** button.
6. Click **Check Out!**. The session is saved under **Timings** in the sidebar.

If you close the checkout popup, you can still check out later from the
**Check out** button in the sidebar.

Rows are auto-saved to `localStorage` as you type, so a refresh does not lose
your work. Timings are kept in the same browser until you clear site data.

---

## Run locally

Open `index.html` directly in a browser, or serve the folder:

```bash
# from this folder
python -m http.server 8080
```

Then visit <http://localhost:8080>.

---

## Publish with GitHub Pages

1. Create a new GitHub repository.
2. Upload **everything inside this folder** (`index.html`, `styles.css`,
   `app.js`, `.nojekyll`, this README) to the repository root.
3. In the repository, open **Settings → Pages**.
4. Under **Build and deployment**:
   - Source: **Deploy from a branch**
   - Branch: `main` (or `master`) / folder `/ (root)`
5. Save. GitHub gives you a URL such as
   `https://<your-username>.github.io/<repo-name>/`.
6. Open the URL and sign in.

The site is fully static, so no Actions workflow or build step is required.
`.nojekyll` keeps GitHub Pages from processing the files with Jekyll.

> If you deploy inside an existing site under a sub-path, the relative
> `styles.css` / `app.js` links still work.

---

## Export file

The downloaded file is named `CogexAI-Outreach-YYYY-MM-DD.xlsx` and contains one
sheet, **Outreach**, with two columns:

| Client Name | Message |
| --- | --- |
| Acme Studios | Hi Sarah, loved your latest launch… |

The header row is bold and frozen, messages wrap with auto-sized rows, and the
sheet has filters enabled. The file is generated in the browser (a minimal
stored-ZIP + SpreadsheetML writer in `app.js`), so it also works offline.

### If the file does not appear in Downloads

The export works by starting a normal browser download. Two things can hide it:

- **Embedded preview browsers** (for example the OpenCode Review pane) may
  capture downloads inside the host app instead of writing them to your system
  Downloads folder. Use the **“Download it again”** link in the checkout popup,
  or open the page in Chrome / Edge / Firefox.
- Your browser may ask for permission to download multiple files. Allow it for
  the site, then click **“Download it again”**.

---

## Security notes

The sign-in is a **client-side gate**, not server authentication. It keeps
casual visitors out, but anyone who can read the deployed JavaScript can also
bypass it. **Do not store sensitive company data in this app** if that matters.
For a hardened deployment, add a real authentication layer (e.g. Cloudflare
Access, Netlify Identity, or a small server with sessions).

To change the credentials:

1. Compute the hashes (name is lowercased before hashing; password is exact):

   ```bash
   node -e "const c=require('crypto');console.log(c.createHash('sha256').update('cogexai').digest('hex'));console.log(c.createHash('sha256').update('YourNewPassword').digest('hex'))"
   ```

2. In `app.js`, replace `NAME_HASH` and `PASS_HASH` with the two values.
3. Keep the name in the same lowercase form you hashed.

Data is stored in the browser under these keys:

- `cogexai.worktracker.v1` — rows, active session, timings
- `cogexai.worktracker.auth` — session login flag (cleared when the browser
  session ends)

To wipe everything, open DevTools → Application → Local Storage and remove
those keys, or clear site data for the page.

---

## File structure

```
CogexAI-WorkTracker/
├── index.html      Markup, icon sprite, login + dashboard + modals
├── styles.css      Full responsive design
├── app.js          Auth, state, sheet editing, timings, XLSX writer
├── .nojekyll       GitHub Pages config
└── README.md       This file
```
