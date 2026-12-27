# TDPVault user guide

TDPVault keeps your passwords and notes in one encrypted place. You use it in a web page and in a browser extension.
This guide covers the first steps. Screens may differ a little from the words used here; the names in quotes are
the ones to look for.

Your address for the web vault is **https://app.tdpvault.app**. (While the service is being set up, the test service
is https://pw-staging.thedoodleproject.com; use it only if someone from The Doodle Project asks you to.)

TODO(Derek): the public "Help" location on https://tdpvault.app that these steps should be copied to. TODO(Derek):
confirm the production address is live before this page is published.

## The one thing to remember: your master password

Your vault is locked with a **master password**. Your items (logins, notes, attachment contents) are encrypted on your
device before they leave it. Some account details are not: your email, name, organization membership, timestamps and
attachment sizes. **Nobody at The Doodle Project can read your vault or reset your master password.** If you forget it, we cannot recover your items.

Pick a long phrase you have not used anywhere else, and write it down somewhere safe at home until it is second nature.

## Get an account

The service is invite-only, and you sign in with single sign-on. You cannot register with an email and password alone.

1. Ask the person who runs your server to invite your email address.
2. The person who invites you also has a sign-on account made for that address; you cannot create one yourself. Confirm
   the address when asked.
3. Open https://app.tdpvault.app, choose single sign-on and sign in with that account.
4. Choose your master password and type it twice. It unlocks your vault and is separate from your sign-on password. Add a
   hint only if it will not give the password away.

To share with a family, accept the invitation to the organization in the vault once you are signed in.

## Save a login

1. In the web vault, choose **New**, then **Login**.
2. Fill in a name, the username, the password and the website address.
3. Use the generator beside the password field for a new strong password.
4. Save. The item appears in your vault.

The browser extension offers to save logins as you sign in to websites, once it is installed (next section).

## Install the browser extension and point it at the server

TODO(Derek): the extension is not in the Chrome, Edge or Firefox stores yet (the listing in
[extension-listing.md](extension-listing.md) is a draft and lists open blockers). Add store links here when they exist.

When you have the extension:

1. Install it and pin its icon to the toolbar.
2. On the sign-in screen, find the server setting. It is on the sign-in screen as a region or "self-hosted" choice,
   usually a small selector or gear above the email box.
3. Choose **Self-hosted** and enter **https://app.tdpvault.app** as the server URL. Save.
4. Sign in with single sign-on (next section), then unlock with your master password.

Extensions built by The Doodle Project are intended to default to our server; if yours does not, set it as above. Check
the address before you type your master password: it must be exactly `https://app.tdpvault.app`.

## Fill a login

1. Go to a website's sign-in page.
2. Click the extension icon, then the matching login to fill the fields, or use the fill shortcut the extension shows.
3. If the extension offers to save a new login after you sign in, choose **Save**.

The extension fills only on pages you choose. Autofill on page load is a setting; leave it off if you prefer to
click each time.

## Sign in with single sign-on (SSO)

If your server offers it, the sign-in page has a **single sign-on** option (it uses your Claviger / family safety
account):

1. Choose the single sign-on option and enter your email address if asked.
2. Sign in on the provider's page.
3. The first time, you set a **master password** for your vault. Single sign-on proves who you are, but your master
   password is still what unlocks your items.
4. Later sign-ins: use single sign-on, then unlock with your master password.

If you close the page before choosing a master password, your account is not finished. Start the single sign-on
sign-in again and complete that step.

## Turn on two-step login

In **Settings**, then **Security**, then **Two-step login**, add an authenticator app (or a passkey or security key
if you have one). The recovery code is not shown automatically: open **View recovery code** in the two-step login settings, and save it
somewhere safe and apart from your vault. It is the only way back in if you lose the device.

## Share with your family

An administrator or a family organizer creates an **Organization** and **collections**. Accept the invitation, and
the shared items appear in the vault for the people in that collection. Items outside a collection stay private to you.

## Lock, log out, and what to do if something is wrong

- **Lock** hides your vault until you enter the master password again; **Log out** also removes it from the device.
- Lost device: sign in on another device and use the account settings to sign out of all sessions, then change your
  master password.
- Can't sign in or reach the server: write to the contact on https://tdpvault.app/privacy/.
  TODO(Derek): a support address and a security-report address.
