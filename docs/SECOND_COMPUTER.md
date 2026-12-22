# Using the drive from a second computer

The server runs on one computer, which must be on whenever you use the drive. It only answers that computer, so something in front has to add HTTPS. [Tailscale](https://tailscale.com) does this for free for personal use, and only your own devices can reach the server.

Tested: a Linux computer in a container, through nginx with HTTPS, with uploads, downloads, search, sharing, both computers uploading at once and lost connections. **Not tested: Tailscale itself.**

## Set it up
On the computer with the server:
1. Install Tailscale and log in.
2. In its admin console, open **DNS**, turn on MagicDNS, then **Enable HTTPS**. This puts the computer's name on a public list, so give the computer a name that says nothing about you first.
3. Start the server, and pick a folder for its data:
   ```
   drive-server --data C:\drive-data --allow-signup
   ```
4. Make it reachable. The second command shows the address, like `https://my-pc.something.ts.net`:
   ```
   tailscale serve --bg 8080
   tailscale serve status
   ```
5. Make your account, using that address as the server. Then restart the server **without** `--allow-signup`, so nobody else can.

On the second computer, install Tailscale with the same login. Then log in to the drive with that address, your user name and your password.

A phone works the same way: install Tailscale and the [app](../README.md#on-android) on it.

An account made at `http://127.0.0.1:8080` is the same account. To use it at the new address on the first computer too, log out and in again.

Don't use Tailscale **Funnel**, which opens the server to everyone. The login code has not been audited.

## Keep it running
- Turn off sleep while plugged in.
- `tailscale set --unattended=true` keeps Tailscale connected when nobody is logged in to Windows.
- To start the server when you log in, make a shortcut to it, with `--data C:\drive-data`, in the folder that `shell:startup` opens.

## Back it up
The server's disk holds the only copy of your files.
1. Stop the server.
2. Copy the whole data folder to another disk. The files in it are encrypted.
3. Start the server again.

To restore, stop the server and put the copy in place of the data folder. Files added since the copy are gone. If you had removed someone from a space since then, the computers you did it on, or used afterwards, remove them again. A changed password goes back to the old one.

You still need your password or recovery code to open a restored drive.

## Something else than Tailscale
Any HTTPS proxy that passes requests on to `http://127.0.0.1:8080` works. It must accept requests of 64 MiB; for nginx that is `client_max_body_size 64m;`. If it uses a certificate of your own, set `DRIVE_CA_FILE` to a PEM file with the certificate that signed it. The program then trusts only that file.
