# PrismVPN public config feed

This repository publishes a plain-text VPN config feed for the PrismVPN Android app. A GitHub Actions job reads public Telegram channel previews (`https://t.me/s/<channel>`), extracts configs the app can parse, and updates `configs.txt`.

Users who cannot open Telegram directly can still fetch the feed from GitHub.

## Feed URL

Paste this URL into PrismVPN as a public / GitHub feed:

```
https://raw.githubusercontent.com/HadiFab/prismvpn-configs/main/configs.txt
```

If GitHub raw is slow or blocked, the app can also fall back to the jsDelivr mirror of the same file:

```
https://cdn.jsdelivr.net/gh/HadiFab/prismvpn-configs@main/configs.txt
```

## Edit the channel list

Open [`channels.txt`](channels.txt). Put one public Telegram channel on each line. Usernames, `@handles`, and `t.me` links all work. Lines that start with `#` are comments.

After you save the file on `main`, the next scheduled run (about every 2 hours) or a manual **Update VPN config feed** workflow run will scrape the new list.

## How updates work

- The workflow runs on a schedule and can also be started manually from the Actions tab.
- Each run rebuilds `configs.txt` from the latest public posts, so the feed stays current.
- If every channel fails or no configs are found, the previous `configs.txt` is left unchanged.
- One failing, missing, or private channel does not stop the others.
- No Telegram login, bot token, or extra secrets are required. The workflow uses the built-in `GITHUB_TOKEN` with `contents: write`.

Scheduled runs start only after this workflow is on the default branch (`main`).
