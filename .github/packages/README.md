# Package repositories

The `apt`, `pacman` and `rpm` jobs of [`release.yml`](../workflows/release.yml)
publish each release to `https://packages.osctrl.net/osctrld/`, beside osctrl's
own repositories, the same way osctrl does (see osctrl's `deploy/cicd/apt/README.md`):
only signed metadata is pushed to `web/osctrld/` of `jmpsec/packages.osctrl.net`;
the packages stay release assets that Cloudflare redirects to. A separate path
keeps osctrl's pacman job, which rebuilds `/arch` from scratch, from removing
osctrld.

- DEB: unsigned packages, signed `InRelease`/`Release.gpg` (`APT_GPG_PRIVATE_KEY`).
- RPM: packages signed by GoReleaser and signed `repomd.xml` (`RPM_GPG_PRIVATE_KEY`).
- Arch Linux: signed database and per-package `.sig` (`APT_GPG_PRIVATE_KEY`); latest release only.

## One-time setup

1. Add osctrl's `APT_GPG_PRIVATE_KEY`, `RPM_GPG_PRIVATE_KEY` and
   `APT_REPO_DEPLOY_KEY` as Actions secrets of `jmpsec/osctrld`, so users of
   both projects trust the same keys.
2. Add two Cloudflare redirect rules, ordered before osctrl's:
   - `https://packages.osctrl.net/osctrld/pool/*` to
     `https://github.com/jmpsec/osctrld/releases/download/${1}`, status 301;
   - `https://packages.osctrl.net/osctrld/arch/*/*.pkg.tar.zst` to
     `https://github.com/jmpsec/osctrld/releases/latest/download/${2}.pkg.tar.zst`,
     status 302 (the target changes with every release).

Until then the release itself publishes and these jobs fail.
