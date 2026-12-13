# ee/: the enterprise edition

PingAlert Agent Guard ships as one binary. Without a licence it runs the open-source core, licensed under the Apache
License, Version 2.0 (`LICENSE`). A signed licence key, verified offline at start, turns the enterprise features
on. The feature list, with each feature's code paths, routes and gate, is `docs/product/editions.md`.

## What is enterprise code

Everything in the repository is Apache-2.0 except:

- the `ee/` directory, and
- every path listed in `ee/PATHS` (a file entry covers that file; a directory entry, ending in `/`, covers everything
  below it).

Those are licensed under the PingAlert Agent Guard Enterprise Licence (`ee/LICENSE`). `ee/LICENSE` is a draft that
requires legal review before use.

Today the listed paths are existing code that stays where it is. Moving them under `ee/`, so that the Apache-2.0 tree
builds on its own, is a planned follow-up.

## The licence key

control-api reads its licence once, at start:

- `PLATFORM_LICENCE_FILE`: the licence document (`ent-harness.licence.v1`, at most 8 KiB). Unset, the installation
  is the open-source edition.
- The production trust root is the keyring compiled into the binary (`internal/shared/edition/keys.go`). It
  holds one key, the production licence signing key, key id `sha256-28b16d772b21fac3f4d649a7e6026e8d`; its private
  half is never in the repository.
- `PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE`: a development public key, honoured only when `CONTROL_API_ENVIRONMENT` is
  explicitly `local` or `ci` and only in a development build (Go tag `devlicence`). A licence it verifies must have edition `development`, shows `trust: development` in
  `GET /v1/edition`, and logs a warning at every start.

A licence turns on exactly the features it lists, from `not_before` minus five minutes until `expires_at`. After
`expires_at` the features stay on for a 14-day grace period (status `grace`), then turn off.

Faults run as the open-source edition: a missing, unreadable, oversized, malformed or wrongly signed licence makes
the installation OSS, logs one warning with a reason word, and control-api still starts. Enterprise routes then
answer 403 with `reason_code` `enterprise_licence_required` and the detail `feature:<id>`.

`GET /v1/edition` shows the installation's edition, status, trust, licence fields and each feature's state.

## Development

`go run ./scripts/local/demokeys licence --dir <dir>` mints a development licence for the local stack from a key it
holds only in memory: it writes `.env.licence-public.pem` and `.env.licence.json` (mode 0600), edition
`development`, every feature, valid for 365 days. `python3 scripts/local_compose.py init-env` runs it. To renew,
remove both files and run `init-env` again.
