# Social Fabric CI runner add-on

A Home Assistant add-on repository with one add-on, `sf-ci-runner`. The add-on
runs one GitHub Actions runner for Social Fabric's small pull-request checks.

- The Supervisor builds the image on the box from `sf-ci-runner/Dockerfile`.
  There is no prebuilt image: the base image and both downloads (the runner and
  Deno) are pinned by SHA-256.
- The add-on has no Home Assistant or Supervisor API, no Docker, no host
  network and no folders of the box. Its one extra capability, `NET_ADMIN`, is
  used only to load its own firewall: DNS to the Supervisor's resolver, and TCP
  80 and 443 to public addresses, and nothing else.
- Its OOM score is 1000, so if the box runs short of memory the build is
  killed, never Home Assistant.
- It holds no secret. The one-time registration token is pasted into the
  add-on's options, and the add-on is excluded from backups.

The source of truth is `addons/sf-ci-runner/` in the Social Fabric platform
repository, under ADR 0098. This repository is a copy of that folder, and it
changes only when that folder does.

No license is granted yet.
