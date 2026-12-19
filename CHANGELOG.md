# Changelog

## [1.0.1](https://github.com/Julian52575/Cyber-Def-SIEM/compare/my_siem-1.0.0...my_siem-1.0.1) (2026-12-19)


### Documentation

* document bastion security hardening and firewall rules ([#9](https://github.com/Julian52575/Cyber-Def-SIEM/issues/9)) ([1885a3e](https://github.com/Julian52575/Cyber-Def-SIEM/commit/1885a3ea1960e6452f9590d0720343b00da85be9))

## [1.0.0](https://github.com/Julian52575/Cyber-Def-SIEM/compare/my_siem-0.1.0...my_siem-1.0.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* the ssh, http, https and dummy commands, their flags, the admin tab and the previous URLs are removed. Settings move to config/siem.json, and running as root requires the my_siem user.
* /healthz returns "commands" (a list) instead of "command"; api_cors_origins is replaced by api_allowed_hosts; my_siem without a command now runs every command instead of failing.

### Features

* implement the siem ADR ([#12](https://github.com/Julian52575/Cyber-Def-SIEM/issues/12)) ([dedce11](https://github.com/Julian52575/Cyber-Def-SIEM/commit/dedce117b0d5eb085896911c915c6557b7ae740b))
* webpage ssh/http/https monitoring ([#7](https://github.com/Julian52575/Cyber-Def-SIEM/issues/7)) ([0e9c0ed](https://github.com/Julian52575/Cyber-Def-SIEM/commit/0e9c0edbaa1d712c1047acf5d9e34b0a08eb3722))
