
## [v1.3.0] - 2026-11-28

### ⚙️  Build Tasks

- **(deps)** ([7a7c47b](https://github.com/babykart/gozone/commit/7a7c47bfb19800588941d898c5d4485fbe0e9102)) - [gozone] migrate PostgreSQL driver to pgx - ([babykart](https://github.com/babykart))

### 🚀 Features

- **(cmd)** ([2836028](https://github.com/babykart/gozone/commit/28360288612c499848474bdac9db3e756302783a)) - [gozone] warn once when reverse proxy is unconfigured - ([babykart](https://github.com/babykart))
- **(config)** ([b4c88fb](https://github.com/babykart/gozone/commit/b4c88fb5c5a51b34b52cae3dde3397125b3d310f)) - [gozone] make rate-limit ceilings configurable - ([babykart](https://github.com/babykart))
- **(oidc)** ([dc6969f](https://github.com/babykart/gozone/commit/dc6969f1be57d3b6a7e5d32ad3efa77f07bc8fcb)) - [gozone] purge consumed SSO states on a schedule - ([babykart](https://github.com/babykart))
- **(records)** ([7b5b756](https://github.com/babykart/gozone/commit/7b5b756a61fa1ac0b937bacf6888a977402857fe)) - [gozone] support PowerDNS LUA record type - ([babykart](https://github.com/babykart))

### 🐛 Bug Fixes

- **(auth)** ([5a01785](https://github.com/babykart/gozone/commit/5a01785b25c91713a4c5c6c4f265f9f5a1efa66c)) - [gozone] make the account lockout a fixed window - ([babykart](https://github.com/babykart))
- **(cmd)** ([97c220f](https://github.com/babykart/gozone/commit/97c220fb6e241277b4765bde730829a59ca91bb7)) - [gozone] restore password ageing on CLI password reset - ([babykart](https://github.com/babykart))
- **(config)** ([0b26b30](https://github.com/babykart/gozone/commit/0b26b30c18f40210fd3c7dd259b801d21f6dc519)) - [gozone] refuse an empty admin password at load - ([babykart](https://github.com/babykart))
- **(config)** ([32aefcc](https://github.com/babykart/gozone/commit/32aefcca6a16097f529c4880112a4060c0de1cd6)) - [gozone] length-check admin seed fields at load - ([babykart](https://github.com/babykart))
- **(database)** ([9b26a10](https://github.com/babykart/gozone/commit/9b26a10a9783783dc349f94bacf4d1bde3c8d276)) - [gozone] truncate login attempt usernames to 255 bytes - ([babykart](https://github.com/babykart))
- **(database)** ([e39baeb](https://github.com/babykart/gozone/commit/e39baeb49607e3fc55e3a0fc43864fc05318aeb3)) - [gozone] track local-password absence on users - ([babykart](https://github.com/babykart))
- **(database)** ([fd57078](https://github.com/babykart/gozone/commit/fd57078c30530510c17edbc277ab0883f77c8701)) - [gozone] make the password age backfill replay-safe - ([babykart](https://github.com/babykart))
- **(database)** ([9a91dc4](https://github.com/babykart/gozone/commit/9a91dc4700379881c25bcb4167695c24efdcc77b)) - [gozone] store bcrypt placeholders for SSO provisioning - ([babykart](https://github.com/babykart))
- **(dnsops)** ([fd521c4](https://github.com/babykart/gozone/commit/fd521c4c7e25e0a82e2f60a61026054446256179)) - [gozone] fail closed on nil users - ([babykart](https://github.com/babykart))
- **(handlers)** ([2bbe10d](https://github.com/babykart/gozone/commit/2bbe10d5bede6a1c9f51c99d40a73697f182937c)) - [gozone] clamp explicit activity perpage to the all cap - ([babykart](https://github.com/babykart))
- **(handlers)** ([c375664](https://github.com/babykart/gozone/commit/c3756643e19e79cdaa94adf626e0ca53d29a45fe)) - [gozone] move bcrypt work out of open transactions - ([babykart](https://github.com/babykart))
- **(handlers)** ([f124c3b](https://github.com/babykart/gozone/commit/f124c3bafa66c89dffef89e9377fb62570f52b1a)) - [gozone] percent-encode zone ids in redirect locations - ([babykart](https://github.com/babykart))
- **(handlers)** ([ea8223c](https://github.com/babykart/gozone/commit/ea8223c1ad11f184d430f797c667404eebdb9701)) - [gozone] hide password expiry warning for passwordless accounts - ([babykart](https://github.com/babykart))
- **(handlers)** ([31baece](https://github.com/babykart/gozone/commit/31baeceb59dc316aedd2fc63801f4f566ac588b8)) - [gozone] lock out brute-forced change-password attempts - ([babykart](https://github.com/babykart))
- **(handlers)** ([03f681e](https://github.com/babykart/gozone/commit/03f681e593b50e762ec9f95c05062e4237ae3552)) - [gozone] compare legacy SSO hashes against the dummy hash - ([babykart](https://github.com/babykart))
- **(handlers)** ([046038f](https://github.com/babykart/gozone/commit/046038f179e3d11890a39a472eee8b96ae0bbc49)) - [gozone] validate template and TSIG path IDs - ([babykart](https://github.com/babykart))
- **(handlers)** ([e55fdf7](https://github.com/babykart/gozone/commit/e55fdf7500a88488a0143a98b97aac7fe6736f63)) - [gozone] audit batch writes and grant revocations - ([babykart](https://github.com/babykart))
- **(handlers)** ([b978200](https://github.com/babykart/gozone/commit/b978200f7cc800c6d5ba1a7510f5a5f430a9daab)) - [gozone] make the group edit page side-effect free - ([babykart](https://github.com/babykart))
- **(handlers)** ([84f2698](https://github.com/babykart/gozone/commit/84f26987b2b5bc447f3f1d90a8878c7f24436351)) - [gozone] default missing API key expiry to 90 days - ([babykart](https://github.com/babykart))
- **(handlers)** ([d91068e](https://github.com/babykart/gozone/commit/d91068ee0e94d592e74a10bfe66fbec988111302)) - [gozone] cap free-form text fields at 255 bytes - ([babykart](https://github.com/babykart))
- **(handlers)** ([9383b95](https://github.com/babykart/gozone/commit/9383b954ab5692092584b55b27bb85216164a4ac)) - [gozone] cap zones list All view at 1000 rows - ([babykart](https://github.com/babykart))
- **(handlers)** ([3e624e4](https://github.com/babykart/gozone/commit/3e624e459ff55ea2c1e43298d634e4be1f28c6b1)) - [gozone] gate zone DNSSEC card to DNS managers - ([babykart](https://github.com/babykart))
- **(handlers)** ([ec2deaa](https://github.com/babykart/gozone/commit/ec2deaa2d8907a1f65b37a6635a2382b0fc2e299)) - [gozone] show operators their own zone-less activity - ([babykart](https://github.com/babykart))
- **(handlers)** ([18d1756](https://github.com/babykart/gozone/commit/18d175627c878b8069557119afff933510347060)) - [gozone] report and bound zone import rejections - ([babykart](https://github.com/babykart))
- **(mcp)** ([514b1ed](https://github.com/babykart/gozone/commit/514b1ed3a6ca88c4f072b27a0896e2d54f75808b)) - [gozone] never panic on non-scalar JSON-RPC ids - ([babykart](https://github.com/babykart))
- **(middleware)** ([129b7a2](https://github.com/babykart/gozone/commit/129b7a2d71b63fbc8cdc2448af798443be697486)) - [gozone] cap the login form body at 8 KiB - ([babykart](https://github.com/babykart))
- **(middleware)** ([1d4523f](https://github.com/babykart/gozone/commit/1d4523f2d83ff4afd9b1f36d2efff12c6cd05a7d)) - [gozone] defer refresh jti revocation behind a 60s grace - ([babykart](https://github.com/babykart))
- **(middleware)** ([2e52d1e](https://github.com/babykart/gozone/commit/2e52d1ece295bd1c38bd0f3ce64c0d74b90ded73)) - [gozone] decode percent-encoded zone path values once - ([babykart](https://github.com/babykart))
- **(middleware)** ([79dc802](https://github.com/babykart/gozone/commit/79dc80261a5cd207a6f55441e7b128302281ea8e)) - [gozone] exempt passwordless accounts from password ageing - ([babykart](https://github.com/babykart))
- **(middleware)** ([7c89644](https://github.com/babykart/gozone/commit/7c89644e2b98595da7f45ae4bcd2fc1fc757f7a8)) - [gozone] serialize session tracking per session - ([babykart](https://github.com/babykart))
- **(middleware)** ([774a571](https://github.com/babykart/gozone/commit/774a571944f0c738c92fb584881f7b783b8f51d1)) - [gozone] restrict web sessions to the cookie - ([babykart](https://github.com/babykart))
- **(oidc)** ([eedf876](https://github.com/babykart/gozone/commit/eedf876d220f0a957cd835e9136f480e3c423e48)) - [gozone] never email-link a privileged account - ([babykart](https://github.com/babykart))
- **(oidc)** ([5d86cbd](https://github.com/babykart/gozone/commit/5d86cbda0fe07d991aa579f5bfdac79c56a1382b)) - [gozone] retry discovery of providers skipped at startup - ([babykart](https://github.com/babykart))
- **(oidc)** ([50ac8ae](https://github.com/babykart/gozone/commit/50ac8aed5c21d4aef971793df2f99394cb618207)) - [gozone] bound the token exchange with a deadline - ([babykart](https://github.com/babykart))
- **(oidc)** ([11b3711](https://github.com/babykart/gozone/commit/11b3711d6bb4dc9d743a26e13f13527c929aa38c)) - [gozone] reject oversized SSO provisioning claims - ([babykart](https://github.com/babykart))
- **(templates)** ([d0b9598](https://github.com/babykart/gozone/commit/d0b9598e3f91621174974c45b68cc62909dfba70)) - [gozone] encode pagination extra values with urlquery - ([babykart](https://github.com/babykart))
- **(ui)** ([65e0018](https://github.com/babykart/gozone/commit/65e0018bb63557c88958ecd3a422d5936d90fb01)) - [gozone] keep metadata table kind/actions on one line - ([babykart](https://github.com/babykart))
- **(ui)** ([215852c](https://github.com/babykart/gozone/commit/215852cbe7b328271237efd4793ba530c7143dcf)) - [gozone] anchor syncSiblingRows on the zone view records table - ([babykart](https://github.com/babykart))
- **(ui)** ([0dc616f](https://github.com/babykart/gozone/commit/0dc616fa91c6d3756db09230d60a7bbd33524560)) - [gozone] escape slash zone ids in generated zone URLs - ([babykart](https://github.com/babykart))

### 🚜 Refactor

- **(dnsops)** ([fba5e6d](https://github.com/babykart/gozone/commit/fba5e6d4c4b54948418fa1146ca66319a747ca90)) - [gozone] move batch record writes into dnsops service - ([babykart](https://github.com/babykart))
- **(handlers)** ([6a95889](https://github.com/babykart/gozone/commit/6a95889a26ad3edf51fe88455b8a85740cf1194e)) - [gozone] dedupe error classifier and alias helpers - ([babykart](https://github.com/babykart))
- ([d804f70](https://github.com/babykart/gozone/commit/d804f70ec4346b8ce8e7a559d384c402b516ff23)) - [gozone] remove dead code across packages - ([babykart](https://github.com/babykart))

### 📚 Documentation

- **(api)** ([12d704f](https://github.com/babykart/gozone/commit/12d704fddf2519ceac180140c9a276a258f62256)) - [gozone] document slash zone id %2F path encoding - ([babykart](https://github.com/babykart))
- **(config)** ([25b6c43](https://github.com/babykart/gozone/commit/25b6c4365ac03b63327341df30eaf9724dca294a)) - [gozone] document rate_limits section and defaults - ([babykart](https://github.com/babykart))
- **(sso)** ([dce5adc](https://github.com/babykart/gozone/commit/dce5adcb8145feec473ad8b33ce2567df5b40f4e)) - [gozone] document background discovery retry - ([babykart](https://github.com/babykart))
- ([dd96bd7](https://github.com/babykart/gozone/commit/dd96bd720354e17e5222cc3746b3ee7a4b55dd41)) - [gozone] document the passwordless expiry exemption - ([babykart](https://github.com/babykart))
- ([242cd33](https://github.com/babykart/gozone/commit/242cd3389441d404d71083f18d5aee29b4e4c16d)) - [gozone] document change-password lockout accounting - ([babykart](https://github.com/babykart))
- ([bcabdbb](https://github.com/babykart/gozone/commit/bcabdbb4b4ed01f27569d7ce063bab8427ca79ee)) - [gozone] describe nil-user fail-closed dnsops authz - ([babykart](https://github.com/babykart))
- ([bf43ba5](https://github.com/babykart/gozone/commit/bf43ba505470cc503f2702571af998856ad88e6b)) - [gozone] describe the fixed account-lockout window - ([babykart](https://github.com/babykart))
- ([4ad5c7b](https://github.com/babykart/gozone/commit/4ad5c7b2382f3afdc57f5cb5ab0f9bc14be50376)) - [gozone] fix stale comments and drop dead template branches - ([babykart](https://github.com/babykart))

### 🧪 Testing

- **(cmd)** ([e4b20b3](https://github.com/babykart/gozone/commit/e4b20b32e25e7a2c4e5e7ee20282bc0e277ebafe)) - [gozone] cover RFC 2317 zone export through the real router - ([babykart](https://github.com/babykart))
- **(handlers)** ([f5e1457](https://github.com/babykart/gozone/commit/f5e14577ed6334d82bf7e32af71400b648896bd3)) - [gozone] split oversized test files by topic - ([babykart](https://github.com/babykart))
- ([3cb3a09](https://github.com/babykart/gozone/commit/3cb3a09655f0346a24b1cb8ddab3291d1635f137)) - [gozone] add schema parity, fuzz and benchmarks - ([babykart](https://github.com/babykart))

<!-- generated by git-cliff -->
